import { spawn, execSync } from "child_process";
import { randomUUID, createHash } from "crypto";
import { createServer } from "http";
import fs from "fs";
import os from "os";
import path from "path";
import { log, sleep } from "./utils.mjs";

const OPENAI_CREDENTIALS_SERVICE = "Claude Native OpenAI-credentials";
const CLAUDE_CREDENTIALS_SERVICE = "Claude Code-credentials";

function shouldUseMacKeychain() {
  return process.platform === "darwin";
}

function getCredentialsDir() {
  if (process.platform === "win32") {
    return path.join(process.env.APPDATA || path.join(os.homedir(), "AppData", "Roaming"), "cloclo");
  }
  return path.join(process.env.XDG_CONFIG_HOME || path.join(os.homedir(), ".config"), "cloclo");
}

function getCredentialsFilePath(service) {
  const slug = service.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
  return path.join(getCredentialsDir(), `${slug}.json`);
}

function writeCredentialsFile(service, data) {
  const dir = getCredentialsDir();
  const file = getCredentialsFilePath(service);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(file, JSON.stringify(data, null, 2), "utf-8");
}

function readCredentialsFile(service) {
  const file = getCredentialsFilePath(service);
  if (!fs.existsSync(file)) return null;
  return JSON.parse(fs.readFileSync(file, "utf-8"));
}

function deleteCredentialsFile(service) {
  const file = getCredentialsFilePath(service);
  if (!fs.existsSync(file)) return false;
  fs.unlinkSync(file);
  return true;
}

function saveCredentials(service, data) {
  if (shouldUseMacKeychain()) {
    const user = process.env.USER || os.userInfo().username;
    const payload = JSON.stringify(data);
    const hex = Buffer.from(payload).toString("hex");
    execSync(
      `security add-generic-password -U -a "${user}" -s "${service}" -X "${hex}"`,
      { stdio: ["pipe", "pipe", "pipe"] }
    );
    return;
  }

  writeCredentialsFile(service, data);
}

function readCredentials(service) {
  if (shouldUseMacKeychain()) {
    try {
      const user = process.env.USER || os.userInfo().username;
      const raw = execSync(
        `security find-generic-password -a "${user}" -w -s "${service}"`,
        { encoding: "utf-8", stdio: ["pipe", "pipe", "pipe"] }
      ).trim();
      return JSON.parse(raw);
    } catch {
      return null;
    }
  }

  try {
    return readCredentialsFile(service);
  } catch {
    return null;
  }
}

function deleteCredentials(service) {
  if (shouldUseMacKeychain()) {
    try {
      const user = process.env.USER || os.userInfo().username;
      execSync(
        `security delete-generic-password -a "${user}" -s "${service}"`,
        { stdio: ["pipe", "pipe", "pipe"] }
      );
      return true;
    } catch {
      return false;
    }
  }

  try {
    return deleteCredentialsFile(service);
  } catch {
    return false;
  }
}

function credentialStoreLabel() {
  return shouldUseMacKeychain() ? "macOS keychain" : `credentials file (${getCredentialsDir()})`;
}

// ── OpenAI OAuth ────────────────────────────────────────────────
//
// OAuth 2.1 PKCE flow against auth.openai.com, similar to Anthropic's.
// Tokens cached in macOS keychain under "Claude Native OpenAI-credentials".

export const OPENAI_AUTH_URL = "https://auth.openai.com/oauth/authorize";
export const OPENAI_TOKEN_URL = "https://auth.openai.com/oauth/token";
export const OPENAI_CLIENT_ID = "app_codex_cli";  // Codex CLI's registered client ID

export async function openaiOAuthLogin() {
  const state = randomUUID();
  const codeVerifier = randomUUID() + randomUUID();
  const codeChallenge = createHash("sha256").update(codeVerifier).digest("base64url");

  const params = new URLSearchParams({
    response_type: "code",
    client_id: OPENAI_CLIENT_ID,
    redirect_uri: "http://127.0.0.1:9876/callback",
    scope: "openid profile email offline_access",
    state,
    code_challenge: codeChallenge,
    code_challenge_method: "S256",
  });

  const authUrl = `${OPENAI_AUTH_URL}?${params}`;

  // Start local server to receive callback
  const { code, receivedState } = await new Promise((resolve, reject) => {
    const server = createServer((req, res) => {
      const url = new URL(req.url, "http://127.0.0.1:9876");
      if (url.pathname !== "/callback") { res.writeHead(404); res.end(); return; }

      const code = url.searchParams.get("code");
      const receivedState = url.searchParams.get("state");
      const error = url.searchParams.get("error");

      res.writeHead(200, { "content-type": "text/html" });
      res.end("<html><body><h2>Login successful!</h2><p>You can close this tab.</p><script>window.close()</script></body></html>");
      server.close();

      if (error) reject(new Error(`OAuth error: ${error}`));
      else resolve({ code, receivedState });
    });

    server.listen(9876, "127.0.0.1", () => {
      process.stderr.write(`\nOpening browser for OpenAI login...\n`);
      try { execSync(`open "${authUrl}"`); } catch {
        process.stderr.write(`Open this URL in your browser:\n${authUrl}\n`);
      }
    });

    setTimeout(() => { server.close(); reject(new Error("Login timed out (120s)")); }, 120000);
  });

  if (receivedState !== state) throw new Error("OAuth state mismatch");

  // Exchange code for tokens
  const tokenResp = await fetch(OPENAI_TOKEN_URL, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      client_id: OPENAI_CLIENT_ID,
      code,
      redirect_uri: "http://127.0.0.1:9876/callback",
      code_verifier: codeVerifier,
    }),
  });

  if (!tokenResp.ok) {
    const text = await tokenResp.text();
    throw new Error(`Token exchange failed: ${tokenResp.status} ${text}`);
  }

  const tokens = await tokenResp.json();

  const payload = {
    access_token: tokens.access_token,
    refresh_token: tokens.refresh_token,
    expires_at: Date.now() + (tokens.expires_in || 3600) * 1000,
  };

  saveCredentials(OPENAI_CREDENTIALS_SERVICE, payload);

  process.stderr.write(`\nOpenAI credentials saved to ${credentialStoreLabel()}.\n`);
  return tokens.access_token;
}

export async function getOpenAIAccessToken(verbose = false) {
  const creds = readCredentials(OPENAI_CREDENTIALS_SERVICE);
  if (!creds) {
    throw new Error("No OpenAI credentials found. Run --openai-login first.");
  }

  // Check if token is expired → refresh
  if (creds.expires_at && Date.now() > creds.expires_at - 60000 && creds.refresh_token) {
    if (verbose) log("[openai-auth] Token expired, refreshing...");
    const resp = await fetch(OPENAI_TOKEN_URL, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: OPENAI_CLIENT_ID,
        refresh_token: creds.refresh_token,
      }),
    });

    if (!resp.ok) throw new Error("OpenAI token refresh failed. Run --openai-login again.");
    const tokens = await resp.json();

    creds.access_token = tokens.access_token;
    if (tokens.refresh_token) creds.refresh_token = tokens.refresh_token;
    creds.expires_at = Date.now() + (tokens.expires_in || 3600) * 1000;

    saveCredentials(OPENAI_CREDENTIALS_SERVICE, creds);
  }

  return creds.access_token;
}

export function openaiOAuthLogout() {
  if (deleteCredentials(OPENAI_CREDENTIALS_SERVICE)) {
    process.stderr.write(`OpenAI credentials removed from ${credentialStoreLabel()}.\n`);
  } else {
    process.stderr.write(`No OpenAI credentials found in ${credentialStoreLabel()}.\n`);
  }
}

// ── OAuth (Pro/Max subscription via macOS Keychain) ─────────────

export const OAUTH_CLIENT_ID = "9d1c250a-e61b-44d9-88ed-5944d1962f5e";
export const OAUTH_TOKEN_URL = "https://platform.claude.com/v1/oauth/token";

export function readKeychainCredentials() {
  return readCredentials(CLAUDE_CREDENTIALS_SERVICE);
}

export async function refreshOAuthToken(refreshToken) {
  const body = {
    grant_type: "refresh_token",
    refresh_token: refreshToken,
    client_id: OAUTH_CLIENT_ID,
    scope: "user:profile user:inference user:sessions:claude_code user:mcp_servers",
  };

  const resp = await fetch(OAUTH_TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(15000),
  });

  if (!resp.ok) throw new Error(`Token refresh failed: ${resp.status} ${resp.statusText}`);
  return resp.json();
}

export async function getOAuthAccessToken(verbose) {
  const creds = readKeychainCredentials();
  if (!creds?.claudeAiOauth) {
    throw new Error("No OAuth credentials found in keychain. Run with --login to authenticate.");
  }

  const oauth = creds.claudeAiOauth;
  let accessToken = oauth.accessToken;
  const expiresIn = (oauth.expiresAt - Date.now()) / 1000;

  if (expiresIn <= 300) {
    // Token expired or expiring soon — refresh
    if (verbose) log(`OAuth token expiring in ${Math.floor(expiresIn)}s, refreshing...`);
    const refreshed = await refreshOAuthToken(oauth.refreshToken);
    accessToken = refreshed.access_token;

    // Update stored credentials
    const newCreds = {
      ...creds,
      claudeAiOauth: {
        ...oauth,
        accessToken: refreshed.access_token,
        refreshToken: refreshed.refresh_token || oauth.refreshToken,
        expiresAt: Date.now() + (refreshed.expires_in || 3600) * 1000,
      },
    };

    try {
      saveKeychainCredentials(newCreds);
      if (verbose) log(`OAuth token refreshed and saved to ${credentialStoreLabel()}`);
    } catch (e) {
      if (verbose) log(`Warning: could not update stored credentials: ${e.message}`);
    }
  } else {
    if (verbose) log(`OAuth token valid (${Math.floor(expiresIn)}s remaining, plan: ${oauth.subscriptionType})`);
  }

  // Return the access token directly — the API accepts Bearer auth
  // with the "anthropic-beta: oauth-2025-04-20" header
  return { authToken: accessToken, subscriptionType: oauth.subscriptionType };
}

// ── OAuth Login (full PKCE flow) ─────────────────────────────────

export const OAUTH_AUTHORIZE_URL = "https://claude.ai/oauth/authorize";
export const OAUTH_SCOPES = "user:inference user:profile user:sessions:claude_code user:mcp_servers";

export function generatePKCE() {
  // code_verifier: 43-128 chars from [A-Za-z0-9-._~]
  const verifier = randomUUID().replace(/-/g, "") + randomUUID().replace(/-/g, "");
  // code_challenge: SHA256(verifier) base64url-encoded
  const challenge = createHash("sha256")
    .update(verifier)
    .digest("base64url");
  return { verifier, challenge };
}

export function openBrowser(url) {
  try {
    if (process.platform === "darwin") execSync(`open "${url}"`, { stdio: "ignore" });
    else if (process.platform === "linux") execSync(`xdg-open "${url}"`, { stdio: "ignore" });
    else process.stderr.write(`Open this URL in your browser:\n${url}\n`);
  } catch {
    process.stderr.write(`Open this URL in your browser:\n${url}\n`);
  }
}

export function saveKeychainCredentials(data) {
  saveCredentials(CLAUDE_CREDENTIALS_SERVICE, data);
}

export async function oauthLogin() {
  process.stderr.write("Logging in to Claude...\n\n");

  const { verifier, challenge } = generatePKCE();
  const state = randomUUID();

  // Find a free port
  const server = createServer();
  await new Promise((resolve) => { server.listen(0, "127.0.0.1", resolve); });
  const port = server.address().port;
  const redirectUri = `http://localhost:${port}/callback`;

  // Build authorization URL
  const authUrl = new URL(OAUTH_AUTHORIZE_URL);
  authUrl.searchParams.set("code", "true");
  authUrl.searchParams.set("client_id", OAUTH_CLIENT_ID);
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("redirect_uri", redirectUri);
  authUrl.searchParams.set("scope", OAUTH_SCOPES);
  authUrl.searchParams.set("code_challenge", challenge);
  authUrl.searchParams.set("code_challenge_method", "S256");
  authUrl.searchParams.set("state", state);

  process.stderr.write(`Opening browser for authentication...\n`);
  openBrowser(authUrl.toString());
  process.stderr.write(`\nWaiting for callback on port ${port}...\n`);
  process.stderr.write(`\x1b[2m(If browser didn't open, visit: ${authUrl.toString()})\x1b[0m\n\n`);

  // Wait for the OAuth callback
  const code = await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => {
      server.close();
      reject(new Error("Login timed out (5 minutes)"));
    }, 300000);

    server.on("request", (req, res) => {
      const url = new URL(req.url, `http://localhost:${port}`);

      if (url.pathname === "/callback") {
        const callbackCode = url.searchParams.get("code");
        const callbackState = url.searchParams.get("state");

        if (callbackState !== state) {
          res.writeHead(400, { "content-type": "text/html" });
          res.end("<h1>Error: State mismatch</h1><p>Please try logging in again.</p>");
          clearTimeout(timeout);
          server.close();
          reject(new Error("OAuth state mismatch"));
          return;
        }

        if (!callbackCode) {
          const error = url.searchParams.get("error") || "No authorization code received";
          res.writeHead(400, { "content-type": "text/html" });
          res.end(`<h1>Error</h1><p>${error}</p>`);
          clearTimeout(timeout);
          server.close();
          reject(new Error(error));
          return;
        }

        res.writeHead(200, { "content-type": "text/html" });
        res.end(`<html><body style="font-family:system-ui;display:flex;justify-content:center;align-items:center;height:100vh;margin:0;background:#1a1a2e;color:#e0e0e0">
          <div style="text-align:center">
            <h1 style="color:#7c5cfc">Login successful!</h1>
            <p>You can close this tab and return to the terminal.</p>
          </div>
        </body></html>`);

        clearTimeout(timeout);
        server.close();
        resolve(callbackCode);
      } else {
        res.writeHead(404);
        res.end("Not found");
      }
    });
  });

  // Exchange authorization code for tokens
  process.stderr.write("Exchanging code for tokens...\n");

  const tokenBody = {
    grant_type: "authorization_code",
    code,
    redirect_uri: redirectUri,
    client_id: OAUTH_CLIENT_ID,
    code_verifier: verifier,
    state,
  };

  const tokenResp = await fetch(OAUTH_TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(tokenBody),
    signal: AbortSignal.timeout(15000),
  });

  if (!tokenResp.ok) {
    const text = await tokenResp.text().catch(() => "");
    throw new Error(`Token exchange failed (${tokenResp.status}): ${text}`);
  }

  const tokens = await tokenResp.json();

  // Fetch account info
  let accountInfo = {};
  try {
    const infoResp = await fetch("https://api.anthropic.com/api/oauth/claude_cli/roles", {
      headers: { "Authorization": `Bearer ${tokens.access_token}` },
      signal: AbortSignal.timeout(10000),
    });
    if (infoResp.ok) accountInfo = await infoResp.json();
  } catch { /* optional */ }

  // Determine subscription type from account info
  let subscriptionType = null;
  let rateLimitTier = null;
  const orgType = accountInfo?.organization?.organization_type;
  if (orgType === "claude_max") subscriptionType = "max";
  else if (orgType === "claude_pro") subscriptionType = "pro";
  else if (orgType) subscriptionType = orgType;

  // Parse scopes
  const scopes = tokens.scope ? tokens.scope.split(" ").filter(Boolean) : OAUTH_SCOPES.split(" ");

  // Save credentials
  const credsToSave = {
    claudeAiOauth: {
      accessToken: tokens.access_token,
      refreshToken: tokens.refresh_token,
      expiresAt: Date.now() + (tokens.expires_in || 3600) * 1000,
      scopes,
      subscriptionType,
      rateLimitTier,
    },
  };

  // Merge with existing keychain data (preserve other fields)
  const existing = readKeychainCredentials();
  if (existing) {
    Object.assign(credsToSave, existing, { claudeAiOauth: credsToSave.claudeAiOauth });
  }

  saveKeychainCredentials(credsToSave);

  process.stderr.write(`\n\x1b[32mLogin successful!\x1b[0m\n`);
  if (subscriptionType) {
    process.stderr.write(`Plan: ${subscriptionType}\n`);
  }
  if (accountInfo?.organization?.organization_name) {
    process.stderr.write(`Org: ${accountInfo.organization.organization_name}\n`);
  }
  process.stderr.write(`Scopes: ${scopes.join(", ")}\n`);
  process.stderr.write(`\nCredentials saved to ${credentialStoreLabel()}.\n`);
  process.stderr.write(`Run \x1b[1mcloclo\x1b[0m to start.\n`);
}

export function oauthLogout() {
  if (deleteCredentials(CLAUDE_CREDENTIALS_SERVICE)) {
    process.stderr.write(`Logged out. Credentials removed from ${credentialStoreLabel()}.\n`);
  } else {
    process.stderr.write(`No credentials found in ${credentialStoreLabel()}.\n`);
  }
}
