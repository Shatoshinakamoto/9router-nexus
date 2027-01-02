/**
 * nexusP2pAuth.js — signing in to a nexus-p2p gateway with a universal account instead of a pasted key (NSR-8).
 *
 * Purpose: everything that talks to the account service ("home") and to the gateway's sign-in lookup: build the sign-in
 * address, turn the code into tokens, renew them, and sign out. The browser part is in src/lib/oauth/utils/nexusP2pSignIn.js.
 *
 * Inputs / trust boundary: the gateway's and the account service's answers (untrusted JSON), and addresses the dashboard
 * user typed or confirmed. Outputs: an access token for exactly one gateway (5 minutes) and a refresh token that changes
 * at every use.
 *
 * Security controls:
 *   - OAuth 2.0 code flow with PKCE S256 for a public client; no client secret exists (RFC 7636, RFC 8252, ASVS V51).
 *   - https only, except on this machine; no redirects followed, so a token never reaches another host (CWE-319, CWE-601).
 *   - Answers are limited in size and time and every field is checked before use (CWE-20, CWE-770).
 *   - Only the scopes 9Router needs are requested: chat and missions (NIST AC-6).
 *   - A renewed token is remembered, so a request that still holds the older one never sends it again. The account service
 *     treats an old refresh token as stolen and ends the session (RFC 9700 4.14.2).
 *   - Tokens are never logged and never appear in an error text (CWE-532, CWE-209).
 *
 * Dependencies: none beyond the platform's fetch and crypto. Docs: docs/features/nexus-p2p-network.md.
 */
import { createHash, randomBytes } from "node:crypto";
import { NexusP2pSelectorError, resolveNexusP2pBaseUrl } from "./nexusP2p.js";

/** Built-in public client of the account service (its internal/accounts/config.go lists it). */
export const NEXUS_SIGN_IN_CLIENT = "9router";
export const NEXUS_SIGN_IN_SCOPES = "chat missions";
const GATEWAY_ID_RE = /^[a-z0-9][a-z0-9._:-]{2,127}$/;
const TOKEN_RE = /^[\x21-\x7e]{16,8192}$/;
const MAX_ANSWER_CHARS = 32 * 1024;
const CALL_TIMEOUT_MS = 15_000;
const MAX_SERVICES = 8;
// Longer than any request can hold an old token, bounded in number.
const RENEWED_KEEP_MS = 24 * 60 * 60 * 1000;
const MAX_RENEWED = 500;
const STILL_GOOD_MS = 30_000;

// On globalThis because Next.js may load this module once per route bundle; two copies would each renew the same token.
const renewed = (globalThis.__nexusP2pRenewed ??= new Map());
const running = (globalThis.__nexusP2pRenewing ??= new Map());

const digest = (token) => createHash("sha256").update(token).digest("hex");

/** The Bearer credential of a connection: its pasted key, else the access token of its sign-in. */
export function nexusP2pBearer(credentials) {
  return credentials?.apiKey || credentials?.accessToken || "";
}

/** @returns {string} the gateway id. @throws {NexusP2pSelectorError} when it is not one (CWE-20). */
export function checkGatewayId(value) {
  const id = typeof value === "string" ? value.trim() : "";
  if (!GATEWAY_ID_RE.test(id)) throw new NexusP2pSelectorError("The gateway id must be 3 to 128 characters of a-z, 0-9, '.', '_', ':' and '-'");
  return id;
}

/** Same address rules as for a gateway: https unless on this machine, no user name, no query. */
export function checkAccountService(value) {
  if (typeof value !== "string" || !value.trim()) throw new NexusP2pSelectorError("The address of the account service is missing");
  try {
    return resolveNexusP2pBaseUrl(value);
  } catch (err) {
    throw new NexusP2pSelectorError(String(err.message).replace("nexus-p2p gateway URL", "The account service address"));
  }
}

/** Read a JSON object of limited size. @returns {Promise<object|null>} null for anything else. */
async function readObject(response) {
  let text = "";
  const decoder = new TextDecoder();
  for await (const chunk of response.body || []) {
    text += decoder.decode(chunk, { stream: true });
    if (text.length > MAX_ANSWER_CHARS) return null; // leaving the loop cancels the stream
  }
  try {
    const v = JSON.parse(text);
    return v && typeof v === "object" && !Array.isArray(v) ? v : null;
  } catch {
    return null;
  }
}

/**
 * Ask a gateway which account services it trusts and what its id is (GET /v1/sign-in, no credential).
 *
 * SECURITY: the answer is only the gateway's claim. A hostile gateway could name another gateway's id to be handed a
 * token meant for that one (CWE-441), so the dashboard shows id and account service and waits for the person's yes.
 * @returns {Promise<{ gatewayId: string, accountServices: string[] }>}
 * @throws {NexusP2pSelectorError} with a text for the person.
 */
export async function lookUpSignIn(baseUrl, doFetch = fetch) {
  const base = resolveNexusP2pBaseUrl(baseUrl);
  let res;
  try {
    res = await doFetch(`${base}/v1/sign-in`, { redirect: "error", signal: AbortSignal.timeout(CALL_TIMEOUT_MS) });
  } catch {
    throw new NexusP2pSelectorError("The gateway could not be reached");
  }
  const info = res.ok ? await readObject(res) : (await res.body?.cancel?.(), null);
  if (!info) throw new NexusP2pSelectorError("This gateway does not offer account sign-in. Use an API key, or enter its id and account service yourself");
  const services = [];
  for (const s of Array.isArray(info.account_services) ? info.account_services.slice(0, MAX_SERVICES) : []) {
    try { services.push(checkAccountService(s)); } catch { /* not a usable address: leave it out */ }
  }
  if (!services.length) throw new NexusP2pSelectorError("The gateway named no usable account service");
  return { gatewayId: checkGatewayId(info.gateway_id), accountServices: services };
}

/** @returns {{ verifier: string, challenge: string, state: string }} fresh PKCE and state values from the CSPRNG. */
export function newSignInSecrets() {
  const verifier = randomBytes(32).toString("base64url");
  return { verifier, challenge: createHash("sha256").update(verifier).digest("base64url"), state: randomBytes(32).toString("base64url") };
}

/** The address to open in the browser. */
export function signInUrl({ accountService, redirectUri, state, challenge }) {
  return `${accountService}/authorize?${new URLSearchParams({
    client_id: NEXUS_SIGN_IN_CLIENT, redirect_uri: redirectUri, response_type: "code", state,
    scope: NEXUS_SIGN_IN_SCOPES, code_challenge: challenge, code_challenge_method: "S256",
  })}`;
}

/** POST a form to the account service. @returns {Promise<{ status: number, data: object|null }>} */
async function post(accountService, path, form) {
  const res = await fetch(`${checkAccountService(accountService)}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
    body: new URLSearchParams({ client_id: NEXUS_SIGN_IN_CLIENT, ...form }).toString(),
    redirect: "error", // SECURITY: codes and refresh tokens never follow a redirect (CWE-601)
    signal: AbortSignal.timeout(CALL_TIMEOUT_MS),
  });
  return { status: res.status, data: await readObject(res) };
}

/** Keep the checked fields of a token answer. @returns {object|null} null when it is no answer for this gateway. */
function readTokens(data, gatewayId) {
  if (!TOKEN_RE.test(data?.access_token || "") || !TOKEN_RE.test(data?.refresh_token || "")) return null;
  // SECURITY: a token for another gateway would only be refused there; don't keep it (CWE-345).
  if (data.audience !== undefined && data.audience !== gatewayId) return null;
  const life = Number(data.expires_in);
  return { accessToken: data.access_token, refreshToken: data.refresh_token, expiresIn: Number.isSafeInteger(life) && life > 0 && life <= 86_400 ? life : 300 };
}

/**
 * Turn a sign-in code into tokens for one gateway.
 * @returns {Promise<{ accessToken: string, refreshToken: string, expiresIn: number, accountId: string }>}
 * @throws {NexusP2pSelectorError} fixed texts only.
 */
export async function exchangeSignInCode({ accountService, gatewayId, code, verifier, redirectUri }) {
  let answer;
  try {
    answer = await post(accountService, "/token", { grant_type: "authorization_code", code, code_verifier: verifier, redirect_uri: redirectUri, resource: gatewayId });
  } catch {
    throw new NexusP2pSelectorError("The account service could not be reached");
  }
  const { status, data } = answer;
  if (status === 200 && data?.password_change_required === true && !data.access_token) {
    await revokeRefreshToken(accountService, data.refresh_token);
    throw new NexusP2pSelectorError("The account still has its one-time password. Choose your own password first, then sign in again");
  }
  const tokens = status === 200 ? readTokens(data, gatewayId) : null;
  if (!tokens) {
    if (data?.error === "invalid_target") throw new NexusP2pSelectorError("The account service does not know this gateway id");
    throw new NexusP2pSelectorError("The account service refused the sign-in. Start again");
  }
  return { ...tokens, accountId: /^[\w-]{1,128}$/.test(data.account_id || "") ? data.account_id : "" };
}

/** Sign one 9Router connection out (RFC 7009). Never throws: signing out must not block removing a connection. */
export async function revokeRefreshToken(accountService, refreshToken) {
  if (!TOKEN_RE.test(refreshToken || "")) return false;
  try {
    return (await post(accountService, "/revoke", { token: latestOf(refreshToken)?.refreshToken || refreshToken })).status === 200;
  } catch {
    return false;
  }
}

/** The newest tokens that came from an older refresh token, or null when none are known. */
function latestOf(refreshToken) {
  let found = null;
  let next = refreshToken;
  for (let i = 0; i <= MAX_RENEWED; i++) {
    const r = renewed.get(digest(next));
    if (!r) break;
    found = r;
    next = r.refreshToken;
  }
  return found;
}

function rememberRenewed(old, tokens) {
  const now = Date.now();
  for (const [k, r] of renewed) if (now - r.at > RENEWED_KEEP_MS) renewed.delete(k);
  while (renewed.size >= MAX_RENEWED) renewed.delete(renewed.keys().next().value);
  renewed.set(digest(old), { ...tokens, at: now, expiresAt: now + tokens.expiresIn * 1000 });
}

/**
 * Renew the access token of a signed-in connection. Requests that hold the same or an older refresh token share one
 * renewal and get the newest tokens.
 * @param {object} credentials - refreshToken and providerSpecificData {accountService, gatewayId}.
 * @returns {Promise<object|null>} new tokens; {error: "invalid_grant"} when the person must sign in again; null when the
 *   account service could not answer now.
 */
export async function refreshNexusP2pToken(credentials, log) {
  const { accountService, gatewayId } = credentials?.providerSpecificData || {};
  if (!TOKEN_RE.test(credentials?.refreshToken || "") || !accountService || !gatewayId) return null;
  const latest = latestOf(credentials.refreshToken);
  if (latest && latest.expiresAt - Date.now() > STILL_GOOD_MS) {
    return { accessToken: latest.accessToken, refreshToken: latest.refreshToken, expiresIn: Math.floor((latest.expiresAt - Date.now()) / 1000) };
  }
  const token = latest?.refreshToken || credentials.refreshToken;
  const key = digest(token);
  let job = running.get(key);
  if (!job) {
    job = renew(accountService, gatewayId, token, log).finally(() => running.delete(key));
    running.set(key, job);
  }
  return job;
}

async function renew(accountService, gatewayId, token, log) {
  let answer;
  try {
    answer = await post(accountService, "/token", { grant_type: "refresh_token", refresh_token: token, resource: checkGatewayId(gatewayId) });
  } catch {
    log?.warn?.("TOKEN_REFRESH", "nexus-p2p: the account service could not be reached");
    return null;
  }
  const { status, data } = answer;
  const tokens = status === 200 ? readTokens(data, gatewayId) : null;
  if (tokens) {
    rememberRenewed(token, tokens);
    return tokens;
  }
  // SECURITY: the status only; the answer could repeat a token (CWE-532).
  log?.warn?.("TOKEN_REFRESH", `nexus-p2p: the account service answered ${status}`);
  return data?.error === "invalid_grant" ? { error: "invalid_grant" } : null;
}
