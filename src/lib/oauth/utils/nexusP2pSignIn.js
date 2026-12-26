/**
 * nexusP2pSignIn.js — the browser half of signing in to a nexus-p2p gateway (NSR-8).
 *
 * Purpose: hold one sign-in attempt from "open the browser" to "connection saved". Each attempt has its own small HTTP
 * listener on 127.0.0.1 with a random port, which the account service sends the browser back to (RFC 8252 7.3). When
 * 9Router runs on another computer the browser can't reach that listener; then the person pastes the address instead.
 *
 * Inputs / trust boundary: the callback request (any local program or web page can send one) and the pasted address.
 * Outputs: a saved "nexus-p2p" connection with authType "oauth". The dashboard only learns state, status and error text.
 *
 * Security controls:
 *   - The state value (256 random bits) must match and the issuer (RFC 9207) must be the chosen account service, so a
 *     code from another sign-in or another server is refused (CWE-352, CWE-346).
 *   - Listener on the loopback address only; the Host header must name it (DNS rebinding, CWE-350).
 *   - One use per attempt, ten minutes, at most five attempts at a time (CWE-294, CWE-613, CWE-770).
 *   - The code verifier and the tokens stay on the server. The result page has fixed texts, no script and a strict CSP.
 * Dependencies: Node's http module and the connection store.
 */
import http from "node:http";
import { timingSafeEqual } from "node:crypto";
import { NexusP2pSelectorError, resolveNexusP2pBaseUrl } from "open-sse/services/nexusP2p.js";
import {
  NEXUS_SIGN_IN_SCOPES, checkAccountService, checkGatewayId, exchangeSignInCode, newSignInSecrets, revokeRefreshToken, signInUrl,
} from "open-sse/services/nexusP2pAuth.js";
import { createProviderConnection, getProviderConnectionById, getProviderConnections, updateProviderConnection } from "@/models";

const PROVIDER = "nexus-p2p";
const CALLBACK_PATH = "/callback";
const ATTEMPT_MS = 10 * 60 * 1000;
const MAX_ATTEMPTS = 5;
const GATEWAY_TIMEOUT_MS = 15_000;
const CODE_RE = /^[\x21-\x7e]{8,512}$/;

// On globalThis: Next.js may load this module once per route bundle, and the listener must find the attempt.
const attempts = (globalThis.__nexusP2pSignIns ??= new Map());

const same = (a, b) => {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && timingSafeEqual(x, y);
};

function page(res, status, title, text) {
  res.writeHead(status, {
    "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff", "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    Connection: "close",
  });
  // SECURITY: title and text are always our own fixed sentences; nothing from the request is shown (CWE-79).
  res.end(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>${title}</title></head><body><h1>${title}</h1><p>${text}</p></body></html>`);
}

function closeListener(a) {
  a.server?.close();
  a.server = null;
}

/** Drop attempts whose time is over. */
function prune() {
  const now = Date.now();
  for (const [state, a] of attempts) {
    if (now - a.at < ATTEMPT_MS) continue;
    closeListener(a);
    attempts.delete(state);
  }
}

/**
 * Start an attempt: open the listener and return the address for the browser.
 * @param {{ baseUrl: string, gatewayId: string, accountService: string, reconnectConnectionId?: string }} input - what
 *   the person confirmed in the dashboard.
 * @returns {Promise<{ state: string, authUrl: string }>}
 * @throws {NexusP2pSelectorError}
 */
export async function beginSignIn(input) {
  prune();
  if (attempts.size >= MAX_ATTEMPTS) throw new NexusP2pSelectorError("Too many sign-ins are open. Cancel one or wait ten minutes");
  const a = {
    baseUrl: resolveNexusP2pBaseUrl(input.baseUrl), gatewayId: checkGatewayId(input.gatewayId),
    accountService: checkAccountService(input.accountService), reconnect: input.reconnectConnectionId || null,
    ...newSignInSecrets(), status: "pending", at: Date.now(),
  };
  if (a.reconnect && (await getProviderConnectionById(String(a.reconnect)))?.provider !== PROVIDER) {
    throw new NexusP2pSelectorError("The connection to sign in again was not found");
  }
  const server = http.createServer((req, res) => { void onCallback(a, req, res); });
  server.headersTimeout = 10_000;
  server.requestTimeout = 10_000;
  await new Promise((resolve, reject) => {
    server.once("error", () => reject(new NexusP2pSelectorError("9Router could not open a local port for the sign-in")));
    server.listen(0, "127.0.0.1", resolve);
  });
  server.unref(); // an open attempt must not keep the process alive
  a.server = server;
  a.host = `127.0.0.1:${server.address().port}`;
  a.redirectUri = `http://${a.host}${CALLBACK_PATH}`;
  attempts.set(a.state, a);
  setTimeout(prune, ATTEMPT_MS + 1000).unref();
  return { state: a.state, authUrl: signInUrl(a) };
}

async function onCallback(a, req, res) {
  // SECURITY: another host name pointing at 127.0.0.1 is refused (CWE-350).
  if (req.method !== "GET" || req.headers.host !== a.host) return page(res, 400, "Sign-in", "This address can't be used.");
  const url = new URL(req.url, `http://${a.host}`);
  if (url.pathname !== CALLBACK_PATH) return page(res, 404, "Sign-in", "There is nothing here.");
  if (!same(url.searchParams.get("state") || "", a.state)) {
    // A stray or forged request must not end the real attempt.
    return page(res, 400, "Sign-in", "This answer does not belong to the open sign-in.");
  }
  await complete(a, url.searchParams);
  if (a.status === "done") return page(res, 200, "Signed in", "9Router is connected. You can close this window.");
  if (a.status === "working") return page(res, 200, "Signing in", "9Router is working on it. You can close this window.");
  return page(res, 200, "Not signed in", "The sign-in did not work. 9Router shows the reason.");
}

/**
 * Finish with an address the person pasted (their browser runs on another computer than 9Router).
 * @returns {Promise<object>} the attempt's public status.
 */
export async function finishWithAddress(state, address) {
  const a = find(state);
  let url;
  try {
    url = new URL(String(address).trim());
  } catch {
    throw new NexusP2pSelectorError("That is not a web address. Copy the whole address from the browser");
  }
  if (`${url.origin}${url.pathname}` !== a.redirectUri || !same(url.searchParams.get("state") || "", a.state)) {
    throw new NexusP2pSelectorError("That address does not belong to this sign-in");
  }
  await complete(a, url.searchParams);
  return signInStatus(state);
}

/** Exchange the code, try the gateway and save the connection. Sets a.status; never throws. */
async function complete(a, params) {
  if (a.status !== "pending") return; // SECURITY: one use; a reload can't replay the code (CWE-294)
  a.status = "working";
  let tokens = null;
  try {
    // SECURITY: RFC 9207. A code of another server is never sent to this one (mix-up attack).
    let issuer = null;
    try { issuer = checkAccountService(params.get("iss")); } catch { /* missing or not an address */ }
    if (issuer !== a.accountService) throw new NexusP2pSelectorError("The answer came from another account service than the one you chose");
    if (params.get("error")) throw new NexusP2pSelectorError("The sign-in was refused or cancelled in the browser");
    const code = params.get("code") || "";
    if (!CODE_RE.test(code)) throw new NexusP2pSelectorError("The answer of the account service has no code");
    tokens = await exchangeSignInCode({ accountService: a.accountService, gatewayId: a.gatewayId, code, verifier: a.verifier, redirectUri: a.redirectUri });
    await tryGateway(a.baseUrl, tokens.accessToken);
    a.connectionId = await save(a, tokens);
    a.status = "done";
  } catch (err) {
    if (tokens) await revokeRefreshToken(a.accountService, tokens.refreshToken); // leave no unused session behind
    a.status = "error";
    // SECURITY: our own fixed texts only (CWE-209).
    a.error = err instanceof NexusP2pSelectorError ? err.message : "The connection could not be saved";
  }
  a.verifier = "";
  // Not before the answer page is sent: close() lets open requests finish.
  closeListener(a);
}

/** One call with the new token, so a gateway that does not take it is found now and not at the first request. */
async function tryGateway(baseUrl, accessToken) {
  let res;
  try {
    res = await fetch(`${baseUrl}/v1/models`, {
      headers: { Authorization: `Bearer ${accessToken}` }, redirect: "error", signal: AbortSignal.timeout(GATEWAY_TIMEOUT_MS),
    });
  } catch {
    throw new NexusP2pSelectorError("The gateway could not be reached");
  }
  await res.body?.cancel?.();
  if (!res.ok) throw new NexusP2pSelectorError(`The gateway did not accept the sign-in (HTTP ${res.status}). Check its id and its account service`);
}

/** Save the tokens: on the connection being renewed, on the same account's connection, or as a new one. */
async function save(a, { accountId, ...tokens }) {
  const fields = {
    ...tokens, scope: NEXUS_SIGN_IN_SCOPES, testStatus: "active",
    expiresAt: new Date(Date.now() + tokens.expiresIn * 1000).toISOString(), lastRefreshAt: new Date().toISOString(),
  };
  const place = { baseUrl: a.baseUrl, accountService: a.accountService, gatewayId: a.gatewayId, accountId };
  const signedIn = (await getProviderConnections({ provider: PROVIDER })).filter((c) => c.authType === "oauth");
  const old = a.reconnect
    ? signedIn.find((c) => c.id === a.reconnect)
    : accountId && signedIn.find((c) => Object.keys(place).every((k) => c.providerSpecificData?.[k] === place[k]));
  if (a.reconnect && !old) throw new NexusP2pSelectorError("Only a signed-in connection can be signed in again");
  if (old) {
    await updateProviderConnection(old.id, { ...fields, providerSpecificData: { ...old.providerSpecificData, ...place } });
    // The replaced session is of no use any more; end it at the service that made it.
    void revokeRefreshToken(old.providerSpecificData?.accountService, old.refreshToken);
    return old.id;
  }
  const created = await createProviderConnection({
    provider: PROVIDER, authType: "oauth", name: `${new URL(a.baseUrl).host} (signed in)`, ...fields, providerSpecificData: place,
  });
  return created.id;
}

function find(state) {
  prune();
  const a = typeof state === "string" ? attempts.get(state) : null;
  if (!a) throw new NexusP2pSelectorError("This sign-in is over. Start again");
  return a;
}

/** What the dashboard may know. A finished attempt is forgotten after it was read once. */
export function signInStatus(state) {
  const a = find(state);
  if (a.status === "done" || a.status === "error") attempts.delete(state);
  return { status: a.status === "working" ? "pending" : a.status, ...(a.error ? { error: a.error } : {}), ...(a.connectionId ? { connectionId: a.connectionId } : {}) };
}

/** Forget an attempt and close its listener. */
export function cancelSignIn(state) {
  const a = typeof state === "string" ? attempts.get(state) : null;
  if (!a) return;
  closeListener(a);
  attempts.delete(state);
}
