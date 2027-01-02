/**
 * nexusAgentRuns.js — /v1/agents/runs of 9Router: start and follow agent runs on a nexus-p2p gateway (NSR-7).
 *
 *   POST /v1/agents/runs                   start a run; "model" is nexus-p2p/<model>[#trust=...,engine=...]
 *   GET  /v1/agents/runs                   the caller's runs, newest first (?limit=1..200)
 *   GET  /v1/agents/runs/{id}              state, usage, final answer
 *   GET  /v1/agents/runs/{id}/events       event stream (Last-Event-ID or ?after=)
 *   GET  /v1/agents/runs/{id}/tools        tool calls and their outcome
 *   GET  /v1/agents/runs/{id}/artifacts    files the run kept
 *   GET/POST /v1/agents/runs/{id}/approvals  the write call that waits, and the decision
 *   POST /v1/agents/runs/{id}/cancel       stop the run
 *
 * 9Router follows every run it starts in the background: it writes each event's name to the console log and counts the
 * run's tokens in Usage when the run ends, also when the client has gone away.
 *
 * Trust boundaries: callers (9Router API keys, or no key on this machine), the operator's gateway, the local database.
 *
 * Security controls
 *   - Ownership: the gateway sees one key for all 9Router clients, so 9Router records which client started a run and
 *     answers 404 to every other one, also for approvals, which can let a tool change files (CWE-639, OWASP API1).
 *     Callers without a key count as one owner, "local"; src/dashboardGuard.js lets those in from this machine only.
 *   - The key's expiry, limits and model list apply to starting a run; an expired or paused key can do nothing.
 *   - No CORS headers, and POST needs application/json, so another site's page can't start or approve (CWE-352).
 *   - Ids, actions, query values and body fields are allow-listed; the gateway URL is checked by
 *     resolveNexusP2pBaseUrl; redirects are refused so the gateway key stays there (CWE-918).
 *   - Answers are read with a size limit (CWE-400). Prompts, answers and tool arguments are never logged (CWE-532).
 */
import { getProviderCredentials, isValidApiKey } from "../services/auth.js";
import { getKeyAccessContext, enforceKeyAccessResolved, extractClientApiKey } from "../services/keyAccess.js";
import { getModelInfo } from "../services/model.js";
import { checkAndRefreshToken } from "../services/tokenRefresh.js";
import { getSettings } from "@/lib/localDb";
import { getApiKeyByKey } from "@/lib/db/repos/apiKeysRepo.js";
import { makeKv } from "@/lib/db/helpers/kvStore.js";
import { saveRequestUsage } from "@/lib/usageDb.js";
import { resolveNexusP2pBaseUrl, selectorFromClientHeaders, NexusP2pSelectorError } from "open-sse/services/nexusP2p.js";
import { nexusP2pBearer } from "open-sse/services/nexusP2pAuth.js";
import {
  RUN_ACTIONS, RUN_ID_RE, RUN_END_STATES, buildRunRequest, checkRunFields, checkApproval, createEventReader,
} from "open-sse/services/nexusAgentRuns.js";
import { proxyAwareFetch } from "open-sse/utils/proxyFetch.js";
import * as log from "../utils/logger.js";

const PROVIDER = "nexus-p2p";
const TAG = "NEXUS-RUN";
const RUNS_PATH = "/v1/agents/runs";
const CALL_TIMEOUT_MS = 60_000;
const MAX_REQUEST_CHARS = 1 << 20; // the gateway takes at most 256 KiB of messages
const MAX_ANSWER_BYTES = 8 << 20;
const MAX_RUN_RECORDS = 1000;
const LIST_MAX = 200; // the gateway keeps at most 200 runs per key
/** A run lasts at most one hour on the gateway; the extra time covers its queue. */
const FOLLOW_MAX_MS = 70 * 60_000;
const FOLLOW_PAUSE_MS = 2_000;
const MAX_FOLLOWED = 64;

/** Run id -> { connectionId, owner, at }. Only 9Router's own ids are stored, never prompts or answers. */
const runs = makeKv("nexusAgentRuns");
let followed = 0;

const json = (status, body, headers = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...headers } });
const fail = (status, code, message) => json(status, { error: { message, type: status < 500 ? "invalid_request_error" : "api_error", code } });
const notFound = () => fail(404, "not_found", "No such agent run");

/**
 * Identify the caller. @returns {Promise<{ owner: string, apiKey: string|null, ctx: object|null } | { denied: Response }>}
 */
async function identify(request) {
  const apiKey = extractClientApiKey(request);
  const record = apiKey ? await getApiKeyByKey(apiKey) : null;
  const settings = await getSettings();
  // SECURITY: a paused or expired key is refused even where keys are optional, so it can't act as "local".
  if ((record || settings.requireApiKey) && !(await isValidApiKey(apiKey))) {
    log.warn("AUTH", "agent runs: missing or invalid API key");
    return { denied: fail(401, "invalid_api_key", "Missing or invalid API key") };
  }
  return { owner: record ? `key:${record.id}` : "local", apiKey, ctx: await getKeyAccessContext(request) };
}

/** Read a JSON request body. @throws {NexusP2pSelectorError} */
async function readJson(request) {
  // SECURITY: a cross-site form can't send this type without a preflight, which gets no CORS answer (CWE-352).
  if (!/^application\/json\s*(;|$)/i.test(request.headers.get("content-type") || "")) {
    throw new NexusP2pSelectorError("Send the request as application/json");
  }
  const text = await request.text();
  if (text.length > MAX_REQUEST_CHARS) throw new NexusP2pSelectorError("The request is larger than 1 MiB");
  try {
    return JSON.parse(text);
  } catch {
    throw new NexusP2pSelectorError("Invalid JSON body");
  }
}

/** One call to the gateway with the connection's key and proxy settings. */
async function callGateway(credentials, path, { method = "GET", headers = {}, body, signal } = {}) {
  const psd = credentials.providerSpecificData || {};
  return proxyAwareFetch(`${resolveNexusP2pBaseUrl(psd.baseUrl)}${path}`, {
    method,
    // NSR-8: a run can last longer than a signed-in connection's 5-minute token, so it is looked at before every call.
    headers: { Authorization: `Bearer ${nexusP2pBearer(await checkAndRefreshToken(PROVIDER, credentials))}`, ...(body ? { "Content-Type": "application/json" } : {}), ...headers },
    ...(body ? { body: JSON.stringify(body) } : {}),
    redirect: "error", // SECURITY: the gateway key never follows a redirect (CWE-918)
    signal: signal || AbortSignal.timeout(CALL_TIMEOUT_MS),
  }, {
    connectionProxyEnabled: psd.connectionProxyEnabled === true,
    connectionProxyUrl: psd.connectionProxyUrl || "",
    connectionNoProxy: psd.connectionNoProxy || "",
    vercelRelayUrl: psd.vercelRelayUrl || "",
    proxyPoolId: psd.connectionProxyPoolId || null,
    strictProxy: psd.strictProxy === true,
  });
}

/** Read a JSON answer of at most MAX_ANSWER_BYTES. @returns {Promise<object|null>} null when it is anything else. */
async function readAnswer(response) {
  const chunks = [];
  let size = 0;
  for await (const chunk of response.body || []) {
    size += chunk.length;
    if (size > MAX_ANSWER_BYTES) return null; // leaving the loop cancels the stream
    chunks.push(chunk);
  }
  try {
    const v = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    return v && typeof v === "object" ? v : null;
  } catch {
    return null;
  }
}

/** Pass a gateway answer on: its status and JSON, and Retry-After; no other header. */
async function relay(response, answer) {
  const body = answer === undefined ? await readAnswer(response) : answer;
  if (!body) return fail(502, "bad_gateway", "The gateway's answer could not be read");
  const retry = response.headers.get("retry-after");
  return json(response.status, body, retry && /^\d{1,6}$/.test(retry) ? { "Retry-After": retry } : {});
}

/** The connection a run was started on, or null when it was removed or switched off. */
async function connectionOf(connectionId) {
  const c = await getProviderCredentials(PROVIDER, null, null, { preferredConnectionId: connectionId });
  // SECURITY: never fall back to another account; its gateway would get a run id that isn't its own.
  return c?.connectionId === connectionId ? c : null;
}

/** Remember who started a run, and forget the oldest records past the limit. */
async function remember(id, record) {
  await runs.set(id, record);
  const all = Object.entries(await runs.getAll());
  if (all.length <= MAX_RUN_RECORDS) return;
  all.sort((a, b) => (a[1]?.at || 0) - (b[1]?.at || 0));
  for (const [old] of all.slice(0, all.length - MAX_RUN_RECORDS)) await runs.remove(old);
}

/**
 * Count a finished run's tokens once. The time is built from the run itself, and saveRequestUsage skips an entry that
 * has the same time, model, key and tokens, so seeing the same finished run again adds nothing.
 */
async function countUsage(run, connectionId, apiKey) {
  const u = run?.usage;
  if (!RUN_END_STATES.has(run?.state) || !Number.isSafeInteger(run.finished_at) || !Number.isSafeInteger(u?.prompt_tokens) || !Number.isSafeInteger(u?.completion_tokens)) return;
  if (u.prompt_tokens + u.completion_tokens <= 0) return;
  const ms = parseInt(run.id.slice(-4), 16) % 1000; // tells runs apart that end in the same second
  await saveRequestUsage({
    timestamp: new Date(run.finished_at * 1000 + ms).toISOString(),
    provider: PROVIDER, model: String(run.model), connectionId, apiKey, endpoint: RUNS_PATH,
    tokens: { prompt_tokens: u.prompt_tokens, completion_tokens: u.completion_tokens, total_tokens: u.prompt_tokens + u.completion_tokens },
    status: run.state === "completed" ? "success" : "error",
  });
}

const pause = (ms) => new Promise((resolve) => { setTimeout(resolve, ms).unref?.(); });

/**
 * Follow a run until it ends: log each event and count the tokens. Never throws. Stops with the process; a run that
 * ends while 9Router is off is counted when its client next asks for it.
 */
async function follow(id, credentials, apiKey) {
  if (followed >= MAX_FOLLOWED) {
    log.warn(TAG, `run=${id} not followed: already following ${MAX_FOLLOWED} runs`);
    return;
  }
  followed++;
  const until = Date.now() + FOLLOW_MAX_MS;
  let after = 0;
  try {
    while (Date.now() < until) {
      try {
        const res = await callGateway(credentials, `${RUNS_PATH}/${id}/events?after=${after}`, { signal: AbortSignal.timeout(Math.max(1, until - Date.now())) });
        if (res.ok) {
          const read = createEventReader(({ seq, type }) => {
            if (seq <= after) return;
            after = seq;
            log.info(TAG, `run=${id} #${seq} ${type}`);
          });
          const decoder = new TextDecoder();
          for await (const chunk of res.body) read(decoder.decode(chunk, { stream: true }));
        } else {
          await res.body?.cancel?.();
        }
      } catch { /* the connection broke: look at the run's state, then try again */ }
      const res = await callGateway(credentials, `${RUNS_PATH}/${id}`).catch(() => null);
      if (res && [401, 403, 404].includes(res.status)) return;
      const run = res?.ok ? await readAnswer(res).catch(() => null) : null;
      if (run?.id === id && RUN_END_STATES.has(run.state)) {
        await countUsage(run, credentials.connectionId, apiKey);
        return;
      }
      await pause(FOLLOW_PAUSE_MS);
    }
  } catch {
    log.warn(TAG, `run=${id} following stopped`);
  } finally {
    followed--;
  }
}

/** Turn a refusal into a 400, and an unreachable gateway into a 502 without details (CWE-209). */
async function guarded(work) {
  try {
    return await work();
  } catch (err) {
    if (err instanceof NexusP2pSelectorError) return fail(err.status, "invalid_request", err.message);
    log.error(TAG, `gateway call failed: ${err?.name || "Error"}`);
    return fail(502, "bad_gateway", "The gateway could not be reached");
  }
}

/** POST /v1/agents/runs */
export function handleRunCreate(request) {
  return guarded(async () => {
    const who = await identify(request);
    if (who.denied) return who.denied;
    const body = await readJson(request);
    checkRunFields(body);
    const { provider, model } = typeof body.model === "string" && body.model ? await getModelInfo(body.model) : {};
    const refused = await enforceKeyAccessResolved(who.ctx, body.model, provider, model);
    if (refused) return refused;
    if (provider !== PROVIDER) return fail(400, "invalid_model", "Agent runs need a NEXUS P2P Network model, such as nexus-p2p/<model>");
    const clientSelector = selectorFromClientHeaders(Object.fromEntries(request.headers));

    // A project lives on one gateway. With several connections, a 404 means "not here", and nothing was started.
    const tried = new Set();
    let missing = null;
    for (;;) {
      const credentials = await getProviderCredentials(PROVIDER, tried, model);
      if (!credentials || credentials.allRateLimited) {
        return missing || fail(503, "no_connection", "No NEXUS P2P Network connection is available");
      }
      const out = buildRunRequest(body, model, credentials, clientSelector);
      const response = await callGateway(credentials, RUNS_PATH, { method: "POST", ...out });
      const answer = await readAnswer(response);
      if (response.status === 404) {
        missing = await relay(response, answer);
        tried.add(credentials.connectionId);
        continue;
      }
      if (!response.ok) return relay(response, answer);
      if (!RUN_ID_RE.test(String(answer?.id))) return fail(502, "bad_gateway", "The gateway's answer could not be read");
      try {
        await remember(answer.id, { connectionId: credentials.connectionId, owner: who.owner, at: Date.now() });
      } catch {
        // Without a record nobody could follow, approve or stop the run, so it must not go on.
        await callGateway(credentials, `${RUNS_PATH}/${answer.id}/cancel`, { method: "POST" }).then((r) => r.body?.cancel?.()).catch(() => {});
        return fail(500, "not_saved", "The run could not be saved, so it was stopped");
      }
      log.info(TAG, `run=${answer.id} started`);
      void follow(answer.id, credentials, who.apiKey);
      return relay(response, answer);
    }
  });
}

/** GET /v1/agents/runs: the caller's runs over all connections. */
export function handleRunList(request) {
  return guarded(async () => {
    const who = await identify(request);
    if (who.denied) return who.denied;
    const raw = new URL(request.url).searchParams.get("limit");
    const limit = raw === null ? 50 : /^\d{1,3}$/.test(raw) ? Number(raw) : 0;
    if (limit < 1 || limit > LIST_MAX) throw new NexusP2pSelectorError(`limit must be a whole number from 1 to ${LIST_MAX}`);
    // SECURITY: only ids recorded for this caller pass the filter (CWE-639).
    const mine = new Map(Object.entries(await runs.getAll()).filter(([, r]) => r?.owner === who.owner));
    const lists = await Promise.all([...new Set([...mine.values()].map((r) => r.connectionId))].map(async (connectionId) => {
      try {
        const credentials = await connectionOf(connectionId);
        const response = credentials && await callGateway(credentials, `${RUNS_PATH}?limit=${LIST_MAX}`);
        if (!response?.ok) return null;
        const list = (await readAnswer(response))?.data;
        return Array.isArray(list) ? list.filter((r) => mine.get(r?.id)?.connectionId === connectionId) : null;
      } catch {
        return null;
      }
    }));
    const data = lists.flatMap((l) => l || []).sort((a, b) => (b.created_at || 0) - (a.created_at || 0)).slice(0, limit);
    // "incomplete" says that a gateway didn't answer, so a short list isn't taken for the whole one.
    return json(200, { object: "list", data, ...(lists.includes(null) ? { incomplete: true } : {}) });
  });
}

/**
 * Everything under /v1/agents/runs/{id}.
 * @param {Request} request
 * @param {string} id - run id from the path.
 * @param {string} [action] - "" for the run itself, or one of RUN_ACTIONS.
 */
export function handleRunCall(request, id, action = "") {
  return guarded(async () => {
    const who = await identify(request);
    if (who.denied) return who.denied;
    if (!Object.hasOwn(RUN_ACTIONS, action)) return fail(404, "not_found", "Not found");
    if (!RUN_ACTIONS[action].includes(request.method)) return fail(405, "method_not_allowed", "Method not allowed");
    const record = RUN_ID_RE.test(id) ? await runs.get(id) : null;
    // SECURITY: another client's run and an unknown id get the same answer (CWE-639, CWE-204).
    if (!record || record.owner !== who.owner) return notFound();
    const credentials = await connectionOf(record.connectionId);
    if (!credentials) return fail(503, "no_connection", "The connection this run was started on is not available");

    const path = `${RUNS_PATH}/${id}${action ? `/${action}` : ""}`;
    if (action === "events") {
      const after = request.headers.get("last-event-id") ?? new URL(request.url).searchParams.get("after") ?? "0";
      if (!/^\d{1,9}$/.test(after)) throw new NexusP2pSelectorError("Last-Event-ID and after must be a whole number");
      const response = await callGateway(credentials, `${path}?after=${after}`, { signal: request.signal });
      if (!response.ok) return relay(response);
      return new Response(response.body, {
        status: 200,
        headers: { "Content-Type": "text/event-stream", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "X-Accel-Buffering": "no" },
      });
    }
    const body = action === "approvals" && request.method === "POST" ? checkApproval(await readJson(request)) : undefined;
    // Cancelling has no body, but still asks for the JSON type that keeps other sites' forms out (CWE-352).
    if (action === "cancel" && !/^application\/json/i.test(request.headers.get("content-type") || "")) {
      throw new NexusP2pSelectorError("Send the request as application/json");
    }
    const response = await callGateway(credentials, path, { method: request.method, body });
    const answer = await readAnswer(response);
    if (request.method === "POST") log.info(TAG, `run=${id} ${action} -> ${response.status}`); // decisions are audited (NIST AU-2)
    if (action === "" && response.ok && answer?.id === id) await countUsage(answer, record.connectionId, who.apiKey);
    return relay(response, answer);
  });
}
