/**
 * nexusP2p.js — routing selector + gateway URL rules for the `nexus-p2p` provider.
 *
 * Purpose
 *   9Router talks to a nexus-p2p-network gateway (an OpenAI-compatible endpoint that routes
 *   each request to a peer node). The gateway lets a caller steer routing with X-P2P-* request
 *   headers (tier ladder, engine lane, trust level, distributed pool). This module turns one
 *   short "selector" string into those headers so 9Router users can pick them without new UI:
 *
 *     nexus-p2p/qwen2.5:7b#tier=apex,engine=nexus-native,trust=trusted
 *
 *   The same grammar is used for the connection's saved defaults
 *   (providerSpecificData.p2pSelector) and for allow-listed X-P2P-* headers a 9Router client
 *   sends itself. Precedence: model suffix > client headers > connection defaults.
 *
 * Inputs / trust boundaries
 *   - Model string and client headers come from 9Router API callers (authenticated to 9Router,
 *     but still untrusted text). Connection defaults come from the dashboard (operator).
 *   - The gateway URL is operator-configured and is fetched server-side.
 *
 * Security controls
 *   - Allow-list parsing of every selector key and value; anything else is refused, never
 *     passed through (CWE-20, OWASP ASVS V5.1.3). Values are re-built from parsed tokens, so a
 *     header value can never carry CR/LF or other text from the caller (CWE-113).
 *   - Limits on selector length and tier count mirror the gateway's own limits
 *     (route_ladder.go: 8 steps, 256-byte header) so we fail early and closed.
 *   - Gateway URL: http(s) only, no userinfo, https required unless the host is loopback
 *     (NIST SC-8 transmission confidentiality; CWE-319). Blocks file:, data: etc. (CWE-918).
 *   - Error texts never echo the caller's value (avoids reflected content in logs/answers).
 *
 * Dependencies: none (standard URL only).
 */

/** Gateway default listen address (P2P-AI-Gateways/Go internal/gateway/config.go). */
export const NEXUS_P2P_DEFAULT_BASE_URL = "http://127.0.0.1:8080";

/** Character that separates the model name from the selector. `#` is not allowed in gateway
 * model names (api_models.go modelNameRe), so it can never collide with a real model id. */
export const SELECTOR_SEP = "#";

const MAX_SELECTOR_LEN = 200;
const MAX_TIERS = 8; // gateway maxRouteSteps
const MAX_ROUTE_HEADER = 256; // gateway maxRouteHeader
const TIER_RE = /^[A-Za-z0-9_-]{1,32}$/; // gateway clusterName regex, with a length cap

/** Engine lanes the gateway accepts in X-P2P-Engine-Policy (engine_routing.go parseEnginePolicy). */
export const ENGINES = ["auto", "ollama", "nexus", "nexus-proxy", "nexus-native", "nexus-slice", "mixed"];
/** Engines allowed inside a custom route step (route_ladder.go refuses auto and mixed there). */
const STEP_ENGINES = new Set(["ollama", "nexus", "nexus-proxy", "nexus-native", "nexus-slice"]);
const ROUTES = new Set(["climb-up", "climb-down"]);
const MODES = new Set(["climb", "tiered"]);
const TRUSTS = new Set(["public", "trusted", "private"]);

/** Client headers 9Router forwards (after validation) — lower-case, as Node presents them. */
const CLIENT_HEADER_KEYS = {
  "x-p2p-engine-policy": "engine",
  "x-p2p-mode": "mode",
  "x-p2p-trust": "trust",
};

/**
 * Error for a selector the gateway would refuse. `status` is the HTTP status to answer with.
 */
export class NexusP2pSelectorError extends Error {
  constructor(message) {
    super(message);
    this.name = "NexusP2pSelectorError";
    this.status = 400;
  }
}

/**
 * Split "model#selector" into its parts.
 * @param {string} model - provider-stripped model id, e.g. "qwen2.5:7b#tier=apex".
 * @returns {{ model: string, selector: string }} selector is "" when absent.
 */
export function splitModelSelector(model) {
  const s = typeof model === "string" ? model : "";
  const i = s.indexOf(SELECTOR_SEP);
  if (i < 0) return { model: s, selector: "" };
  return { model: s.slice(0, i), selector: s.slice(i + 1) };
}

/**
 * Parse a selector string into a normalized object.
 *
 * Grammar: comma-separated `key=value` items, or the bare word `distributed`.
 *   tier=NAME[|NAME...]  narrow to these VRAM tiers, tried in this order (max 8)
 *   engine=LANE          one of ENGINES
 *   route=climb-up|climb-down   try smaller (up) or larger (down) tiers first
 *   mode=climb|tiered    gateway routing mode for this request
 *   trust=public|trusted|private  minimum node trust (gateway can only raise it)
 *   distributed / pool=distributed   use the gateway's split-model ("distributed") pool
 *
 * @param {string} selector
 * @returns {{tiers?: string[], engine?: string, route?: string, mode?: string, trust?: string, distributed?: boolean}}
 * @throws {NexusP2pSelectorError} on any unknown key, bad value, duplicate or conflict.
 * Security: allow-list only; the error text never includes the input (CWE-20, CWE-117).
 */
export function parseSelector(selector) {
  const out = {};
  if (selector == null || selector === "") return out;
  if (typeof selector !== "string") throw new NexusP2pSelectorError("nexus-p2p selector must be text");
  const text = selector.trim();
  if (text === "") return out;
  // SECURITY: bound input size before any splitting (resource exhaustion, CWE-400).
  if (text.length > MAX_SELECTOR_LEN) throw new NexusP2pSelectorError(`nexus-p2p selector is longer than ${MAX_SELECTOR_LEN} characters`);
  for (const raw of text.split(",")) {
    const item = raw.trim();
    if (item === "") continue;
    if (item === "distributed") {
      setOnce(out, "distributed", true);
      continue;
    }
    const eq = item.indexOf("=");
    if (eq <= 0) throw new NexusP2pSelectorError("nexus-p2p selector items must be key=value");
    const key = item.slice(0, eq).trim().toLowerCase();
    const value = item.slice(eq + 1).trim();
    switch (key) {
      case "tier":
      case "tiers": {
        const tiers = value.split("|").map((t) => t.trim()).filter(Boolean);
        if (tiers.length === 0 || tiers.length > MAX_TIERS) throw new NexusP2pSelectorError(`nexus-p2p tier takes 1 to ${MAX_TIERS} names`);
        for (const t of tiers) {
          // SECURITY: tier names are allow-listed characters only (header-safe, CWE-113).
          if (!TIER_RE.test(t)) throw new NexusP2pSelectorError("nexus-p2p tier names use letters, digits, _ and - only");
        }
        if (new Set(tiers).size !== tiers.length) throw new NexusP2pSelectorError("nexus-p2p tier names repeat");
        setOnce(out, "tiers", tiers);
        break;
      }
      case "engine":
        if (!ENGINES.includes(value)) throw new NexusP2pSelectorError(`nexus-p2p engine must be one of ${ENGINES.join(", ")}`);
        setOnce(out, "engine", value);
        break;
      case "route":
        if (!ROUTES.has(value)) throw new NexusP2pSelectorError("nexus-p2p route must be climb-up or climb-down");
        setOnce(out, "route", value);
        break;
      case "mode":
        if (!MODES.has(value)) throw new NexusP2pSelectorError("nexus-p2p mode must be climb or tiered");
        setOnce(out, "mode", value);
        break;
      case "trust":
        if (!TRUSTS.has(value)) throw new NexusP2pSelectorError("nexus-p2p trust must be public, trusted or private");
        setOnce(out, "trust", value);
        break;
      case "pool":
        if (value !== "distributed") throw new NexusP2pSelectorError("nexus-p2p pool must be distributed");
        setOnce(out, "distributed", true);
        break;
      default:
        throw new NexusP2pSelectorError("nexus-p2p selector key must be tier, engine, route, mode, trust or pool");
    }
  }
  checkConflicts(out);
  return out;
}

function setOnce(obj, key, value) {
  if (Object.prototype.hasOwnProperty.call(obj, key)) throw new NexusP2pSelectorError(`nexus-p2p selector names ${key} twice`);
  obj[key] = value;
}

function checkConflicts(sel) {
  // A tier list is a custom route; it cannot also be a climb route.
  if (sel.tiers && sel.route) throw new NexusP2pSelectorError("nexus-p2p selector: use tier or route, not both");
  // The distributed pool is its own tier; naming other tiers with it is contradictory.
  if (sel.distributed && (sel.tiers || sel.route)) throw new NexusP2pSelectorError("nexus-p2p selector: distributed cannot be combined with tier or route");
}

/**
 * Merge selectors; later layers win key by key. Conflicts are re-checked on the result.
 * @param {...object} layers - parsed selectors, lowest precedence first.
 */
export function mergeSelectors(...layers) {
  const out = {};
  for (const layer of layers) {
    if (!layer) continue;
    // A higher layer that picks a tier list or route replaces the lower layer's choice of the other.
    if (layer.tiers) delete out.route;
    if (layer.route) delete out.tiers;
    if (layer.tiers || layer.route) delete out.distributed;
    if (layer.distributed) { delete out.tiers; delete out.route; }
    Object.assign(out, layer);
  }
  checkConflicts(out);
  return out;
}

/**
 * Read the allow-listed X-P2P-* headers a 9Router client sent, as a parsed selector.
 * X-P2P-Route and X-P2P-Cluster are read with the same grammar the gateway uses.
 * @param {Record<string, string|string[]>} rawHeaders - incoming request headers (lower-case keys).
 * @throws {NexusP2pSelectorError} on a bad value (fail closed rather than silently dropping).
 */
export function selectorFromClientHeaders(rawHeaders) {
  const h = rawHeaders || {};
  const parts = [];
  for (const [name, key] of Object.entries(CLIENT_HEADER_KEYS)) {
    const v = single(h[name]);
    if (v !== "") parts.push(`${key}=${v}`);
  }
  const route = single(h["x-p2p-route"]);
  if (route !== "") {
    if (ROUTES.has(route)) parts.push(`route=${route}`);
    else if (route.startsWith("custom:")) parts.push(`tier=${route.slice(7).split(",").map((s) => s.split("/")[0]).join("|")}`);
    else throw new NexusP2pSelectorError("X-P2P-Route must be climb-up, climb-down or custom:TIER[,TIER...]");
  }
  const cluster = single(h["x-p2p-cluster"]);
  if (cluster !== "") {
    if (cluster === "distributed") parts.push("distributed");
    // SECURITY: one tier name only; "|" or "," would smuggle in more selector items (CWE-20).
    else if (TIER_RE.test(cluster)) parts.push(`tier=${cluster}`);
    else throw new NexusP2pSelectorError("X-P2P-Cluster must be distributed or one tier name");
  }
  return parseSelector(parts.join(","));
}

function single(v) {
  if (Array.isArray(v)) {
    // SECURITY: a repeated header is ambiguous; refuse like the gateway does (trust.go).
    if (v.length > 1) throw new NexusP2pSelectorError("X-P2P-* routing headers must be sent once");
    v = v[0];
  }
  return typeof v === "string" ? v.trim() : "";
}

/**
 * Turn a parsed selector into gateway request headers.
 * @param {object} sel - from parseSelector/mergeSelectors.
 * @returns {Record<string,string>} header map (possibly empty).
 */
export function selectorToHeaders(sel) {
  const h = {};
  if (!sel) return h;
  if (sel.engine) h["X-P2P-Engine-Policy"] = sel.engine;
  if (sel.mode) h["X-P2P-Mode"] = sel.mode;
  if (sel.trust) h["X-P2P-Trust"] = sel.trust;
  if (sel.distributed) h["X-P2P-Cluster"] = "distributed";
  if (sel.route) h["X-P2P-Route"] = sel.route;
  if (sel.tiers) {
    // A gateway always reads one tier from X-P2P-Cluster (since NSR-14), but reads the custom route only when its
    // operator turned engine routing on. So one tier goes out both ways, and a list only as a route. A lane that is
    // allowed inside a step goes into each step, so the gateway applies tier AND lane together.
    if (sel.tiers.length === 1) h["X-P2P-Cluster"] = sel.tiers[0];
    const step = sel.engine && STEP_ENGINES.has(sel.engine) ? `/${sel.engine}` : "";
    const v = `custom:${sel.tiers.map((t) => t + step).join(",")}`;
    if (v.length > MAX_ROUTE_HEADER) throw new NexusP2pSelectorError("nexus-p2p tier list is too long");
    h["X-P2P-Route"] = v;
  }
  return h;
}

/**
 * Resolve every selector source for one request.
 * @param {string} model - provider-stripped model id, may hold "#selector".
 * @param {object} credentials - 9Router connection credentials (providerSpecificData, rawHeaders).
 * @returns {{ model: string, selector: object, headers: Record<string,string> }}
 * @throws {NexusP2pSelectorError}
 */
export function resolveNexusP2pRequest(model, credentials) {
  const split = splitModelSelector(model);
  if (!split.model) throw new NexusP2pSelectorError("nexus-p2p model name is empty");
  const defaults = parseSelector(credentials?.providerSpecificData?.p2pSelector || "");
  const fromClient = selectorFromClientHeaders(credentials?.rawHeaders);
  const fromModel = parseSelector(split.selector);
  const selector = mergeSelectors(defaults, fromClient, fromModel);
  return { model: split.model, selector, headers: selectorToHeaders(selector) };
}

/**
 * Validate and normalize the operator's gateway base URL.
 * @param {string} raw - e.g. "https://gw.example.net" or "http://127.0.0.1:8080/".
 * @returns {string} origin + path without trailing slash and without a trailing "/v1".
 * @throws {NexusP2pSelectorError}
 * Security: http(s) only, no embedded credentials, plain http only to loopback (CWE-319, CWE-918).
 */
export function resolveNexusP2pBaseUrl(raw) {
  const text = (typeof raw === "string" ? raw.trim() : "") || NEXUS_P2P_DEFAULT_BASE_URL;
  let u;
  try {
    u = new URL(text);
  } catch {
    throw new NexusP2pSelectorError("nexus-p2p gateway URL is not a valid URL");
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") throw new NexusP2pSelectorError("nexus-p2p gateway URL must be http or https");
  // SECURITY: credentials in the URL would be logged and sent on redirects; keys go in the API key field.
  if (u.username || u.password) throw new NexusP2pSelectorError("nexus-p2p gateway URL must not contain a user name or password");
  if (u.search || u.hash) throw new NexusP2pSelectorError("nexus-p2p gateway URL must not contain a query or fragment");
  // SECURITY: the API key travels in every request; plain http only where it never leaves the host.
  if (u.protocol === "http:" && !isLoopbackHost(u.hostname)) {
    throw new NexusP2pSelectorError("nexus-p2p gateway URL must use https unless it is on this machine (localhost)");
  }
  let path = u.pathname.replace(/\/+$/, "");
  if (path.endsWith("/v1")) path = path.slice(0, -3);
  return `${u.origin}${path}`;
}

function isLoopbackHost(host) {
  const h = host.replace(/^\[|\]$/g, "").toLowerCase();
  return h === "localhost" || h === "::1" || /^127(\.\d{1,3}){3}$/.test(h);
}

/**
 * Map the gateway's /v1/models answer to 9Router model rows. The gateway adds a `p2p` block
 * per model (clusters = tiers that have a peer serving it, engines = lanes, embeddings flag);
 * the tiers are put in the display name so the picker shows WHERE a model can run.
 * @param {object} data - parsed JSON from GET {gateway}/v1/models.
 * @param {object|null} [combos] - parsed JSON from GET {gateway}/v1/combos (NSR-4); null when the gateway is older
 *   than that route. The same gateways know the model name "auto", so it is offered only when combos were read.
 * @returns {Array<{id:string,name:string,kind?:string,p2p?:object}>}
 * Security: only string fields that pass the gateway's own model-name / tier allow-lists are
 * kept, so a hostile gateway cannot inject markup or control characters into the dashboard.
 */
export function normalizeNexusP2pModels(data, combos = null) {
  const rows = Array.isArray(data?.data) ? data.data : [];
  const MODEL_RE = /^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}$/; // gateway modelNameRe
  const out = [];
  const seen = new Set();
  for (const r of rows.slice(0, 2000)) {
    const id = typeof r?.id === "string" ? r.id : "";
    if (!MODEL_RE.test(id) || seen.has(id)) continue;
    seen.add(id);
    const tiers = (Array.isArray(r?.p2p?.clusters) ? r.p2p.clusters : []).filter((t) => typeof t === "string" && TIER_RE.test(t)).slice(0, 16);
    const engines = (Array.isArray(r?.p2p?.engines) ? r.p2p.engines : []).filter((e) => typeof e === "string" && ENGINES.includes(e)).slice(0, 8);
    const where = [tiers.length ? `tiers ${tiers.join(", ")}` : "", engines.length ? engines.join("/") : ""].filter(Boolean).join(" · ");
    out.push({
      id,
      name: where ? `${id} (${where})` : id,
      ...(r?.p2p?.embeddings === true ? { kind: "embedding" } : {}),
      p2p: { tiers, engines },
    });
  }
  if (combos && !seen.has("auto")) {
    seen.add("auto");
    out.unshift({ id: "auto", name: "Auto (the gateway picks the model)", p2p: { tiers: [], engines: [] } });
  }
  for (const c of (Array.isArray(combos?.data) ? combos.data : []).slice(0, MAX_COMBOS)) {
    const id = typeof c?.id === "string" ? c.id : "";
    if (!COMBO_ID_RE.test(id) || seen.has(id)) continue;
    seen.add(id);
    const n = Number.isInteger(c.models) && c.models > 0 && c.models < 1000 ? ` (${c.models} model${c.models === 1 ? "" : "s"})` : "";
    // The owner's description is free text, so it isn't used: the name built here holds only checked characters.
    out.push({ id, name: `Gateway combo ${id.slice("combo:".length)}${n}`, p2p: { tiers: [], engines: [] } });
  }
  if (!seen.has("combo:auto")) out.push({ id: "combo:auto", name: "Gateway auto combo", p2p: { tiers: [], engines: [] } });
  return [...out, ...nexusP2pVirtualModels(out)];
}

/** A combo id as the gateway writes it, and the most combos listed (a gateway allows 32 in each of its two setups). */
const COMBO_ID_RE = /^combo:[a-z0-9][a-z0-9-]{0,31}$/;
const MAX_COMBOS = 200;

/**
 * Read a gateway's catalogue: its models and, when it has the route, its combos (NSR-4).
 * @param {string} base - from resolveNexusP2pBaseUrl.
 * @param {string} apiKey - the connection's gateway key.
 * @param {typeof fetch} [doFetch] - for tests.
 * @returns {Promise<{models: object[]}|{error: string, status: number}>}
 * Security: redirects are refused so the key can't be sent on to another host (CWE-918); both calls have a time limit.
 */
export async function fetchNexusP2pCatalogue(base, apiKey, doFetch = fetch) {
  const get = (path) => doFetch(`${base}${path}`, {
    method: "GET",
    headers: { Authorization: `Bearer ${apiKey || ""}` },
    signal: AbortSignal.timeout(10000),
    redirect: "error",
  });
  // The combo list is an extra: an older gateway answers 404, and no failure of it may hide the models.
  const combos = get("/v1/combos").then((r) => (r.ok ? r.json() : null)).catch(() => null);
  const response = await get("/v1/models");
  if (!response.ok) return { error: `Failed to fetch models: ${response.status}`, status: response.status };
  return { models: normalizeNexusP2pModels(await response.json(), await combos) };
}

/** Most extra picker rows NSR-5 adds, so a large catalogue does not flood the model picker. */
const MAX_VIRTUAL_MODELS = 300;

/** Route-only picker rows for the gateway's auto combo (no tier needed). */
const VIRTUAL_ROUTES = Object.freeze([
  ["route=climb-up", "climb up the tiers"],
  ["route=climb-down", "climb down the tiers"],
  ["distributed", "split across the model pool"],
]);

/**
 * NSR-5: "virtual models" so clients that can only pick a model name from a list (no headers, no typing)
 * can still choose a tier or route: `<model>#tier=<T>` for each tier that serves a model, plus route rows
 * for the auto combo. Every id is built from values that already passed the allow-lists above, and the
 * selector part is re-checked by parseSelector when a request uses it.
 * @param {Array<{id:string,p2p?:{tiers:string[]}}>} rows normalized catalogue rows
 * @returns {Array<{id:string,name:string,virtual:true}>}
 */
export function nexusP2pVirtualModels(rows) {
  const out = [];
  for (const [sel, what] of VIRTUAL_ROUTES) out.push({ id: `combo:auto#${sel}`, name: `Gateway auto combo (${what})`, virtual: true });
  for (const r of rows || []) {
    if (r?.kind === "embedding") continue;
    for (const tier of r?.p2p?.tiers || []) {
      if (out.length >= MAX_VIRTUAL_MODELS) return out;
      out.push({ id: `${r.id}#tier=${tier}`, name: `${r.id} on tier ${tier}`, virtual: true });
    }
  }
  return out;
}

// ---- NSR-3: "served by" facts from a gateway answer -----------------------------------------------------------

/** Gateway answer headers kept for the request log, with the key each is stored under. */
const NETWORK_INFO_HEADERS = Object.freeze({
  "x-p2p-job-id": "jobId",
  "x-p2p-combo": "combo",
  "x-p2p-combo-model": "comboModel",
  "x-p2p-workspace-id": "workspaceId",
  "x-p2p-served-model": "servedModel", // NSR-13: what really answered, also for "auto" and combos
  "x-p2p-served-tier": "servedTier",
});
// SECURITY: gateway text goes into our own log and DB; allow-list the characters and cap the length so a hostile
// gateway can not inject log lines or bloat the store (CWE-117, CWE-400).
const NETWORK_INFO_VALUE = /^[A-Za-z0-9._:/@+=-]{1,128}$/;

/**
 * Pick the allow-listed "served by" facts from a nexus-p2p-network answer (NSR-3).
 * @param {Headers|undefined} headers upstream response headers
 * @param {object} [extra] more facts already checked by the caller (e.g. {engine}, {paid})
 * @returns {object|null} e.g. {jobId, combo, comboModel, engine}; null when there is nothing to keep
 */
export function networkInfoFromHeaders(headers, extra = {}) {
  const out = {};
  if (typeof headers?.get === "function") {
    for (const [name, key] of Object.entries(NETWORK_INFO_HEADERS)) {
      const v = headers.get(name);
      if (v && NETWORK_INFO_VALUE.test(v)) out[key] = v;
    }
  }
  for (const [k, v] of Object.entries(extra || {})) {
    if (v === undefined || v === null) continue;
    if (typeof v === "string") {
      if (NETWORK_INFO_VALUE.test(v)) out[k] = v;
    } else if (typeof v === "object") {
      out[k] = v;
    }
  }
  return Object.keys(out).length ? out : null;
}

/** The engine kind a gateway names in a non-stream answer body ("served_model_engine"), if well formed. */
export function servedEngineOf(body) {
  const v = body && typeof body === "object" ? body.served_model_engine : undefined;
  return typeof v === "string" && /^[a-z0-9_-]{1,32}$/.test(v) ? v : undefined;
}
