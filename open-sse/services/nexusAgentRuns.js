/**
 * nexusAgentRuns.js — request rules for agent runs of a nexus-p2p-network gateway (NSR-7).
 *
 * Purpose
 *   An agent run is a model that works on a gateway project in several steps with the project's tools. 9Router
 *   passes such runs on to the gateway's /v1/agents/runs. This module holds the parts without storage or network:
 *   which request fields may pass, how the model selector becomes run settings, and reading the event stream.
 *   The handler is src/sse/handlers/nexusAgentRuns.js.
 *
 * Inputs / trust boundaries
 *   - Request bodies come from 9Router API callers. Event streams come from the operator's gateway.
 *
 * Security controls
 *   - Allow-list of body fields (CWE-20). `connectors`, `tool_shares` and `parent_run` are refused: they act with
 *     what belongs to the gateway key itself (its signed-in accounts, its other runs), and that key is shared by
 *     every 9Router client (CWE-441, CWE-639). `spawn_agent` is refused because helper runs would have no owner here.
 *   - A selector part that agent runs can't follow is refused, not dropped: the caller would otherwise believe that
 *     the work runs in the tier they chose (CWE-636).
 *   - Event names and numbers are checked before they are logged (CWE-117); an endless line is cut off (CWE-400).
 *
 * Dependencies: nexusP2p.js only.
 */
import { NexusP2pSelectorError, splitModelSelector, parseSelector, mergeSelectors } from "./nexusP2p.js";

/** Run and approval calls that may be passed on: action name -> allowed methods ("" is the run itself). */
export const RUN_ACTIONS = {
  "": ["GET"],
  events: ["GET"],
  tools: ["GET"],
  approvals: ["GET", "POST"],
  cancel: ["POST"],
  artifacts: ["GET"],
};

/** Run ids as the gateway makes them (internal/agent/run_types.go RunIDRe). */
export const RUN_ID_RE = /^run_[0-9a-f]{32}$/;
export const RUN_END_STATES = new Set(["completed", "failed", "cancelled"]);

const RUN_FIELDS = new Set([
  "project_id", "model", "messages", "tools", "bundle", "max_steps", "max_tool_calls", "timeout_s", "approval_timeout_s",
  "keep_artifacts", "temperature", "max_tokens", "context", "os", "licence",
]);
const SHARED_KEY_FIELDS = new Set(["connectors", "connector_trust", "connector_approvals", "max_connector_calls", "tool_shares", "parent_run"]);
const APPROVAL_FIELDS = new Set(["approval_id", "decision", "arguments_sha256"]);
/** Engine lanes that a run can be bound to (the gateway's model_engine values). */
const RUN_ENGINES = new Set(["ollama", "nexus-proxy"]);

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

/**
 * Check a run request and turn the model's selector into the gateway's run settings.
 * @param {object} body - the caller's JSON body.
 * @param {string} model - provider-stripped model, which may hold "#selector".
 * @param {object} credentials - connection; providerSpecificData.p2pSelector holds its routing defaults.
 * @param {object} [clientSelector] - parsed X-P2P-* headers of the caller.
 * @returns {{ body: object, headers: Record<string, string> }} what to send to POST /v1/agents/runs.
 * @throws {NexusP2pSelectorError} with status 400 for anything not allowed. Texts never echo values (CWE-209).
 */
export function buildRunRequest(body, model, credentials, clientSelector = {}) {
  checkRunFields(body);
  const { model: bare, selector } = splitModelSelector(model);
  if (!bare) throw new NexusP2pSelectorError("An agent run needs a model name");
  const sel = mergeSelectors(parseSelector(credentials?.providerSpecificData?.p2pSelector || ""), clientSelector, parseSelector(selector));
  if (sel.tiers || sel.route || sel.mode || sel.distributed) {
    throw new NexusP2pSelectorError("The gateway chooses the tier of an agent run itself: remove tier, route, mode and distributed (also from the connection's routing defaults)");
  }
  const out = { ...body, model: bare };
  if (sel.engine && sel.engine !== "auto") {
    if (!RUN_ENGINES.has(sel.engine)) throw new NexusP2pSelectorError("An agent run takes engine auto, ollama or nexus-proxy");
    out.model_engine = sel.engine;
  }
  return { body: out, headers: sel.trust ? { "X-P2P-Trust": sel.trust } : {} };
}

/** Refuse anything but the allowed fields of a run request. @throws {NexusP2pSelectorError} */
export function checkRunFields(body) {
  if (!isObject(body)) throw new NexusP2pSelectorError("The request body must be a JSON object");
  for (const key of Object.keys(body)) {
    // SECURITY: these use the gateway key's own accounts and runs, which 9Router clients share (CWE-441).
    if (SHARED_KEY_FIELDS.has(key)) throw new NexusP2pSelectorError("connectors, tool_shares and parent_run can't be used through 9Router: every client here shares one gateway key");
    if (!RUN_FIELDS.has(key)) throw new NexusP2pSelectorError("The agent run request has an unknown field");
  }
  if (Array.isArray(body.tools) && body.tools.includes("spawn_agent")) {
    throw new NexusP2pSelectorError("spawn_agent can't be used through 9Router");
  }
}

/** Keep the three fields of an approval decision. @throws {NexusP2pSelectorError} */
export function checkApproval(body) {
  if (!isObject(body) || Object.keys(body).some((k) => !APPROVAL_FIELDS.has(k)) || Object.values(body).some((v) => typeof v !== "string")) {
    throw new NexusP2pSelectorError("An approval holds approval_id, decision and arguments_sha256 as text");
  }
  return body;
}

const EVENT_NAME_RE = /^[a-z][a-z_.]{0,63}$/;
const MAX_EVENT_LINE = 1 << 20;

/**
 * Make a reader for the gateway's event stream (server-sent events).
 * @param {(event: {seq: number, type: string}) => void} onEvent - called once per whole event with a valid name.
 * @returns {(text: string) => void} feed it decoded text in any split.
 * @throws {Error} when one line grows past 1 MiB (the caller then drops the stream).
 */
export function createEventReader(onEvent) {
  let rest = "";
  let seq = 0;
  let type = "";
  return (text) => {
    const lines = (rest + text).split("\n");
    rest = lines.pop();
    if (rest.length > MAX_EVENT_LINE) throw new Error("event line too long");
    for (const raw of lines) {
      const line = raw.endsWith("\r") ? raw.slice(0, -1) : raw;
      if (line === "") {
        // SECURITY: only a checked name and number reach the log, never event data (CWE-117, CWE-532).
        if (EVENT_NAME_RE.test(type)) onEvent({ seq, type });
        type = "";
      } else if (line.startsWith("id:")) {
        const n = Number(line.slice(3).trim());
        if (Number.isSafeInteger(n) && n > 0) seq = n;
      } else if (line.startsWith("event:")) {
        type = line.slice(6).trim();
      }
    }
  };
}
