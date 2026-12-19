/**
 * nexus-p2p.js — executor for a nexus-p2p-network gateway.
 *
 * The gateway speaks the OpenAI Chat Completions API, so this executor reuses DefaultExecutor and
 * only changes three things:
 *   1. URL: the operator's gateway URL (providerSpecificData.baseUrl) + /v1/chat/completions.
 *   2. Body: the "#selector" suffix is removed from `model` before it leaves 9Router.
 *   3. Headers: the selector (tier / engine / route / mode / trust / distributed) becomes the
 *      gateway's X-P2P-* routing headers (services/nexusP2p.js).
 *
 * Trust boundaries: model string + client headers (9Router callers), gateway URL (operator).
 * Security: a bad selector or URL is answered locally with HTTP 400 and never reaches the
 * gateway (fail closed, CWE-20); routing header values are rebuilt from allow-listed tokens
 * (CWE-113); plain http is refused for non-loopback gateways (CWE-319). The API key is sent
 * only as a Bearer header by DefaultExecutor's auth descriptor.
 */
import { DefaultExecutor } from "./default.js";
import { resolveNexusP2pBaseUrl, resolveNexusP2pRequest, NexusP2pSelectorError } from "../services/nexusP2p.js";

export class NexusP2pExecutor extends DefaultExecutor {
  constructor() {
    super("nexus-p2p");
  }

  /**
   * @param {string} model - may still hold "#selector"; the URL does not depend on it.
   * @returns {string} gateway chat endpoint.
   * @throws {NexusP2pSelectorError} when the saved gateway URL is refused.
   */
  buildUrl(model, stream, urlIndex = 0, credentials = null) {
    return `${resolveNexusP2pBaseUrl(credentials?.providerSpecificData?.baseUrl)}/v1/chat/completions`;
  }

  /** Strip the selector so the gateway receives the bare catalog model name. */
  transformRequest(model, body, stream, credentials) {
    const out = super.transformRequest(model, body, stream, credentials);
    const { model: bare } = resolveNexusP2pRequest(model, credentials);
    return { ...out, model: bare };
  }

  /** DefaultExecutor headers (incl. Bearer auth) + validated X-P2P-* routing headers. */
  buildHeaders(credentials, stream = true, url, model, body = null) {
    const headers = super.buildHeaders(credentials, stream, url, model, body);
    // SECURITY: routing headers are set AFTER auth from parsed tokens only; they can not
    // overwrite Authorization because their names are fixed X-P2P-* keys.
    Object.assign(headers, resolveNexusP2pRequest(model, credentials).headers);
    return headers;
  }

  /**
   * Validate everything first; a refusal becomes a local 400 answer instead of a thrown error
   * (which callers would turn into a 500 and possibly retry/fallback on).
   */
  async execute(args) {
    try {
      resolveNexusP2pBaseUrl(args?.credentials?.providerSpecificData?.baseUrl);
      resolveNexusP2pRequest(args?.model, args?.credentials);
    } catch (err) {
      if (!(err instanceof NexusP2pSelectorError)) throw err;
      // SECURITY: fixed message from our own allow-list code; no caller text echoed (CWE-209).
      const response = new Response(JSON.stringify({ error: { message: err.message, type: "invalid_request_error", code: "nexus_p2p_selector" } }), {
        status: err.status,
        headers: { "Content-Type": "application/json" },
      });
      return { response, url: null, headers: {}, transformedBody: args?.body };
    }
    return super.execute(args);
  }
}

export default NexusP2pExecutor;
