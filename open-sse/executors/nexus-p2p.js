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
 *
 * Paid use (NSR-32): when the connection's payMode is "paid" the request carries "X-P2P-Pay: paid". If the gateway
 * answers HTTP 402 with a signed quote, the executor pays it from the network wallet (src/lib/networkWallet.js) only
 * when the quote verifies with the gateway key the person pinned, is for the model asked for, fits the person's
 * spending rules and offers a chain they allowed; then it sends the same request once more with the x402
 * PAYMENT-SIGNATURE header. Anything else gets a local 402 explaining why nothing was paid (fail closed, CWE-347).
 * The paid retry runs with upstream retries off, so one payment is never sent twice.
 *
 * Prepaid sessions (NSR-33d): with payMode "session" the executor pays one deposit (the amount the person set in
 * Network Wallet) to open a session on the gateway, then sends jobs with "X-P2P-Pay: session" and the session id;
 * the gateway draws each job from the balance without a chain payment. Each job carries
 * "X-P2P-Budget: max=<per-request cap>", so the gateway refuses a job above the person's per-request limit. When
 * the gateway says the session is used up, closed, expired or unknown, the executor closes it (best effort, so the
 * unused part is recorded for a refund), opens a new one within the caps and sends the job once more.
 */
import { DefaultExecutor } from "./default.js";
import { refreshNexusP2pToken } from "../services/nexusP2pAuth.js";
import { resolveNexusP2pBaseUrl, resolveNexusP2pRequest, NexusP2pSelectorError, networkInfoFromHeaders } from "../services/nexusP2p.js";
import {
  NexusPayError, parsePaymentRequired, verifyGatewayQuote, verifyGatewayReceipt, chooseOption,
  buildEvmExactPayment, encodePaymentHeader, chainOfNetwork, checkDepositQuote,
} from "../services/nexusPay.js";
import { proxyAwareFetch } from "../utils/proxyFetch.js";
import { buildSolanaExactPayment, fetchLatestBlockhash } from "../services/nexusPaySolana.js";
import * as networkWallet from "@/lib/networkWallet.js";

const PAY_MODE_PAID = "paid";
const PAY_MODE_SESSION = "session";
const SESSION_ID_RE = /^ps_[0-9a-f]{32}$/;
// Gateway answers that mean "this session can not take the job": open a new one and try once more.
const SESSION_ENDED_CODES = new Set(["session_exhausted", "session_unknown", "session_closed", "session_expired"]);
const SESSION_OPEN_TIMEOUT_MS = 60_000;
const NO_RETRY = { 429: { attempts: 0, delayMs: 0 }, 502: { attempts: 0, delayMs: 0 }, 503: { attempts: 0, delayMs: 0 }, 504: { attempts: 0, delayMs: 0 } };

/** JSON error answered locally (never reaches the gateway). Fixed texts only (CWE-209). */
function localError(status, code, message, body) {
  const response = new Response(JSON.stringify({ error: { message, type: status === 402 ? "payment_required" : "invalid_request_error", code } }), {
    status,
    headers: { "Content-Type": "application/json" },
  });
  return { response, url: null, headers: {}, transformedBody: body };
}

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

  /** A 401 in the middle of a signed-in connection's token life: renew once (NSR-8). A pasted key has nothing to renew. */
  async refreshCredentials(credentials, log) {
    const next = credentials?.refreshToken && !credentials.apiKey ? await refreshNexusP2pToken(credentials, log) : null;
    return next?.error ? null : next;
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
    if (credentials?.providerSpecificData?.payMode === PAY_MODE_PAID) {
      headers["X-P2P-Pay"] = "paid";
      // Set only by payAndRetry below from a payload we built and signed ourselves.
      if (credentials._nexusPaymentHeader) headers["PAYMENT-SIGNATURE"] = credentials._nexusPaymentHeader;
    } else if (credentials?.providerSpecificData?.payMode === PAY_MODE_SESSION && SESSION_ID_RE.test(String(credentials._nexusSessionId || ""))) {
      // NSR-33d: set only by runInSession from a session id the wallet stored (allow-listed, CWE-113).
      headers["X-P2P-Pay"] = "session";
      headers["X-P2P-Pay-Session"] = credentials._nexusSessionId;
      if (Number.isSafeInteger(credentials._nexusBudgetMax) && credentials._nexusBudgetMax > 0) {
        headers["X-P2P-Budget"] = `max=${credentials._nexusBudgetMax}`;
      }
    }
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
    if (args?.credentials?.providerSpecificData?.payMode === PAY_MODE_SESSION) {
      try {
        return withNetworkInfo(await this.runInSession(args), args);
      } catch (err) {
        if (!(err instanceof NexusPayError) && !err?.code?.startsWith?.("nexus_pay_")) throw err;
        args?.log?.warn?.("NEXUS-PAY", `session not used: ${err.code}`);
        return localError(err.status || 402, err.code, err.message, args?.body);
      }
    }
    const first = await super.execute(args);
    if (args?.credentials?.providerSpecificData?.payMode !== PAY_MODE_PAID || first?.response?.status !== 402) {
      return withNetworkInfo(first, args);
    }
    try {
      return withNetworkInfo(await this.payAndRetry(args, first), args);
    } catch (err) {
      if (!(err instanceof NexusPayError) && !err?.code?.startsWith?.("nexus_pay_")) throw err;
      args?.log?.warn?.("NEXUS-PAY", `not paid: ${err.code}`);
      return localError(err.status || 402, err.code, err.message, args?.body);
    }
  }

  /**
   * Pay a 402 quote within the person's passport and resend once. Never pays an unpinned or unverified quote.
   * @returns executor result of the paid request
   */
  async payAndRetry(args, first) {
    const nowSec = Math.floor(Date.now() / 1000);
    const { quote } = parsePaymentRequired(first.response.headers);
    try { await first.response.body?.cancel?.(); } catch { /* the 402 body is not needed */ }
    const baseUrl = resolveNexusP2pBaseUrl(args.credentials.providerSpecificData?.baseUrl);
    verifyGatewayQuote(quote, networkWallet.pinnedKey(baseUrl), nowSec);
    const { model: bareModel } = resolveNexusP2pRequest(args.model, args.credentials);
    if (quote.model !== bareModel) throw new NexusPayError("nexus_pay_bad_quote", "The quote is for a different model. Nothing was paid.");
    const priceMicro = quote.price_micro_usd + quote.fee_micro_usd;
    const gateway = networkWallet.gatewayId(baseUrl);
    const { reservationId, passport, secretKey } = await networkWallet.reserve({ priceMicro, quoteId: quote.quote_id, gateway, nowSec });
    const { header, chain } = await signReserved(quote, passport, secretKey, reservationId, nowSec);
    // SECURITY: one paid attempt only; retries would resend the same payment (CWE-837).
    const paidExecutor = Object.create(this);
    paidExecutor.config = { ...this.config, retry: NO_RETRY };
    const second = await DefaultExecutor.prototype.execute.call(paidExecutor, {
      ...args,
      credentials: { ...args.credentials, _nexusPaymentHeader: header },
    });
    let receipt = null;
    try {
      const raw = second?.response?.headers?.get?.("x-p2p-pay-receipt");
      if (raw && raw.length < 16384) receipt = JSON.parse(Buffer.from(raw, "base64").toString("utf8"));
    } catch { receipt = null; }
    const pinned = networkWallet.pinnedKey(baseUrl);
    if (second) second.paid = { status: "unconfirmed", microUsd: priceMicro, chain };
    if (receipt && verifyGatewayReceipt(receipt, pinned) && receipt.quote_id === quote.quote_id) {
      second.paid = { status: "paid", microUsd: priceMicro, chain: chainOfNetwork(receipt.network) || chain, receiptId: String(receipt.receipt_id).slice(0, 64) };
      await networkWallet.finishReservation(reservationId, "paid", {
        chain: chainOfNetwork(receipt.network) || chain, network: receipt.network, transaction: receipt.transaction, receiptId: receipt.receipt_id, receipt,
      });
    } else {
      // A payment was sent but no valid receipt came back: keep it counted against the limits (conservative).
      await networkWallet.finishReservation(reservationId, "unconfirmed", { chain });
    }
    return second;
  }

  /**
   * NSR-33d: send the job on the wallet's open session for this gateway; open one (one chain payment) when there is
   * none, and once more when the gateway says the session can not take the job.
   */
  async runInSession(args) {
    const baseUrl = resolveNexusP2pBaseUrl(args.credentials.providerSpecificData?.baseUrl);
    const nowSec = Math.floor(Date.now() / 1000);
    const st = networkWallet.status(nowSec);
    const budgetMax = st.passport?.maxPerRequestMicroUsd || 0;
    let sid = networkWallet.sessionFor(baseUrl, nowSec);
    let opened = false;
    if (!sid) {
      sid = await this.openSession(args, baseUrl);
      opened = true;
    }
    let res = await this.sessionJob(args, sid, budgetMax);
    if (!opened && [402, 404, 409].includes(res?.response?.status)) {
      const code = await errorCodeOf(res.response);
      if (SESSION_ENDED_CODES.has(code)) {
        try { await res.response.body?.cancel?.(); } catch { /* not needed */ }
        if (code === "session_exhausted") await this.closeSession(args, baseUrl, sid);
        await networkWallet.dropSession(baseUrl, sid);
        sid = await this.openSession(args, baseUrl);
        res = await this.sessionJob(args, sid, budgetMax);
      }
    }
    const bal = Number(res?.response?.headers?.get?.("x-p2p-pay-session-balance"));
    if (Number.isSafeInteger(bal)) await networkWallet.noteSessionBalance(baseUrl, sid, bal);
    // The per-job draw is not reported (concurrent jobs share the balance, so a difference could be wrong);
    // the balance the gateway signed off on after this job is exact.
    if (res) res.paid = { status: "session", sessionId: sid, ...(Number.isSafeInteger(bal) ? { balanceMicroUsd: bal } : {}) };
    return res;
  }

  /** One job on session sid (normal upstream retries: a failed job's draw is given back by the gateway). */
  sessionJob(args, sid, budgetMax) {
    return DefaultExecutor.prototype.execute.call(this, {
      ...args,
      credentials: { ...args.credentials, _nexusSessionId: sid, _nexusBudgetMax: budgetMax },
    });
  }

  /** Headers for the gateway's own pay routes: the connection's auth, no routing or pay headers. */
  payRouteHeaders(args, url) {
    const creds = { ...args.credentials, providerSpecificData: { ...args.credentials.providerSpecificData, payMode: "free" } };
    const h = DefaultExecutor.prototype.buildHeaders.call(this, creds, false, url, args.model, null);
    for (const k of Object.keys(h)) if (/^x-p2p-/i.test(k)) delete h[k];
    h["Content-Type"] = "application/json";
    h.Accept = "application/json";
    return h;
  }

  /**
   * Open a prepaid session: ask for the deposit quote, check it (pinned key, exactly the person's deposit, no fee),
   * reserve the deposit against the daily cap, pay it once, and store the session. @returns session id
   * @throws {NexusPayError}
   */
  async openSession(args, baseUrl) {
    const nowSec = Math.floor(Date.now() / 1000);
    const deposit = networkWallet.status(nowSec).passport?.sessionDepositMicroUsd || 0;
    if (!deposit) throw new NexusPayError("nexus_pay_session_off", "Prepaid sessions are switched off in Network Wallet (set a session deposit).");
    const url = `${baseUrl}/v1/p2p/pay/sessions`;
    const body = JSON.stringify({ deposit_micro_usd: deposit });
    const post = (extra = {}) => proxyAwareFetch(url, {
      method: "POST", headers: { ...this.payRouteHeaders(args, url), ...extra }, body,
      redirect: "error", // SECURITY: a payment never follows a redirect to another host (CWE-601)
      signal: AbortSignal.timeout(SESSION_OPEN_TIMEOUT_MS),
    });
    const first = await post();
    if (first.status !== 402) {
      try { await first.body?.cancel?.(); } catch { /* not needed */ }
      throw new NexusPayError("nexus_pay_session_refused", "The gateway did not offer a session deposit quote. Nothing was paid.");
    }
    const { quote } = parsePaymentRequired(first.headers);
    try { await first.body?.cancel?.(); } catch { /* not needed */ }
    verifyGatewayQuote(quote, networkWallet.pinnedKey(baseUrl), nowSec);
    checkDepositQuote(quote, deposit);
    const gateway = networkWallet.gatewayId(baseUrl);
    const { reservationId, passport, secretKey } = await networkWallet.reserve({ priceMicro: deposit, quoteId: quote.quote_id, gateway, nowSec, deposit: true });
    const { header, chain } = await signReserved(quote, passport, secretKey, reservationId, nowSec);
    let res;
    let json = null;
    try {
      res = await post({ "PAYMENT-SIGNATURE": header }); // SECURITY: sent once, never retried (CWE-837)
      if (res.status === 201) json = await res.json();
      else await res.body?.cancel?.();
    } catch {
      json = null;
    }
    const receipt = json?.receipt;
    const sess = json?.session;
    if (receipt && verifyGatewayReceipt(receipt, networkWallet.pinnedKey(baseUrl)) && receipt.quote_id === quote.quote_id &&
        receipt.status === "settled" && SESSION_ID_RE.test(String(sess?.session_id)) && sess.deposit_micro_usd === deposit) {
      await networkWallet.finishReservation(reservationId, "paid", {
        chain: chainOfNetwork(receipt.network) || chain, network: receipt.network, transaction: receipt.transaction, receiptId: receipt.receipt_id, receipt,
      });
      await networkWallet.saveSession(baseUrl, { id: sess.session_id, depositMicroUsd: deposit, expiresAt: Number(sess.expires_at), receiptId: receipt.receipt_id });
      args?.log?.info?.("NEXUS-PAY", `session opened deposit=${deposit} chain=${chain}`);
      return sess.session_id;
    }
    // A payment may have been sent but no valid session came back: keep it counted against the limits.
    await networkWallet.finishReservation(reservationId, "unconfirmed", { chain });
    throw new NexusPayError("nexus_pay_session_open_failed", "The session deposit was sent but the gateway did not confirm a session. It stays counted against your limits.", 502);
  }

  /** Close a session so the gateway records its unused balance for a refund. Best effort; never throws. */
  async closeSession(args, baseUrl, sid) {
    if (!SESSION_ID_RE.test(String(sid))) return;
    const url = `${baseUrl}/v1/p2p/pay/sessions/${sid}/close`;
    try {
      const r = await proxyAwareFetch(url, { method: "POST", headers: this.payRouteHeaders(args, url), redirect: "error", signal: AbortSignal.timeout(15_000) });
      await r.body?.cancel?.();
    } catch { /* the gateway's expiry sweep closes it later */ }
  }
}

/**
 * Sign an x402 payment for quote on the first chain the passport ranks and the quote offers. Zeroes secretKey and
 * releases the reservation if signing fails. @returns {{header: string, chain: string}}
 */
async function signReserved(quote, passport, secretKey, reservationId, nowSec) {
  try {
    const picked = chooseOption(quote, passport.chains);
    if (picked.chain === "solana") {
      // NSR-36: a Solana payment is a transaction; it needs a recent blockhash from the operator's RPC.
      const blockhash = await fetchLatestBlockhash();
      return { header: encodePaymentHeader(buildSolanaExactPayment(picked.accept, quote, secretKey, blockhash)), chain: picked.chain };
    }
    return { header: encodePaymentHeader(buildEvmExactPayment(picked.accept, quote, secretKey, nowSec)), chain: picked.chain };
  } catch (err) {
    await networkWallet.finishReservation(reservationId, "released");
    throw err;
  } finally {
    secretKey.fill(0); // SECURITY: drop the key from memory as soon as it signed (CWE-316)
  }
}

/** The gateway's error code from a JSON error answer ("" when there is none). Reads a clone; never throws. */
async function errorCodeOf(response) {
  try {
    const j = await response.clone().json();
    const c = j?.error?.code;
    return typeof c === "string" && c.length <= 64 ? c : "";
  } catch {
    return "";
  }
}

/**
 * NSR-3: attach the gateway's "served by" facts (job id, combo, payment) to an executor result as `network`,
 * where chatCore stores it in the request log. Also writes one log line. Never throws.
 */
function withNetworkInfo(result, args) {
  try {
    const info = networkInfoFromHeaders(result?.response?.headers, { paid: result?.paid });
    if (info && result) {
      result.network = info;
      const parts = [info.jobId && `job=${info.jobId}`, (info.servedModel || info.comboModel) && `model=${info.servedModel || info.comboModel}`, info.servedTier && `tier=${info.servedTier}`, info.paid && `paid=${info.paid.status}`].filter(Boolean);
      if (parts.length) args?.log?.info?.("NEXUS-P2P", parts.join(" "));
    }
  } catch { /* logging facts must never break a request */ }
  return result;
}

export default NexusP2pExecutor;
