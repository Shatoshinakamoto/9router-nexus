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
 */
import { DefaultExecutor } from "./default.js";
import { resolveNexusP2pBaseUrl, resolveNexusP2pRequest, NexusP2pSelectorError, networkInfoFromHeaders } from "../services/nexusP2p.js";
import {
  NexusPayError, parsePaymentRequired, verifyGatewayQuote, verifyGatewayReceipt, chooseOption,
  buildEvmExactPayment, encodePaymentHeader, chainOfNetwork,
} from "../services/nexusPay.js";
import { buildSolanaExactPayment, fetchLatestBlockhash } from "../services/nexusPaySolana.js";
import * as networkWallet from "@/lib/networkWallet.js";

const PAY_MODE_PAID = "paid";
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
    let header;
    let chain;
    try {
      const picked = chooseOption(quote, passport.chains);
      chain = picked.chain;
      if (chain === "solana") {
        // NSR-36: a Solana payment is a transaction; it needs a recent blockhash from the operator's RPC.
        const blockhash = await fetchLatestBlockhash();
        header = encodePaymentHeader(buildSolanaExactPayment(picked.accept, quote, secretKey, blockhash));
      } else {
        header = encodePaymentHeader(buildEvmExactPayment(picked.accept, quote, secretKey, nowSec));
      }
    } catch (err) {
      await networkWallet.finishReservation(reservationId, "released");
      throw err;
    } finally {
      secretKey.fill(0); // SECURITY: drop the key from memory as soon as it signed (CWE-316)
    }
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
      const parts = [info.jobId && `job=${info.jobId}`, info.comboModel && `model=${info.comboModel}`, info.paid && `paid=${info.paid.status}`].filter(Boolean);
      if (parts.length) args?.log?.info?.("NEXUS-P2P", parts.join(" "));
    }
  } catch { /* logging facts must never break a request */ }
  return result;
}

export default NexusP2pExecutor;
