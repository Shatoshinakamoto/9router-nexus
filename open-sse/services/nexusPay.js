/**
 * nexusPay.js — paying a nexus-p2p-network gateway's x402 quote from the 9Router network wallet (NSR-32).
 *
 * Pure functions (no file or network access) used by the nexus-p2p executor:
 *   - parsePaymentRequired: read the gateway's HTTP 402 answer (x402 v2 PAYMENT-REQUIRED header).
 *   - verifyGatewayQuote / verifyGatewayReceipt: check the gateway's Ed25519 signature over the canonical quote
 *     ("NEXUS-PAY-QUOTE-v1\0") and receipt ("NEXUS-PAY-RECEIPT-v1\0") strings — byte-for-byte the format of the
 *     gateway's pay_quotes.go / pay_settle.go (shared vector: gateway testdata/pay-quote-vector.json).
 *   - checkPassport: the person's spending rules (on/off, expiry, per-request cap, per-day cap, allowed chains).
 *   - chooseOption: first chain in the person's ranked list that the quote offers and this wallet can pay.
 *   - buildEvmExactPayment: an x402 "exact" EVM payment = EIP-3009 transferWithAuthorization signed with EIP-712.
 *
 * Trust boundaries: the 402 answer comes from the network (untrusted until its signature verifies with the key the
 * person pinned for that gateway); the spending key is the person's (never leaves this process except as a
 * signature).
 *
 * Security:
 *   - CWE-347: nothing is paid unless the quote verifies with the PINNED gateway key; an unpinned gateway is never
 *     paid (fail closed). Receipts are verified the same way before they are recorded.
 *   - CWE-20: every field is type/size checked; amounts are decimal strings parsed with BigInt (no float maths,
 *     CWE-681); the quote must be for the model we asked for and the option's amount must equal the quoted price.
 *   - Spending caps (the plan's Agent Passport): per request, per UTC day, expiry, chain allow-list.
 *   - CWE-338: EIP-3009 nonces come from crypto.randomBytes.
 * Dependencies: node:crypto (Ed25519 verify, random), @noble/curves 2.5.1 (secp256k1) and @noble/hashes 2.5.1
 * (keccak-256) — audited, dependency-free, pinned exactly; checked against OSV 2026-12-20 (no advisories).
 */
import crypto from "node:crypto";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { keccak_256 } from "@noble/hashes/sha3.js";

export const QUOTE_PREFIX = "NEXUS-PAY-QUOTE-v1\u0000";
export const RECEIPT_PREFIX = "NEXUS-PAY-RECEIPT-v1\u0000";
export const QUOTE_EXTENSION = "nexus-quote";
/** NSR-33d: the model name of a prepaid session deposit quote (gateway pay_session.go). */
export const SESSION_MODEL = "nexus-session";
/** Deposit bounds the gateway accepts (micro-USD): 0.01 .. 10 USD. */
export const SESSION_DEPOSIT_MIN = 10_000;
export const SESSION_DEPOSIT_MAX = 10_000_000;
const MAX_HEADER_B64 = 64 * 1024;

/** CAIP-2 network of each chain the gateway supports (gateway pay_quotes.go payChainNetworks). */
export const CHAIN_NETWORKS = Object.freeze({
  ethereum: "eip155:1", polygon: "eip155:137", arbitrum: "eip155:42161", optimism: "eip155:10", base: "eip155:8453",
  avalanche: "eip155:43114", bnb_smart_chain: "eip155:56", zksync_era: "eip155:324", linea: "eip155:59144",
  scroll: "eip155:534352", kite_l1: "eip155:2366", solana: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", sui: "sui:mainnet",
});
const NETWORK_CHAINS = Object.freeze(Object.fromEntries(Object.entries(CHAIN_NETWORKS).map(([c, n]) => [n, c])));
/** Chains this wallet can sign for today (EVM family). Solana and Sui come with NSR-36. */
// NSR-36: Solana joins the EVM chains (nexusPaySolana.js). Sui waits for an x402 "exact" Sui scheme.
export const WALLET_CHAINS = Object.freeze(Object.keys(CHAIN_NETWORKS).filter((c) => CHAIN_NETWORKS[c].startsWith("eip155:") || c === "solana"));
const SOL_ADDR = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

export class NexusPayError extends Error {
  /** @param {string} code machine code shown to clients; @param {string} message plain text, no secrets. */
  constructor(code, message, status = 402) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

const HEX64 = /^[0-9a-f]{64}$/;
const HEX128 = /^[0-9a-f]{128}$/;
const DEC = /^[0-9]{1,30}$/;
const EVM_ADDR = /^0x[0-9a-fA-F]{40}$/;

/** Ed25519 verify with a raw 32-byte public key given as hex (node:crypto; SPKI DER prefix for Ed25519). */
export function ed25519Verify(pubHex, message, sigHex) {
  if (!HEX64.test(String(pubHex || "")) || !HEX128.test(String(sigHex || ""))) return false;
  try {
    const key = crypto.createPublicKey({
      key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(pubHex, "hex")]),
      format: "der",
      type: "spki",
    });
    return crypto.verify(null, Buffer.from(message, "utf8"), key, Buffer.from(sigHex, "hex"));
  } catch {
    return false;
  }
}

/** Canonical quote string, identical to the gateway's payQuoteCanonical. */
export function quoteCanonical(q) {
  const lines = [
    q.quote_id, q.gateway_id, q.key_id, q.job_hash, q.model,
    String(q.max_prompt_tokens), String(q.max_completion_tokens), String(q.price_micro_usd), String(q.fee_micro_usd),
    String(q.issued_at), String(q.expires_at), String((q.accepts || []).length),
  ];
  for (const a of q.accepts || []) lines.push([a.network, a.asset, a.payTo, a.amount, String(a.maxTimeoutSeconds)].join("|"));
  return QUOTE_PREFIX + lines.join("\n");
}

/** Canonical receipt string, identical to the gateway's payReceiptCanonical. */
export function receiptCanonical(r) {
  return RECEIPT_PREFIX + [
    r.receipt_id, r.status, r.quote_id, r.gateway_id, r.key_id, r.model, String(r.price_micro_usd), String(r.fee_micro_usd),
    r.network, r.asset, r.amount, r.pay_to, r.payer, r.transaction, String(r.at),
  ].join("\n");
}

/**
 * @param {object} q quote from extensions["nexus-quote"].info
 * @param {string} pinnedPubHex the gateway pay key the person pinned
 * @param {number} nowSec unix seconds
 * @throws {NexusPayError} when the quote is not the pinned gateway's, expired or malformed.
 */
export function verifyGatewayQuote(q, pinnedPubHex, nowSec) {
  if (!q || typeof q !== "object" || !/^q_[0-9a-f]{32}$/.test(String(q.quote_id)) || !Array.isArray(q.accepts) || q.accepts.length < 1 || q.accepts.length > 32) {
    throw new NexusPayError("nexus_pay_bad_quote", "The gateway sent a malformed payment quote.");
  }
  for (const k of ["max_prompt_tokens", "max_completion_tokens", "price_micro_usd", "fee_micro_usd", "issued_at", "expires_at"]) {
    if (!Number.isSafeInteger(q[k]) || q[k] < 0) throw new NexusPayError("nexus_pay_bad_quote", "The gateway sent a malformed payment quote.");
  }
  if (!HEX64.test(String(pinnedPubHex || ""))) {
    throw new NexusPayError("nexus_pay_not_pinned", "Pin this gateway's payment key in Network Wallet before paying it.");
  }
  // SECURITY: the key inside the quote is informational only; trust comes from the pinned key (CWE-347).
  if (!ed25519Verify(pinnedPubHex, quoteCanonical(q), q.signature)) {
    throw new NexusPayError("nexus_pay_untrusted_quote", "The payment quote is not signed by the gateway key you pinned. Nothing was paid.");
  }
  if (!(q.expires_at > nowSec)) throw new NexusPayError("nexus_pay_quote_expired", "The payment quote expired. Nothing was paid.");
  return q;
}

/** @returns {boolean} receipt signed by the pinned key. */
export function verifyGatewayReceipt(r, pinnedPubHex) {
  return !!r && typeof r === "object" && ed25519Verify(pinnedPubHex, receiptCanonical(r), r.signature);
}

/**
 * Read a gateway 402 answer. Returns { paymentRequired, quote } (quote unverified).
 * @param {Headers} headers response headers
 * @throws {NexusPayError} when the 402 carries no usable x402 v2 object.
 */
export function parsePaymentRequired(headers) {
  const b64 = headers?.get?.("payment-required");
  if (!b64 || b64.length > MAX_HEADER_B64) throw new NexusPayError("nexus_pay_bad_quote", "The gateway asked for payment without a usable quote.");
  let pr;
  try {
    pr = JSON.parse(Buffer.from(b64, "base64").toString("utf8"));
  } catch {
    throw new NexusPayError("nexus_pay_bad_quote", "The gateway asked for payment without a usable quote.");
  }
  const quote = pr?.extensions?.[QUOTE_EXTENSION]?.info;
  if (pr?.x402Version !== 2 || !quote) throw new NexusPayError("nexus_pay_bad_quote", "The gateway asked for payment without a usable quote.");
  return { paymentRequired: pr, quote, reason: typeof pr.error === "string" ? pr.error.slice(0, 64) : "" };
}

/** Today's UTC day key, e.g. "2026-12-20". */
export function utcDay(nowSec) {
  return new Date(nowSec * 1000).toISOString().slice(0, 10);
}

/**
 * Spending rules (Agent Passport). Returns null when the payment is allowed, else a NexusPayError.
 * @param {object} passport {enabled, maxPerRequestMicroUsd, maxPerDayMicroUsd, expiresAt (unix s, 0 = none), chains[]}
 * @param {number} priceMicro total quoted micro-USD (price + fee)
 * @param {number} spentTodayMicro already spent (or reserved) today
 */
export function checkPassport(passport, priceMicro, spentTodayMicro, nowSec, { deposit = false } = {}) {
  if (!passport?.enabled) return new NexusPayError("nexus_pay_disabled", "Paid network use is switched off in Network Wallet.");
  if (passport.expiresAt && nowSec >= passport.expiresAt) return new NexusPayError("nexus_pay_passport_expired", "Your spending permission in Network Wallet has expired.");
  if (!Number.isSafeInteger(priceMicro) || priceMicro <= 0) return new NexusPayError("nexus_pay_bad_quote", "The gateway sent a malformed payment quote.");
  if (deposit) {
    // NSR-33d: a session deposit is exactly the amount the person chose; the per-request cap applies to each job
    // drawn from it instead (sent to the gateway as X-P2P-Budget). The deposit counts fully against the day cap.
    if (!passport.sessionDepositMicroUsd) return new NexusPayError("nexus_pay_session_off", "Prepaid sessions are switched off in Network Wallet (set a session deposit).");
    if (priceMicro !== passport.sessionDepositMicroUsd) return new NexusPayError("nexus_pay_bad_quote", "The session quote is not for the deposit you chose. Nothing was paid.");
  } else if (priceMicro > (passport.maxPerRequestMicroUsd || 0)) {
    return new NexusPayError("nexus_pay_budget", "This request costs more than your per-request limit. Nothing was paid.");
  }
  if (spentTodayMicro + priceMicro > (passport.maxPerDayMicroUsd || 0)) return new NexusPayError("nexus_pay_budget", "Your daily spending limit is reached. Nothing was paid.");
  return null;
}

/**
 * NSR-33d: check that a verified quote is a session deposit for exactly depositMicro (no gateway fee, the job
 * fields the gateway binds a deposit to). @throws {NexusPayError}
 */
export function checkDepositQuote(q, depositMicro) {
  if (q?.model !== SESSION_MODEL || q.price_micro_usd !== depositMicro || q.fee_micro_usd !== 0 ||
      q.max_prompt_tokens !== 0 || q.max_completion_tokens !== depositMicro) {
    throw new NexusPayError("nexus_pay_bad_quote", "The session quote is not for the deposit you chose. Nothing was paid.");
  }
  return q;
}

/**
 * First chain in the person's ranked list that the quote offers, this wallet can sign for, and whose amount is a
 * plain decimal. @returns {{accept: object, chain: string}}
 */
export function chooseOption(quote, rankedChains) {
  for (const chain of rankedChains || []) {
    if (!WALLET_CHAINS.includes(chain)) continue;
    const accept = quote.accepts.find((a) => a?.network === CHAIN_NETWORKS[chain]);
    const addrOk = chain === "solana"
      ? SOL_ADDR.test(accept?.asset) && SOL_ADDR.test(accept?.payTo) && SOL_ADDR.test(accept?.extra?.feePayer)
      : EVM_ADDR.test(accept?.asset) && EVM_ADDR.test(accept?.payTo);
    if (accept && accept.scheme === "exact" && DEC.test(String(accept.amount)) && addrOk) {
      return { accept, chain };
    }
  }
  throw new NexusPayError("nexus_pay_no_chain", "The gateway accepts none of the chains allowed in your Network Wallet that it can pay on.");
}

// ---- EVM: address, EIP-712, EIP-3009 -------------------------------------------------------------------------

const enc = new TextEncoder();
const hexToBytes = (h) => Uint8Array.from(Buffer.from(h.replace(/^0x/, ""), "hex"));
const bytesToHex = (b) => "0x" + Buffer.from(b).toString("hex");
const u256 = (v) => hexToBytes(BigInt(v).toString(16).padStart(64, "0"));
const addr32 = (a) => hexToBytes(a.toLowerCase().replace(/^0x/, "").padStart(64, "0"));
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};

/** EIP-55 checksummed address of a secp256k1 secret key. */
export function evmAddress(secretKey) {
  const pub = secp256k1.getPublicKey(secretKey, false).slice(1);
  const lower = Buffer.from(keccak_256(pub).slice(12)).toString("hex");
  const h = Buffer.from(keccak_256(enc.encode(lower))).toString("hex");
  return "0x" + [...lower].map((c, i) => (parseInt(h[i], 16) >= 8 ? c.toUpperCase() : c)).join("");
}

const DOMAIN_TYPE = keccak_256(enc.encode("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"));
const TWA_TYPE = keccak_256(enc.encode("TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"));

/** EIP-712 digest of an EIP-3009 TransferWithAuthorization for the token's domain. */
export function eip3009Digest({ name, version, chainId, token }, { from, to, value, validAfter, validBefore, nonce }) {
  const domainSep = keccak_256(concat(DOMAIN_TYPE, keccak_256(enc.encode(name)), keccak_256(enc.encode(version)), u256(chainId), addr32(token)));
  const structHash = keccak_256(concat(TWA_TYPE, addr32(from), addr32(to), u256(value), u256(validAfter), u256(validBefore), hexToBytes(nonce)));
  return keccak_256(concat(Uint8Array.of(0x19, 0x01), domainSep, structHash));
}

/**
 * Build the x402 v2 PaymentPayload for an "exact" EVM option (EIP-3009), echoing the quote.
 * @param {object} accept chosen quote option; extra.name / extra.version are the token's EIP-712 domain
 * @param {object} quote the verified quote
 * @param {Uint8Array} secretKey 32-byte secp256k1 key
 */
export function buildEvmExactPayment(accept, quote, secretKey, nowSec, nonceBytes = crypto.randomBytes(32)) {
  const chainId = Number(accept.network.split(":")[1]);
  const name = typeof accept.extra?.name === "string" ? accept.extra.name : "";
  const version = typeof accept.extra?.version === "string" ? accept.extra.version : "";
  if (!Number.isSafeInteger(chainId) || !name || !version || name.length > 64 || version.length > 16) {
    throw new NexusPayError("nexus_pay_bad_quote", "The gateway's quote lacks the token details needed to pay on this chain.");
  }
  const from = evmAddress(secretKey);
  const authorization = {
    from,
    to: accept.payTo,
    value: String(accept.amount),
    // x402 reference clients back-date validAfter a little for clock skew and expire at the quote's timeout.
    validAfter: String(Math.max(0, nowSec - 600)),
    validBefore: String(nowSec + Math.min(Number(accept.maxTimeoutSeconds) || 60, 600)),
    nonce: bytesToHex(nonceBytes),
  };
  const digest = eip3009Digest({ name, version, chainId, token: accept.asset }, authorization);
  // noble "recovered" format = [recovery, r(32), s(32)]; Ethereum wants r || s || v (v = 27 + recovery). Low-S by default.
  const sig = secp256k1.sign(digest, secretKey, { prehash: false, format: "recovered" });
  const signature = bytesToHex(concat(sig.slice(1, 33), sig.slice(33, 65), Uint8Array.of(27 + sig[0])));
  return {
    x402Version: 2,
    accepted: accept,
    payload: { signature, authorization },
    extensions: { [QUOTE_EXTENSION]: { info: quote } },
  };
}

/** base64 of the JSON payment payload, for the PAYMENT-SIGNATURE header. */
export function encodePaymentHeader(payload) {
  return Buffer.from(JSON.stringify(payload), "utf8").toString("base64");
}

/** The chain name a CAIP-2 network id stands for, or "". */
export function chainOfNetwork(network) {
  return NETWORK_CHAINS[network] || "";
}
