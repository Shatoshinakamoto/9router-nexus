/**
 * nexusPaySolana.js — paying a nexus-p2p-network gateway's quote on Solana from the 9Router network wallet (NSR-36).
 *
 * x402 "exact" SVM (x402-foundation specs/schemes/exact/scheme_exact_svm.md, read 2026-12-21): the payer sends a
 * base64 versioned Solana transaction that it has signed, with the fee-payer signature left empty for the
 * facilitator's sponsor (`extra.feePayer`) to add. Instruction layout, in this order:
 *   1. ComputeBudget SetComputeUnitLimit  2. ComputeBudget SetComputeUnitPrice
 *   3. TransferChecked (spl-token or token-2022) from the payer's associated token account (ATA) to the ATA of
 *      `payTo` for `asset`  4. Memo with `extra.memo` (the gateway puts its quote id there).
 *
 * Pure functions except none: the caller fetches a recent blockhash (fetchLatestBlockhash) and passes it in.
 *
 * Trust boundaries: the quote is untrusted until nexusPay.verifyGatewayQuote checked it with the pinned gateway key;
 * the extras used here (feePayer, tokenProgram, decimals, memo) are NOT covered by that signature, so each is
 * allow-listed: a wrong value can only make the transaction fail, because the payer signs the exact mint, amount and
 * destination taken from the signed fields. The RPC answer (blockhash) is untrusted text: format-checked only.
 *
 * Security:
 *   - Key separation: the Solana key is derived from the wallet secret with HKDF-SHA256 (RFC 5869) under its own
 *     label, so the same secret is never used directly by two signature schemes (NIST SP 800-57 §5.2, SP 800-108).
 *   - CWE-20: base58 addresses decode to exactly 32 bytes; the token program must be one of the two known ids;
 *     amounts are BigInt within u64; memo ≤ 256 bytes; decimals 0-18.
 *   - CWE-918: the blockhash RPC URL must be https (or loopback http for tests) and is set by the operator
 *     (NEXUS_SOLANA_RPC_URL), never by the network.
 *   - CWE-400: RPC answers are size-capped and time-limited.
 *   - No custom cryptography: Ed25519 signing and SHA-256 come from @noble/curves / @noble/hashes 2.5.1 (pinned,
 *     audited). Only byte layout (Solana wire format, base58) is written here, and it is checked against the
 *     reference @solana/web3.js output in tests/fixtures/nexus-pay/solana-vector.json.
 * Dependencies: @noble/curves 2.5.1 (ed25519), @noble/hashes 2.5.1 (sha256, hkdf) — already pinned for NSR-32.
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { NexusPayError, QUOTE_EXTENSION } from "./nexusPay.js";

export const SOLANA_NETWORK = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
export const TOKEN_PROGRAMS = Object.freeze([
  "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", // spl-token
  "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb", // token-2022
]);
export const ATA_PROGRAM = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
export const COMPUTE_BUDGET_PROGRAM = "ComputeBudget111111111111111111111111111111";
export const MEMO_PROGRAM = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";
/** Compute units asked for: TransferChecked (Token-2022 included) + Memo fit well below this. */
export const COMPUTE_UNIT_LIMIT = 60_000;
/** Priority fee in micro-lamports per CU; the spec caps it (5 lamports/CU), we stay minimal. */
export const COMPUTE_UNIT_PRICE = 1n;
const MAX_U64 = (1n << 64n) - 1n;
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const B58_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const enc = new TextEncoder();

/** Base58 (Bitcoin alphabet) encoding of bytes. */
export function b58encode(bytes) {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  let out = "";
  while (n > 0n) { out = B58[Number(n % 58n)] + out; n /= 58n; }
  for (const b of bytes) { if (b !== 0) break; out = "1" + out; }
  return out;
}

/**
 * Decode a base58 Solana address / mint / blockhash into exactly 32 bytes.
 * @throws {NexusPayError} when the text is not 32 bytes of base58 (CWE-20)
 */
export function b58decode32(text) {
  if (typeof text !== "string" || !B58_RE.test(text)) throw new NexusPayError("nexus_pay_bad_quote", "A Solana address in the quote is not valid.");
  let n = 0n;
  for (const c of text) n = n * 58n + BigInt(B58.indexOf(c));
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) { out[i] = Number(n & 0xffn); n >>= 8n; }
  let lead = 0;
  for (const c of text) { if (c !== "1") break; lead++; }
  // SECURITY: refuse values that overflow 32 bytes or whose leading-zero count does not round-trip (CWE-20).
  if (n !== 0n || b58encode(out) !== text || lead > 32) throw new NexusPayError("nexus_pay_bad_quote", "A Solana address in the quote is not valid.");
  return out;
}

/** The Solana signing seed for a wallet secret: HKDF-SHA256 with a fixed label (separate from the EVM key). */
export function solanaSeed(walletSecret) {
  return hkdf(sha256, walletSecret, new Uint8Array(0), enc.encode("nexus-9router network wallet solana ed25519 v1"), 32);
}

/** Base58 Solana address of a wallet secret. */
export function solanaAddress(walletSecret) {
  const seed = solanaSeed(walletSecret);
  try { return b58encode(ed25519.getPublicKey(seed)); } finally { seed.fill(0); }
}

function onCurve(bytes) {
  // zip215 decoding accepts the same encodings as Solana's curve25519-dalek decompress.
  try { ed25519.Point.fromBytes(bytes, true); return true; } catch { return false; }
}

/** Program derived address (Solana find_program_address): highest bump whose hash is off the curve. */
export function findProgramAddress(seeds, programId) {
  const marker = enc.encode("ProgramDerivedAddress");
  for (let bump = 255; bump >= 0; bump--) {
    const h = sha256(concat(...seeds, Uint8Array.of(bump), programId, marker));
    if (!onCurve(h)) return h;
  }
  throw new NexusPayError("nexus_pay_bad_quote", "No token account address exists for this owner and mint.");
}

/** Associated token account of owner for mint under tokenProgram (all 32-byte keys). */
export function associatedTokenAddress(owner, mint, tokenProgram) {
  return findProgramAddress([owner, tokenProgram, mint], b58decode32(ATA_PROGRAM));
}

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
function shortvec(n) {
  const out = [];
  for (;;) {
    const b = n & 0x7f;
    n >>= 7;
    if (n === 0) { out.push(b); return Uint8Array.from(out); }
    out.push(b | 0x80);
  }
}
function u32le(v) { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, v, true); return b; }
function u64le(v) { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, v, true); return b; }

/**
 * Check a quote option for Solana and pull out what the transaction needs.
 * @returns {{mint, payTo, feePayer, tokenProgram, decimals, amount, memo}} decoded values
 * @throws {NexusPayError} on any missing or malformed field (fail closed)
 */
export function readSolanaOption(accept) {
  const x = accept?.extra || {};
  const bad = (m) => new NexusPayError("nexus_pay_bad_quote", m);
  if (accept?.network !== SOLANA_NETWORK || accept?.scheme !== "exact") throw bad("The quote option is not a Solana exact payment.");
  if (!/^[0-9]{1,20}$/.test(String(accept.amount))) throw bad("The quote amount is not a whole number.");
  const amount = BigInt(accept.amount);
  if (amount <= 0n || amount > MAX_U64) throw bad("The quote amount is out of range.");
  if (!TOKEN_PROGRAMS.includes(x.tokenProgram)) throw bad("The quote names an unknown Solana token program.");
  const decimals = Number(x.decimals);
  if (!/^[0-9]{1,2}$/.test(String(x.decimals)) || decimals > 18) throw bad("The quote lacks the token's decimals.");
  const memo = typeof x.memo === "string" ? x.memo : "";
  if (!memo || enc.encode(memo).length > 256 || /[\u0000-\u001f]/.test(memo)) throw bad("The quote lacks a valid memo.");
  return {
    mint: b58decode32(accept.asset), payTo: b58decode32(accept.payTo), feePayer: b58decode32(x.feePayer),
    tokenProgram: b58decode32(x.tokenProgram), decimals, amount, memo,
  };
}

/**
 * Build the v0 message bytes of the payment transaction (no signatures).
 * Account order follows Solana's rules: writable signers, read-only signers, writable, read-only.
 */
export function buildSolanaMessage(o, ownerPub, blockhash) {
  const srcAta = associatedTokenAddress(ownerPub, o.mint, o.tokenProgram);
  const dstAta = associatedTokenAddress(o.payTo, o.mint, o.tokenProgram);
  const cb = b58decode32(COMPUTE_BUDGET_PROGRAM);
  const memoProg = b58decode32(MEMO_PROGRAM);
  // SECURITY: the sponsor must not appear in any instruction (spec §2.1.1); it is only the fee payer here.
  // Read-only unsigned accounts are listed in first-use order (the order @solana/web3.js compiles to).
  const keys = [o.feePayer, ownerPub, srcAta, dstAta, cb, o.tokenProgram, o.mint, memoProg];
  const hex = keys.map((k) => Buffer.from(k).toString("hex"));
  if (new Set(hex).size !== keys.length) throw new NexusPayError("nexus_pay_bad_quote", "The quote's Solana accounts overlap (fee payer, payer or recipient).");
  const ix = (prog, accts, data) => concat(Uint8Array.of(prog), shortvec(accts.length), Uint8Array.from(accts), shortvec(data.length), data);
  const instructions = [
    ix(4, [], concat(Uint8Array.of(2), u32le(COMPUTE_UNIT_LIMIT))),
    ix(4, [], concat(Uint8Array.of(3), u64le(COMPUTE_UNIT_PRICE))),
    // TransferChecked: source, mint, destination, owner (signer); data = 12 | amount u64 | decimals u8.
    ix(5, [2, 6, 3, 1], concat(Uint8Array.of(12), u64le(o.amount), Uint8Array.of(o.decimals))),
    ix(7, [], enc.encode(o.memo)),
  ];
  return concat(
    Uint8Array.of(0x80), // versioned message, version 0
    Uint8Array.of(2, 1, 4), // 2 signers (1 read-only: the owner), 4 read-only unsigned accounts
    shortvec(keys.length), ...keys,
    blockhash,
    shortvec(instructions.length), ...instructions,
    shortvec(0), // no address lookup tables
  );
}

/**
 * Build the x402 v2 PaymentPayload for a Solana "exact" option, signed by the wallet, fee-payer slot empty.
 * @param {object} accept verified quote option   @param {object} quote verified quote
 * @param {Uint8Array} walletSecret 32-byte wallet secret   @param {string} blockhashB58 recent blockhash
 */
export function buildSolanaExactPayment(accept, quote, walletSecret, blockhashB58) {
  const o = readSolanaOption(accept);
  const seed = solanaSeed(walletSecret);
  try {
    const ownerPub = ed25519.getPublicKey(seed);
    const message = buildSolanaMessage(o, ownerPub, b58decode32(blockhashB58));
    const sig = ed25519.sign(message, seed);
    const tx = concat(shortvec(2), new Uint8Array(64), sig, message);
    return {
      x402Version: 2,
      accepted: accept,
      payload: { transaction: Buffer.from(tx).toString("base64") },
      extensions: { [QUOTE_EXTENSION]: { info: quote } },
    };
  } finally {
    seed.fill(0); // SECURITY: drop the derived key (CWE-316)
  }
}

/** Operator-set RPC endpoint for blockhashes; https only (loopback http allowed for tests). */
export function solanaRpcUrl(env = process.env) {
  const raw = (env.NEXUS_SOLANA_RPC_URL || "https://api.mainnet-beta.solana.com").trim();
  let u;
  try { u = new URL(raw); } catch { throw new NexusPayError("nexus_pay_config", "NEXUS_SOLANA_RPC_URL is not a URL."); }
  const loopback = u.hostname === "127.0.0.1" || u.hostname === "localhost" || u.hostname === "[::1]";
  // SECURITY: no plain http off this machine, no credentials in the URL (CWE-319, CWE-522).
  if ((u.protocol !== "https:" && !(u.protocol === "http:" && loopback)) || u.username || u.password) {
    throw new NexusPayError("nexus_pay_config", "NEXUS_SOLANA_RPC_URL must be an https address.");
  }
  return u.toString();
}

/**
 * Ask the Solana RPC for a recent blockhash (getLatestBlockhash, confirmed).
 * @returns {Promise<string>} base58 blockhash
 */
export async function fetchLatestBlockhash(fetchImpl = fetch, env = process.env) {
  const url = solanaRpcUrl(env);
  const res = await fetchImpl(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getLatestBlockhash", params: [{ commitment: "confirmed" }] }),
    signal: AbortSignal.timeout(10_000), // SECURITY: bounded wait (CWE-400)
  });
  const text = await res.text();
  if (!res.ok || text.length > 64 * 1024) throw new NexusPayError("nexus_pay_rpc", "The Solana RPC did not answer.");
  let bh;
  try { bh = JSON.parse(text)?.result?.value?.blockhash; } catch { bh = undefined; }
  b58decode32(bh); // throws unless 32 bytes of base58
  return bh;
}
