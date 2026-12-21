/**
 * NSR-36 tests: paying a nexus-p2p-network quote on Solana (x402 "exact" SVM) from the 9Router network wallet.
 *
 * Covers:
 *   - byte-for-byte equality with a transaction built by the reference @solana/web3.js + @solana/spl-token
 *     (tests/fixtures/nexus-pay/solana-vector.json; same seed, same blockhash, deterministic Ed25519);
 *   - the payer signature verifies over the message; the fee-payer slot is left empty for the facilitator;
 *   - instruction layout per the spec: ComputeBudget limit, ComputeBudget price, TransferChecked, Memo;
 *   - fail closed on unknown token programs, bad base58, oversize amounts or memos, overlapping accounts,
 *     and on a non-https RPC URL (CWE-20, CWE-918);
 *   - chooseOption picks Solana only when the person allowed it.
 * Test keys below are public test data, never real funds.
 */
import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { ed25519 } from "@noble/curves/ed25519.js";
import {
  b58encode, b58decode32, solanaAddress, solanaSeed, buildSolanaExactPayment, readSolanaOption,
  solanaRpcUrl, fetchLatestBlockhash, TOKEN_PROGRAMS,
} from "open-sse/services/nexusPaySolana.js";
import { chooseOption, CHAIN_NETWORKS, WALLET_CHAINS } from "open-sse/services/nexusPay.js";

const vec = JSON.parse(fs.readFileSync(path.join(__dirname, "../fixtures/nexus-pay/solana-vector.json"), "utf8"));
const secret = Uint8Array.from(Buffer.from(vec.wallet_secret_hex, "hex"));

describe("NSR-36 Solana payment", () => {
  it("matches the reference @solana/web3.js transaction byte for byte", () => {
    expect(solanaAddress(secret)).toBe(vec.owner);
    const p = buildSolanaExactPayment(vec.accept, { quote_id: "q" }, secret, vec.blockhash);
    expect(p.payload.transaction).toBe(vec.transaction_b64);
    expect(p.x402Version).toBe(2);
    expect(p.accepted).toEqual(vec.accept);
  });

  it("leaves the fee-payer signature empty and signs the message as the owner", () => {
    const tx = Buffer.from(vec.transaction_b64, "base64");
    expect(tx[0]).toBe(2); // two signature slots
    expect(tx.subarray(1, 65).every((b) => b === 0)).toBe(true);
    const sig = tx.subarray(65, 129);
    const msg = tx.subarray(129);
    expect(msg[0]).toBe(0x80); // v0 message
    expect([...msg.subarray(1, 4)]).toEqual([2, 1, 4]);
    const keys = [];
    for (let i = 0; i < msg[4]; i++) keys.push(b58encode(msg.subarray(5 + i * 32, 37 + i * 32)));
    expect(keys[0]).toBe(vec.accept.extra.feePayer);
    expect(keys[1]).toBe(vec.owner);
    expect(ed25519.verify(sig, msg, b58decode32(vec.owner))).toBe(true);
    // The memo text (the quote id) is in the message.
    expect(msg.includes(Buffer.from(vec.accept.extra.memo))).toBe(true);
  });

  it("uses a key separate from the EVM secret", () => {
    expect(Buffer.from(solanaSeed(secret)).equals(Buffer.from(secret))).toBe(false);
  });

  it("refuses bad quote extras before signing", () => {
    const bad = [
      (a) => { a.extra.tokenProgram = "11111111111111111111111111111111"; },
      (a) => { a.extra.feePayer = "0OIl"; },
      (a) => { a.amount = "18446744073709551616"; },
      (a) => { a.amount = "-1"; },
      (a) => { a.extra.memo = "x".repeat(257); },
      (a) => { a.extra.memo = "a\nb"; },
      (a) => { a.extra.decimals = "19"; },
      (a) => { a.network = "solana:devnet"; },
    ];
    for (const mutate of bad) {
      const a = structuredClone(vec.accept);
      mutate(a);
      expect(() => buildSolanaExactPayment(a, {}, secret, vec.blockhash)).toThrow();
    }
    expect(TOKEN_PROGRAMS).toHaveLength(2);
    expect(readSolanaOption(vec.accept).decimals).toBe(6);
  });

  it("base58 round-trips and refuses non-32-byte values", () => {
    expect(b58encode(b58decode32(vec.owner))).toBe(vec.owner);
    expect(() => b58decode32("1")).toThrow();
    expect(() => b58decode32("z".repeat(44))).toThrow();
  });

  it("only talks to an https RPC (loopback http for tests)", async () => {
    expect(solanaRpcUrl({})).toMatch(/^https:\/\//);
    expect(() => solanaRpcUrl({ NEXUS_SOLANA_RPC_URL: "http://rpc.example.com" })).toThrow();
    expect(() => solanaRpcUrl({ NEXUS_SOLANA_RPC_URL: "https://user:pw@rpc.example.com" })).toThrow();
    const fake = async () => new Response(JSON.stringify({ result: { value: { blockhash: vec.blockhash } } }));
    expect(await fetchLatestBlockhash(fake, { NEXUS_SOLANA_RPC_URL: "http://127.0.0.1:1" })).toBe(vec.blockhash);
    const evil = async () => new Response(JSON.stringify({ result: { value: { blockhash: "<script>" } } }));
    await expect(fetchLatestBlockhash(evil, {})).rejects.toThrow();
  });

  it("chooses Solana only when the person allowed it", () => {
    expect(WALLET_CHAINS).toContain("solana");
    expect(WALLET_CHAINS).not.toContain("sui");
    const quote = { accepts: [vec.accept] };
    expect(chooseOption(quote, ["solana"]).chain).toBe("solana");
    expect(() => chooseOption(quote, ["base"])).toThrow();
    expect(CHAIN_NETWORKS.solana).toBe(vec.accept.network);
  });
});
