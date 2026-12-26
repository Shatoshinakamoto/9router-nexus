/**
 * NSR-32 tests: the 9Router network wallet and auto-pay for nexus-p2p-network gateways.
 *
 * Covers:
 *   - canonical quote/receipt bytes and Ed25519 signatures against the gateway's shared vectors
 *     (tests/fixtures/nexus-pay/*.json, copied from nexus-p2p-network gateway testdata);
 *   - pinned-key trust (an unpinned or foreign key is refused, a tampered quote is refused);
 *   - the spending passport (off by default, per-request and per-day caps, expiry);
 *   - EIP-3009 signing: the signature recovers to the wallet address, low-S, v = 27/28;
 *   - the wallet store: 0600 files, sealed key never in the status view, caps enforced on reserve;
 *   - a full executor round trip against a local fake gateway: 402 quote -> signed payment -> 200 + receipt,
 *     plus "nothing is sent" when the gateway is not pinned or the price is above the cap.
 * Test keys below are public test data, never real funds.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach, vi } from "vitest";

vi.setConfig({ testTimeout: 20000 });
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import crypto from "node:crypto";
import { execFileSync, spawn } from "node:child_process";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import {
  quoteCanonical,
  receiptCanonical,
  verifyGatewayQuote,
  verifyGatewayReceipt,
  checkPassport,
  chooseOption,
  evmAddress,
  eip3009Digest,
  buildEvmExactPayment,
  parsePaymentRequired,
  NexusPayError,
} from "open-sse/services/nexusPay.js";

const FIX = path.resolve(__dirname, "../fixtures/nexus-pay");
const quoteVec = JSON.parse(fs.readFileSync(path.join(FIX, "pay-quote-vector.json"), "utf8"));
const receiptVec = JSON.parse(fs.readFileSync(path.join(FIX, "pay-receipt-vector.json"), "utf8"));

/** Ed25519 key from a 32-byte seed (PKCS#8 DER prefix for Ed25519). */
function edKey(seedHex) {
  const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(seedHex, "hex")]);
  const priv = crypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  const pubDer = crypto.createPublicKey(priv).export({ format: "der", type: "spki" });
  return { priv, pubHex: Buffer.from(pubDer).subarray(-32).toString("hex") };
}
const edSign = (priv, text) => crypto.sign(null, Buffer.from(text, "utf8"), priv).toString("hex");

const EVM_SK = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"; // well-known test key
const USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const PAY_TO = "0x1111111111111111111111111111111111111111";

describe("nexus pay canonical forms (shared with the gateway)", () => {
  it("quote canonical bytes and signature match the Go vector", () => {
    const q = quoteVec.quote;
    expect(Buffer.from(quoteCanonical(q), "utf8").toString("hex")).toBe(quoteVec.canonical_hex);
    expect(verifyGatewayQuote(q, q.gateway_pubkey, 1_800_000_000)).toBe(q);
  });

  it("receipt canonical bytes and signature match the Go vector", () => {
    const r = receiptVec.receipt;
    expect(Buffer.from(receiptCanonical(r), "utf8").toString("hex")).toBe(receiptVec.canonical_hex);
    expect(verifyGatewayReceipt(r, receiptVec.gateway_pubkey)).toBe(true);
    expect(verifyGatewayReceipt({ ...r, amount: "601" }, receiptVec.gateway_pubkey)).toBe(false);
    expect(verifyGatewayReceipt(r, quoteVec.quote.gateway_pubkey)).toBe(false);
  });

  it("refuses unpinned, foreign-key, tampered and expired quotes", () => {
    const q = quoteVec.quote;
    const code = (fn) => { try { fn(); return "ok"; } catch (e) { return e.code; } };
    expect(code(() => verifyGatewayQuote(q, "", 1_800_000_000))).toBe("nexus_pay_not_pinned");
    expect(code(() => verifyGatewayQuote(q, receiptVec.gateway_pubkey, 1_800_000_000))).toBe("nexus_pay_untrusted_quote");
    const tampered = { ...q, accepts: [{ ...q.accepts[0], payTo: "0x9999999999999999999999999999999999999999" }, ...q.accepts.slice(1)] };
    expect(code(() => verifyGatewayQuote(tampered, q.gateway_pubkey, 1_800_000_000))).toBe("nexus_pay_untrusted_quote");
    expect(code(() => verifyGatewayQuote(q, q.gateway_pubkey, 1_800_000_200))).toBe("nexus_pay_quote_expired");
    expect(code(() => verifyGatewayQuote({ ...q, quote_id: "x\ny" }, q.gateway_pubkey, 1_800_000_000))).toBe("nexus_pay_bad_quote");
  });

  it("refuses a 402 without a usable x402 v2 object", () => {
    const h = (v) => new Headers(v ? { "payment-required": v } : {});
    expect(() => parsePaymentRequired(h(""))).toThrow(NexusPayError);
    expect(() => parsePaymentRequired(h("not base64 json"))).toThrow(NexusPayError);
    expect(() => parsePaymentRequired(h(Buffer.from(JSON.stringify({ x402Version: 1 })).toString("base64")))).toThrow(NexusPayError);
  });
});

describe("spending passport", () => {
  const p = { enabled: true, maxPerRequestMicroUsd: 1000, maxPerDayMicroUsd: 1500, expiresAt: 2_000_000_000, chains: ["base"] };
  it("allows within caps and refuses outside them", () => {
    expect(checkPassport(p, 600, 0, 1_800_000_000)).toBe(null);
    expect(checkPassport({ ...p, enabled: false }, 600, 0, 1_800_000_000).code).toBe("nexus_pay_disabled");
    expect(checkPassport(p, 1001, 0, 1_800_000_000).code).toBe("nexus_pay_budget");
    expect(checkPassport(p, 600, 1000, 1_800_000_000).code).toBe("nexus_pay_budget");
    expect(checkPassport(p, 600, 0, 2_000_000_000).code).toBe("nexus_pay_passport_expired");
    expect(checkPassport(p, 0, 0, 1_800_000_000).code).toBe("nexus_pay_bad_quote");
  });
  it("picks the first allowed EVM chain the quote offers", () => {
    expect(chooseOption(quoteVec.quote, ["solana", "base"]).chain).toBe("base");
    expect(() => chooseOption(quoteVec.quote, ["polygon"])).toThrow(NexusPayError);
  });
});

describe("EIP-3009 payment signing", () => {
  it("derives the EIP-55 address of the well-known test key", () => {
    expect(evmAddress(Buffer.from(EVM_SK, "hex"))).toBe("0x2c7536E3605D9C16a7a3D7b1898e529396a65c23");
  });

  it("signs a TransferWithAuthorization that recovers to the wallet", () => {
    const sk = Uint8Array.from(Buffer.from(EVM_SK, "hex"));
    const accept = { scheme: "exact", network: "eip155:8453", amount: "600", asset: USDC_BASE, payTo: PAY_TO, maxTimeoutSeconds: 120, extra: { name: "USD Coin", version: "2" } };
    const quote = { ...quoteVec.quote };
    const p = buildEvmExactPayment(accept, quote, sk, 1_800_000_000, Buffer.alloc(32, 7));
    expect(p.x402Version).toBe(2);
    expect(p.extensions["nexus-quote"].info).toBe(quote);
    const a = p.payload.authorization;
    expect(a).toMatchObject({ from: evmAddress(sk), to: PAY_TO, value: "600", validAfter: "1799999400", validBefore: "1800000120" });
    const digest = eip3009Digest({ name: "USD Coin", version: "2", chainId: 8453, token: USDC_BASE }, a);
    const sig = Buffer.from(p.payload.signature.slice(2), "hex");
    expect(sig).toHaveLength(65);
    expect([27, 28]).toContain(sig[64]);
    const s = BigInt("0x" + sig.subarray(32, 64).toString("hex"));
    expect(s <= secp256k1.Point.CURVE().n / 2n).toBe(true); // low-S (EIP-2)
    const recovered = secp256k1.Signature.fromBytes(Uint8Array.from(sig.subarray(0, 64)), "compact").addRecoveryBit(sig[64] - 27).recoverPublicKey(digest);
    const addr = "0x" + Buffer.from(keccak_256(recovered.toBytes(false).slice(1)).slice(12)).toString("hex");
    expect(addr).toBe(evmAddress(sk).toLowerCase());
  });

  it("refuses to sign without the token's EIP-712 domain", () => {
    const sk = Uint8Array.from(Buffer.from(EVM_SK, "hex"));
    const accept = { scheme: "exact", network: "eip155:8453", amount: "600", asset: USDC_BASE, payTo: PAY_TO, maxTimeoutSeconds: 120 };
    expect(() => buildEvmExactPayment(accept, quoteVec.quote, sk, 1_800_000_000)).toThrow(NexusPayError);
  });
});

// ---- wallet store + executor round trip ------------------------------------------------------------------------

let tmp;
let wallet;
beforeAll(async () => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), "nexus-wallet-"));
  process.env.NETWORK_WALLET_DIR = tmp;
  wallet = await import("@/lib/networkWallet.js");
});
afterAll(() => {
  delete process.env.NETWORK_WALLET_DIR;
  fs.rmSync(tmp, { recursive: true, force: true });
});
function resetWallet() {
  for (const f of fs.readdirSync(tmp)) fs.rmSync(path.join(tmp, f), { force: true });
}

describe("network wallet store", () => {
  beforeEach(resetWallet);

  it("is off by default, keeps the key sealed and the files owner-only", async () => {
    const st0 = wallet.status();
    expect(st0.address).toBe(null);
    expect(st0.passport.enabled).toBe(false);
    await expect(wallet.updatePassport({ enabled: true })).rejects.toThrow(/wallet/);
    const { address } = await wallet.createOrImport(EVM_SK);
    expect(address).toBe("0x2c7536E3605D9C16a7a3D7b1898e529396a65c23");
    await expect(wallet.createOrImport()).rejects.toThrow(/already exists/);
    const raw = fs.readFileSync(path.join(tmp, "network-wallet.json"), "utf8");
    expect(raw).not.toContain(EVM_SK);
    expect(JSON.stringify(wallet.status())).not.toContain("sealed");
    if (process.platform !== "win32") {
      for (const f of ["network-wallet.json", "network-wallet.key"]) {
        expect(fs.statSync(path.join(tmp, f)).mode & 0o077).toBe(0);
      }
    } else {
      const icaclsExe = path.join(process.env.SystemRoot || "C:\\Windows", "System32", "icacls.exe");
      for (const f of ["network-wallet.json", "network-wallet.key"]) {
        const acl = execFileSync(icaclsExe, [path.join(tmp, f)], { encoding: "utf8", windowsHide: true });
        expect(acl).not.toMatch(/\\Users:|\\Authenticated Users:|Everyone:/i);
        expect(acl).not.toMatch(/\(I\)/);
      }
    }
  });

  it("fsyncs private state and refuses oversized wallet files", async () => {
    const fsync = vi.spyOn(fs, "fsyncSync");
    try {
      await wallet.createOrImport(EVM_SK);
      expect(fsync.mock.calls.length).toBeGreaterThanOrEqual(2); // sealing key and wallet state
    } finally {
      fsync.mockRestore();
    }
    resetWallet();
    fs.writeFileSync(path.join(tmp, "network-wallet.json"), Buffer.alloc(4 * 1024 * 1024 + 1));
    expect(() => wallet.status()).toThrow(/bounded regular file/);
  });

  it("rejects symlinked wallet state instead of following it", async () => {
    if (process.platform === "win32") return; // symlink creation requires elevated/developer-mode privileges on some runners
    await wallet.createOrImport(EVM_SK);
    const file = path.join(tmp, "network-wallet.json");
    const target = path.join(tmp, "wallet-state-target.json");
    fs.renameSync(file, target);
    fs.symlinkSync(target, file);
    expect(() => wallet.status()).toThrow(/bounded regular file/);
  });

  it("never truncates current-day spends when the bounded history is full", async () => {
    await wallet.createOrImport(EVM_SK);
    await wallet.updatePassport({ enabled: true, maxPerRequestMicroUsd: 2, maxPerDayMicroUsd: 1500, chains: ["base"] });
    const now = 1_800_000_000;
    const day = new Date(now * 1000).toISOString().slice(0, 10);
    const file = path.join(tmp, "network-wallet.json");
    const state = JSON.parse(fs.readFileSync(file, "utf8"));
    state.spends = Array.from({ length: 1000 }, (_, i) => ({
      id: i.toString(16).padStart(32, "0"), day, at: now, micro: 1,
      quoteId: `q_${i}`, gateway: "https://gw.example", status: "paid"
    }));
    fs.writeFileSync(file, JSON.stringify(state));
    await expect(wallet.reserve({ priceMicro: 1, quoteId: "q_new", gateway: "https://gw.example", nowSec: now }))
      .rejects.toMatchObject({ code: "nexus_pay_history_full" });
    expect(wallet.status(now).spentTodayMicroUsd).toBe(1000);
  });

  it("prunes only old terminal history when the bounded spend log is full", async () => {
    await wallet.createOrImport(EVM_SK);
    await wallet.updatePassport({ enabled: true, maxPerRequestMicroUsd: 2, maxPerDayMicroUsd: 1500, chains: ["base"] });
    const now = 1_800_000_000;
    const oldDay = new Date((now - 8 * 24 * 60 * 60) * 1000).toISOString().slice(0, 10);
    const file = path.join(tmp, "network-wallet.json");
    const state = JSON.parse(fs.readFileSync(file, "utf8"));
    state.spends = Array.from({ length: 1000 }, (_, i) => ({
      id: i.toString(16).padStart(32, "0"), day: oldDay, at: now - 8 * 24 * 60 * 60, micro: 1,
      quoteId: `q_old_${i}`, gateway: "https://gw.example", status: "paid"
    }));
    fs.writeFileSync(file, JSON.stringify(state));
    const reservation = await wallet.reserve({ priceMicro: 1, quoteId: "q_today", gateway: "https://gw.example", nowSec: now });
    expect(reservation.reservationId).toMatch(/^[0-9a-f]{32}$/);
    expect(wallet.status(now).spentTodayMicroUsd).toBe(1);
    expect(wallet.status(now).spends).toHaveLength(1);
  });

  it("does not allow a paid reservation to be released later", async () => {
    await wallet.createOrImport(EVM_SK);
    await wallet.updatePassport({ enabled: true, maxPerRequestMicroUsd: 1000, maxPerDayMicroUsd: 5000, chains: ["base"] });
    const reservation = await wallet.reserve({ priceMicro: 600, quoteId: "q_paid", gateway: "https://gw.example", nowSec: 1_800_000_000 });
    await wallet.finishReservation(reservation.reservationId, "paid", {
      receiptId: "r_verified", receipt: { receipt_id: "r_verified", status: "settled" }
    });
    await expect(wallet.finishReservation(reservation.reservationId, "released"))
      .rejects.toMatchObject({ code: "nexus_pay_reservation_state" });
    expect(wallet.status(1_800_000_000).spentTodayMicroUsd).toBe(600);
  });

  it("bounds prepaid-session expiry and never accepts a balance above the deposit", async () => {
    const now = Math.floor(Date.now() / 1000);
    const baseUrl = "https://gw.example";
    const sessionId = `ps_${"ab".repeat(16)}`;
    await expect(wallet.saveSession(baseUrl, {
      id: sessionId, depositMicroUsd: 10_000, expiresAt: now + 25 * 60 * 60, receiptId: "r_bad"
    })).rejects.toMatchObject({ code: "nexus_pay_session_bad" });
    await wallet.saveSession(baseUrl, {
      id: sessionId, depositMicroUsd: 10_000, expiresAt: now + 60 * 60, receiptId: "r_good"
    });
    await wallet.noteSessionBalance(baseUrl, sessionId, 10_001);
    expect(wallet.status().sessions["https://gw.example"].balanceMicroUsd).toBe(10_000);
    await wallet.noteSessionBalance(baseUrl, sessionId, 4_000);
    expect(wallet.status().sessions["https://gw.example"].balanceMicroUsd).toBe(4_000);
  });

  it("deletes the local sealing key when removing the wallet", async () => {
    await wallet.createOrImport(EVM_SK);
    expect(fs.existsSync(path.join(tmp, "network-wallet.key"))).toBe(true);
    await wallet.removeWallet();
    expect(fs.existsSync(path.join(tmp, "network-wallet.key"))).toBe(false);
    expect(wallet.status().address).toBe(null);
  });

  it("rejects bad keys and bad passport values", async () => {
    await expect(wallet.createOrImport("zz")).rejects.toThrow();
    await expect(wallet.createOrImport("0".repeat(64))).rejects.toThrow(); // zero is not a valid secp256k1 key
    await wallet.createOrImport(EVM_SK);
    await expect(wallet.updatePassport({ maxPerRequestMicroUsd: -1 })).rejects.toThrow();
    await expect(wallet.updatePassport({ maxPerRequestMicroUsd: 2_000_000, maxPerDayMicroUsd: 1_000_000 })).rejects.toThrow();
    await expect(wallet.updatePassport({ chains: ["base", "base"] })).rejects.toThrow();
    await expect(wallet.updatePassport({ chains: ["sui"] })).rejects.toThrow(); // not signable yet (NSR-36)
    await expect(wallet.pinGateway("https://gw.example", "abc")).rejects.toThrow();
  });

  it("enforces the daily cap across reservations; released spends do not count", async () => {
    await wallet.createOrImport(EVM_SK);
    await wallet.updatePassport({ enabled: true, maxPerRequestMicroUsd: 1000, maxPerDayMicroUsd: 1500, chains: ["base"] });
    const now = 1_800_000_000;
    const r1 = await wallet.reserve({ priceMicro: 1000, quoteId: "q_1", gateway: "https://gw.example", nowSec: now });
    expect(r1.secretKey).toHaveLength(32);
    await expect(wallet.reserve({ priceMicro: 600, quoteId: "q_2", gateway: "https://gw.example", nowSec: now })).rejects.toMatchObject({ code: "nexus_pay_budget" });
    await wallet.finishReservation(r1.reservationId, "released");
    const r2 = await wallet.reserve({ priceMicro: 600, quoteId: "q_3", gateway: "https://gw.example", nowSec: now });
    await wallet.finishReservation(r2.reservationId, "unconfirmed");
    expect(wallet.status(now).spentTodayMicroUsd).toBe(600);
  });

  it("recovers from a stale network-wallet.lock left by a dead process", async () => {
    await wallet.createOrImport(EVM_SK);
    const lockPath = path.join(tmp, "network-wallet.lock");
    fs.writeFileSync(lockPath, "999999\n");
    const past = new Date(Date.now() - 5000);
    fs.utimesSync(lockPath, past, past);
    const p = await wallet.updatePassport({ maxPerRequestMicroUsd: 25_000 });
    expect(p.maxPerRequestMicroUsd).toBe(25_000);
    expect(fs.existsSync(lockPath)).toBe(false);
  });

  it("serializes concurrent daily-cap reservations across OS processes", async () => {
    await wallet.createOrImport(EVM_SK);
    await wallet.updatePassport({ enabled: true, maxPerRequestMicroUsd: 600, maxPerDayMicroUsd: 1000, chains: ["base"] });
    const now = 1_800_000_000;
    const root = path.resolve(__dirname, "../..").replace(/\\/g, "/");
    const hooks = `
      export async function resolve(specifier, context, nextResolve) {
        if (specifier.startsWith("@/")) return nextResolve("file:///${root}/src/" + specifier.slice(2), context);
        if (specifier.startsWith("open-sse/")) return nextResolve("file:///${root}/open-sse/" + specifier.slice(9), context);
        return nextResolve(specifier, context);
      }
    `;
    const reg = `import { register } from "node:module"; register("data:text/javascript;base64,${Buffer.from(hooks).toString("base64")}");`;
    const importArg = `data:text/javascript;base64,${Buffer.from(reg).toString("base64")}`;
    const runChild = (quoteId) => new Promise((resolve) => {
      const script = `
        import * as w from "@/lib/networkWallet.js";
        try {
          const r = await w.reserve({ priceMicro: 600, quoteId: ${JSON.stringify(quoteId)}, gateway: "https://gw.example", nowSec: ${now} });
          r.secretKey.fill(0);
          console.log(JSON.stringify({ ok: true, id: r.reservationId }));
        } catch (err) {
          console.log(JSON.stringify({ ok: false, code: err?.code || err?.message }));
        }
      `;
      const child = spawn(process.execPath, ["--import", importArg, "--input-type=module", "-e", script], {
        env: { ...process.env, NETWORK_WALLET_DIR: tmp },
        stdio: ["ignore", "pipe", "pipe"],
      });
      let out = "";
      let errOut = "";
      child.stdout.on("data", (c) => { out += c; });
      child.stderr.on("data", (c) => { errOut += c; });
      child.on("close", (code) => resolve({ code, out: out.trim(), errOut: errOut.trim() }));
    });
    const results = await Promise.all([runChild("q_proc_1"), runChild("q_proc_2")]);
    const parsed = results.map((r) => {
      expect(r.code).toBe(0);
      return JSON.parse(r.out.split("\n").pop());
    });
    expect(parsed.filter((p) => p.ok)).toHaveLength(1);
    expect(parsed.filter((p) => !p.ok && p.code === "nexus_pay_budget")).toHaveLength(1);
    expect(wallet.status(now).spentTodayMicroUsd).toBe(600);
  });
});

describe("nexus-p2p executor auto-pay round trip", () => {
  const gw = edKey("52".repeat(32));
  let server;
  let base;
  let seen = [];
  let price = 600;

  /** A fake gateway: 402 + signed quote without PAYMENT-SIGNATURE; 200 + signed receipt with one. */
  function handler(req, res) {
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", () => {
      seen.push({ headers: req.headers, body });
      if (req.headers["x-p2p-pay"] !== "paid") {
        res.writeHead(200, { "content-type": "application/json" });
        return res.end(JSON.stringify({ choices: [{ message: { role: "assistant", content: "free" } }] }));
      }
      const sigHeader = req.headers["payment-signature"];
      if (!sigHeader) {
        const now = Math.floor(Date.now() / 1000);
        const quote = {
          quote_id: "q_" + crypto.randomBytes(16).toString("hex"), gateway_id: "gw-test", key_id: "key-1",
          job_hash: "00".repeat(32), model: "qwen2.5:7b", max_prompt_tokens: 100, max_completion_tokens: 50,
          price_micro_usd: price, fee_micro_usd: 0, issued_at: now, expires_at: now + 120,
          accepts: [{ scheme: "exact", network: "eip155:8453", amount: String(price), asset: USDC_BASE, payTo: PAY_TO, maxTimeoutSeconds: 120, extra: { name: "USD Coin", version: "2" } }],
          gateway_pubkey: gw.pubHex,
        };
        quote.signature = edSign(gw.priv, quoteCanonical(quote));
        const pr = { x402Version: 2, error: "payment_required", accepts: quote.accepts, extensions: { "nexus-quote": { info: quote } } };
        res.writeHead(402, { "content-type": "application/json", "payment-required": Buffer.from(JSON.stringify(pr)).toString("base64") });
        return res.end(JSON.stringify(pr));
      }
      const pay = JSON.parse(Buffer.from(sigHeader, "base64").toString("utf8"));
      const q = pay.extensions["nexus-quote"].info;
      const receipt = {
        receipt_id: "r_" + crypto.randomBytes(16).toString("hex"), status: "settled", quote_id: q.quote_id, gateway_id: q.gateway_id,
        key_id: q.key_id, model: q.model, price_micro_usd: q.price_micro_usd, fee_micro_usd: 0, network: pay.accepted.network,
        asset: pay.accepted.asset, amount: pay.accepted.amount, pay_to: pay.accepted.payTo, payer: pay.payload.authorization.from,
        transaction: "0x" + "cd".repeat(32), at: Math.floor(Date.now() / 1000),
      };
      receipt.signature = edSign(gw.priv, receiptCanonical(receipt));
      res.writeHead(200, { "content-type": "application/json", "x-p2p-pay-receipt": Buffer.from(JSON.stringify(receipt)).toString("base64") });
      res.end(JSON.stringify({ choices: [{ message: { role: "assistant", content: "paid" } }] }));
    });
  }

  beforeAll(async () => {
    server = http.createServer(handler);
    await new Promise((r) => server.listen(0, "127.0.0.1", r));
    base = `http://127.0.0.1:${server.address().port}`;
  });
  afterAll(() => new Promise((r) => server.close(r)));
  beforeEach(() => { resetWallet(); seen = []; price = 600; });

  const call = async (payMode = "paid") => {
    const { getExecutor } = await import("open-sse/executors/index.js");
    const ex = getExecutor("nexus-p2p");
    return ex.execute({
      model: "qwen2.5:7b",
      body: { model: "qwen2.5:7b", messages: [{ role: "user", content: "hi" }], stream: false },
      stream: false,
      credentials: { apiKey: "test-key", providerSpecificData: { baseUrl: base, payMode } },
    });
  };

  it("pays a pinned gateway's quote once and records the verified receipt", async () => {
    await wallet.createOrImport(EVM_SK);
    await wallet.updatePassport({ enabled: true, maxPerRequestMicroUsd: 1000, maxPerDayMicroUsd: 5000, chains: ["base"] });
    await wallet.pinGateway(base, gw.pubHex);
    const result = await call();
    const { response } = result;
    expect(response.status).toBe(200);
    expect(result.network.paid).toMatchObject({ status: "paid", microUsd: 600, chain: "base" });
    expect(seen).toHaveLength(2);
    expect(seen[0].headers["payment-signature"]).toBeUndefined();
    const pay = JSON.parse(Buffer.from(seen[1].headers["payment-signature"], "base64").toString("utf8"));
    expect(pay.payload.authorization.from).toBe("0x2c7536E3605D9C16a7a3D7b1898e529396a65c23");
    expect(pay.accepted.amount).toBe("600");
    const st = wallet.status();
    expect(st.spends[0]).toMatchObject({ status: "paid", micro: 600, chain: "base", transaction: "0x" + "cd".repeat(32) });
    expect(st.spentTodayMicroUsd).toBe(600);
  });

  it("pays nothing to an unpinned gateway", async () => {
    await wallet.createOrImport(EVM_SK);
    await wallet.updatePassport({ enabled: true, maxPerRequestMicroUsd: 1000, maxPerDayMicroUsd: 5000, chains: ["base"] });
    const { response } = await call();
    expect(response.status).toBe(402);
    expect((await response.json()).error.code).toBe("nexus_pay_not_pinned");
    expect(seen).toHaveLength(1);
    expect(wallet.status().spends).toHaveLength(0);
  });

  it("pays nothing above the per-request cap", async () => {
    await wallet.createOrImport(EVM_SK);
    await wallet.updatePassport({ enabled: true, maxPerRequestMicroUsd: 500, maxPerDayMicroUsd: 5000, chains: ["base"] });
    await wallet.pinGateway(base, gw.pubHex);
    const { response } = await call();
    expect(response.status).toBe(402);
    expect((await response.json()).error.code).toBe("nexus_pay_budget");
    expect(seen).toHaveLength(1);
  });

  it("free mode never sends the paid header", async () => {
    const { response } = await call("free");
    expect(response.status).toBe(200);
    expect(seen[0].headers["x-p2p-pay"]).toBeUndefined();
  });
});
