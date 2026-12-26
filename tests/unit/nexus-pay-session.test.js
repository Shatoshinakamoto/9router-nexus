/**
 * NSR-33d: prepaid network sessions from the 9Router network wallet.
 *
 * A fake nexus-p2p-network gateway (loopback only) answers the session deposit quote, the paid open, session chat
 * jobs and the close route the way the real gateway does (P2P-AI-Gateways/Go/internal/gateway/pay_session.go).
 * The tests check that the executor pays one deposit per session, only to a pinned gateway and only for exactly
 * the deposit the person chose, sends the per-request cap as X-P2P-Budget, and opens a new session once when the
 * gateway says the old one is used up.
 *
 * Security covered: fail-closed payment checks (CWE-347), spending caps (CWE-770), one payment per open (CWE-837).
 * Test keys only; nothing here touches a real chain.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach, vi } from "vitest";

vi.setConfig({ testTimeout: 20000 });
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import crypto from "node:crypto";
import { quoteCanonical, receiptCanonical, checkDepositQuote, checkPassport } from "open-sse/services/nexusPay.js";

const EVM_SK = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"; // well-known test key
const USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const PAY_TO = "0x1111111111111111111111111111111111111111";

/** Ed25519 key from a 32-byte seed (PKCS#8 DER prefix for Ed25519). */
function edKey(seedHex) {
  const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(seedHex, "hex")]);
  const priv = crypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  const pubDer = crypto.createPublicKey(priv).export({ format: "der", type: "spki" });
  return { priv, pubHex: Buffer.from(pubDer).subarray(-32).toString("hex") };
}
const edSign = (priv, text) => crypto.sign(null, Buffer.from(text, "utf8"), priv).toString("hex");

let tmp;
let wallet;
beforeAll(async () => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), "nexus-wallet-sess-"));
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

describe("session deposit rules", () => {
  beforeEach(resetWallet);

  it("only takes a deposit quote for exactly the chosen amount, no fee", () => {
    const q = { model: "nexus-session", price_micro_usd: 50_000, fee_micro_usd: 0, max_prompt_tokens: 0, max_completion_tokens: 50_000 };
    expect(() => checkDepositQuote(q, 50_000)).not.toThrow();
    for (const bad of [
      { ...q, model: "qwen2.5:7b" },
      { ...q, price_micro_usd: 60_000, max_completion_tokens: 60_000 },
      { ...q, fee_micro_usd: 1 },
      { ...q, max_prompt_tokens: 5 },
    ]) {
      expect(() => checkDepositQuote(bad, 50_000)).toThrow(/session quote/);
    }
  });

  it("counts a deposit against the day cap but not the per-request cap", () => {
    const p = { enabled: true, maxPerRequestMicroUsd: 1000, maxPerDayMicroUsd: 100_000, expiresAt: 0, chains: ["base"], sessionDepositMicroUsd: 50_000 };
    expect(checkPassport(p, 50_000, 0, 1_800_000_000, { deposit: true })).toBe(null);
    expect(checkPassport(p, 50_000, 60_000, 1_800_000_000, { deposit: true })?.code).toBe("nexus_pay_budget");
    expect(checkPassport({ ...p, sessionDepositMicroUsd: 0 }, 50_000, 0, 1_800_000_000, { deposit: true })?.code).toBe("nexus_pay_session_off");
    expect(checkPassport(p, 50_000, 0, 1_800_000_000)?.code).toBe("nexus_pay_budget"); // a plain job still obeys max/request
  });

  it("validates the deposit setting", async () => {
    await wallet.createOrImport(EVM_SK);
    await expect(wallet.updatePassport({ sessionDepositMicroUsd: 5 })).rejects.toThrow(/session deposit/); // below 0.01 USD
    await expect(wallet.updatePassport({ maxPerDayMicroUsd: 20_000, sessionDepositMicroUsd: 30_000 })).rejects.toThrow(/daily limit/);
    await expect(wallet.updatePassport({ sessionDepositMicroUsd: 1.5 })).rejects.toThrow();
    const p = await wallet.updatePassport({ maxPerDayMicroUsd: 100_000, sessionDepositMicroUsd: 50_000 });
    expect(p.sessionDepositMicroUsd).toBe(50_000);
  });
});

describe("nexus-p2p executor prepaid sessions", () => {
  const gw = edKey("53".repeat(32));
  const COST = 20_000; // what one fake job draws
  let server;
  let base;
  let seen;
  let sessions; // id -> balance
  let quoteDeposit; // null = quote what was asked

  function sendJson(res, status, obj, headers = {}) {
    res.writeHead(status, { "content-type": "application/json", ...headers });
    res.end(JSON.stringify(obj));
  }

  function handler(req, res) {
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", () => {
      seen.push({ method: req.method, url: req.url, headers: req.headers, body });
      const now = Math.floor(Date.now() / 1000);
      if (req.url === "/v1/p2p/pay/sessions" && req.method === "POST") {
        const want = JSON.parse(body).deposit_micro_usd;
        const sig = req.headers["payment-signature"];
        if (!sig) {
          const dep = quoteDeposit ?? want;
          const quote = {
            quote_id: "q_" + crypto.randomBytes(16).toString("hex"), gateway_id: "gw-test", key_id: "key-1",
            job_hash: "00".repeat(32), model: "nexus-session", max_prompt_tokens: 0, max_completion_tokens: dep,
            price_micro_usd: dep, fee_micro_usd: 0, issued_at: now, expires_at: now + 120,
            accepts: [{ scheme: "exact", network: "eip155:8453", amount: String(dep), asset: USDC_BASE, payTo: PAY_TO, maxTimeoutSeconds: 120, extra: { name: "USD Coin", version: "2" } }],
            gateway_pubkey: gw.pubHex,
          };
          quote.signature = edSign(gw.priv, quoteCanonical(quote));
          const pr = { x402Version: 2, error: "payment_required", accepts: quote.accepts, extensions: { "nexus-quote": { info: quote } } };
          return sendJson(res, 402, pr, { "payment-required": Buffer.from(JSON.stringify(pr)).toString("base64") });
        }
        const pay = JSON.parse(Buffer.from(sig, "base64").toString("utf8"));
        const q = pay.extensions["nexus-quote"].info;
        const receipt = {
          receipt_id: "r_" + crypto.randomBytes(16).toString("hex"), status: "settled", quote_id: q.quote_id, gateway_id: q.gateway_id,
          key_id: q.key_id, model: q.model, price_micro_usd: q.price_micro_usd, fee_micro_usd: 0, network: pay.accepted.network,
          asset: pay.accepted.asset, amount: pay.accepted.amount, pay_to: pay.accepted.payTo, payer: pay.payload.authorization.from,
          transaction: "0x" + "ab".repeat(32), at: now,
        };
        receipt.signature = edSign(gw.priv, receiptCanonical(receipt));
        const id = "ps_" + crypto.randomBytes(16).toString("hex");
        sessions.set(id, q.price_micro_usd);
        return sendJson(res, 201, { session: { session_id: id, deposit_micro_usd: q.price_micro_usd, balance_micro_usd: q.price_micro_usd, expires_at: now + 86400, state: "open" }, receipt });
      }
      const close = /^\/v1\/p2p\/pay\/sessions\/(ps_[0-9a-f]{32})\/close$/.exec(req.url);
      if (close) {
        sessions.delete(close[1]);
        return sendJson(res, 200, { closed: close[1] });
      }
      if (req.headers["x-p2p-pay"] === "session") {
        const id = req.headers["x-p2p-pay-session"];
        if (!sessions.has(id)) return sendJson(res, 404, { error: { message: "unknown", type: "session_unknown", code: "session_unknown" } });
        const bal = sessions.get(id);
        if (bal < COST) return sendJson(res, 402, { error: { message: "used up", type: "session_exhausted", code: "session_exhausted" } });
        sessions.set(id, bal - COST);
        return sendJson(res, 200, { choices: [{ message: { role: "assistant", content: "session" } }] }, { "x-p2p-pay-session-balance": String(bal - COST) });
      }
      return sendJson(res, 200, { choices: [{ message: { role: "assistant", content: "free" } }] });
    });
  }

  beforeAll(async () => {
    server = http.createServer(handler);
    await new Promise((r) => server.listen(0, "127.0.0.1", r));
    base = `http://127.0.0.1:${server.address().port}`;
  });
  afterAll(() => new Promise((r) => server.close(r)));
  beforeEach(() => { resetWallet(); seen = []; sessions = new Map(); quoteDeposit = null; });

  const call = async () => {
    const { getExecutor } = await import("open-sse/executors/index.js");
    return getExecutor("nexus-p2p").execute({
      model: "qwen2.5:7b",
      body: { model: "qwen2.5:7b", messages: [{ role: "user", content: "hi" }], stream: false },
      stream: false,
      credentials: { apiKey: "test-key", providerSpecificData: { baseUrl: base, payMode: "session" } },
    });
  };
  const setup = async ({ pin = true, deposit = 50_000 } = {}) => {
    await wallet.createOrImport(EVM_SK);
    await wallet.updatePassport({ enabled: true, maxPerRequestMicroUsd: 30_000, maxPerDayMicroUsd: 200_000, chains: ["base"], sessionDepositMicroUsd: deposit });
    if (pin) await wallet.pinGateway(base, gw.pubHex);
  };
  const opens = () => seen.filter((s) => s.url === "/v1/p2p/pay/sessions" && s.headers["payment-signature"]);
  const jobs = () => seen.filter((s) => s.headers["x-p2p-pay"] === "session");

  it("pays one deposit, then draws several jobs from the session with the per-request cap", async () => {
    await setup();
    const r1 = await call();
    const r2 = await call();
    expect(r1.response.status).toBe(200);
    expect(r2.response.status).toBe(200);
    expect(opens()).toHaveLength(1);
    expect(jobs()).toHaveLength(2);
    for (const j of jobs()) {
      expect(j.headers["x-p2p-budget"]).toBe("max=30000");
      expect(j.headers["payment-signature"]).toBeUndefined();
      expect(j.headers["x-p2p-pay-session"]).toMatch(/^ps_[0-9a-f]{32}$/);
    }
    // The pay route gets no routing or pay headers of the chat path.
    expect(seen[0].headers["x-p2p-pay"]).toBeUndefined();
    expect(r2.network.paid).toMatchObject({ status: "session", balanceMicroUsd: 10_000 });
    const st = wallet.status();
    expect(st.spentTodayMicroUsd).toBe(50_000);
    expect(st.spends[0]).toMatchObject({ status: "paid", micro: 50_000, kind: "session_deposit", transaction: "0x" + "ab".repeat(32) });
    expect(Object.values(st.sessions)[0]).toMatchObject({ depositMicroUsd: 50_000, balanceMicroUsd: 10_000 });
  });

  it("closes a used-up session and opens a new one once", async () => {
    await setup();
    await call();
    await call();
    const r3 = await call(); // 10_000 left < 20_000: exhausted -> close -> reopen -> job
    expect(r3.response.status).toBe(200);
    expect(opens()).toHaveLength(2);
    expect(seen.some((s) => s.url.endsWith("/close"))).toBe(true);
    expect(wallet.status().spentTodayMicroUsd).toBe(100_000);
  });

  it("pays nothing when sessions are off or the gateway is not pinned", async () => {
    await setup({ deposit: 0 });
    let r = await call();
    expect(r.response.status).toBe(402);
    expect((await r.response.json()).error.code).toBe("nexus_pay_session_off");
    expect(seen).toHaveLength(0);

    resetWallet();
    await setup({ pin: false });
    r = await call();
    expect(r.response.status).toBe(402);
    expect((await r.response.json()).error.code).toBe("nexus_pay_not_pinned");
    expect(opens()).toHaveLength(0);
    expect(wallet.status().spends).toHaveLength(0);
  });

  it("pays nothing for a quote that is not the chosen deposit", async () => {
    await setup();
    quoteDeposit = 90_000;
    const r = await call();
    expect(r.response.status).toBe(402);
    expect((await r.response.json()).error.code).toBe("nexus_pay_bad_quote");
    expect(opens()).toHaveLength(0);
    expect(wallet.status().spends).toHaveLength(0);
  });
});
