/**
 * networkWallet.js — the 9Router network wallet for paid NEXUS P2P network use (NSR-32).
 *
 * Holds ONE spending key (EVM / secp256k1) that the person funds with only what they want 9Router to be able to
 * spend, their spending rules ("passport": on/off, per-request cap, per-day cap, expiry, ranked chains), the payment
 * key they pinned for each gateway, and a list of what was spent (with the gateway's signed receipts).
 *
 * Storage: DATA_DIR/network-wallet.json (0600). The spending key inside is encrypted with AES-256-GCM under a
 * random 32-byte key in DATA_DIR/network-wallet.key (0600). Both live outside the SQLite database on purpose, so
 * database backups and cloud sync never carry the wallet. Neither file is ever sent anywhere.
 *
 * Trust boundaries: callers are the dashboard API (authenticated, see dashboardGuard) and the nexus-p2p executor.
 *
 * Security:
 *   - CWE-312 / NIST SC-28: key encrypted at rest (AES-256-GCM, random 96-bit IV, auth tag checked on read).
 *   - CWE-732: files created 0600; the key file must be a regular file.
 *   - CWE-532: the secret key is never returned by status(), never logged.
 *   - CWE-362: spend checks and reservations run under one in-process lock, so two parallel requests can not
 *     both pass the daily cap.
 *   - CWE-20: passport values and pins are allow-list validated.
 * Dependencies: node:crypto, node:fs; @noble/curves 2.5.1 (secp256k1 key generation) via nexusPay.evmAddress.
 */
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { getDataDir } from "@/lib/dataDir.js";
import { evmAddress, utcDay, WALLET_CHAINS, checkPassport } from "open-sse/services/nexusPay.js";
import { solanaAddress } from "open-sse/services/nexusPaySolana.js";

const WALLET_FILE = "network-wallet.json";
const KEY_FILE = "network-wallet.key";
const MAX_SPENDS = 1000;
const MAX_PINS = 64;
const MAX_MICRO = 1_000_000_000_000; // 1,000,000 USD; caps above this are refused as typos
const HEX64 = /^[0-9a-f]{64}$/;

export const DEFAULT_PASSPORT = Object.freeze({
  enabled: false,
  maxPerRequestMicroUsd: 50_000, // 0.05 USD
  maxPerDayMicroUsd: 1_000_000, // 1 USD
  expiresAt: 0,
  chains: ["base"],
});

let lock = Promise.resolve();
/** Run fn while holding the wallet lock (serializes read-check-write; CWE-362). */
function withLock(fn) {
  const run = lock.then(fn, fn);
  lock = run.then(() => undefined, () => undefined);
  return run;
}

function dir() {
  return process.env.NETWORK_WALLET_DIR || getDataDir();
}

function writePrivate(file, data) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${crypto.randomBytes(6).toString("hex")}.tmp`;
  fs.writeFileSync(tmp, data, { mode: 0o600 });
  fs.renameSync(tmp, file); // atomic replace
  try { fs.chmodSync(file, 0o600); } catch { /* Windows: ACLs apply */ }
}

/** The at-rest encryption key; created on first use. */
function encKey() {
  const file = path.join(dir(), KEY_FILE);
  if (fs.existsSync(file)) {
    const st = fs.lstatSync(file);
    if (!st.isFile()) throw new Error("network-wallet.key must be a regular file");
    const k = Buffer.from(fs.readFileSync(file, "utf8").trim(), "hex");
    if (k.length !== 32) throw new Error("network-wallet.key is damaged");
    return k;
  }
  const k = crypto.randomBytes(32);
  writePrivate(file, k.toString("hex") + "\n");
  return k;
}

function seal(secret) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", encKey(), iv);
  const ct = Buffer.concat([c.update(secret), c.final()]);
  return { iv: iv.toString("hex"), tag: c.getAuthTag().toString("hex"), ct: ct.toString("hex") };
}

function unseal(box) {
  const d = crypto.createDecipheriv("aes-256-gcm", encKey(), Buffer.from(box.iv, "hex"));
  d.setAuthTag(Buffer.from(box.tag, "hex"));
  return Uint8Array.from(Buffer.concat([d.update(Buffer.from(box.ct, "hex")), d.final()]));
}

function load() {
  const file = path.join(dir(), WALLET_FILE);
  if (!fs.existsSync(file)) return { version: 1, wallet: null, passport: { ...DEFAULT_PASSPORT }, pins: {}, spends: [] };
  const w = JSON.parse(fs.readFileSync(file, "utf8"));
  w.passport = { ...DEFAULT_PASSPORT, ...(w.passport || {}) };
  w.pins = w.pins || {};
  w.spends = Array.isArray(w.spends) ? w.spends : [];
  return w;
}

function save(w) {
  writePrivate(path.join(dir(), WALLET_FILE), JSON.stringify(w, null, 2));
}

/** Normalized gateway origin used as the pin key (lowercase scheme://host[:port]). */
export function gatewayId(baseUrl) {
  const u = new URL(String(baseUrl));
  return `${u.protocol}//${u.host}`.toLowerCase();
}

function spentToday(w, nowSec) {
  const day = utcDay(nowSec);
  return w.spends.filter((s) => s.day === day && s.status !== "released").reduce((n, s) => n + (s.micro || 0), 0);
}

function walletSolanaAddress(wallet) {
  if (wallet.solanaAddress) return wallet.solanaAddress;
  const sk = unseal(wallet.sealed);
  try { return solanaAddress(sk); } finally { sk.fill(0); }
}

/** Public view: never the secret key. */
export function status(nowSec = Math.floor(Date.now() / 1000)) {
  const w = load();
  return {
    address: w.wallet?.address || null,
    chainFamily: w.wallet ? "evm" : null,
    // NSR-36: the Solana address comes from the same secret through HKDF (a separate Ed25519 key); public data.
    solanaAddress: w.wallet ? walletSolanaAddress(w.wallet) : null,
    passport: w.passport,
    walletChains: WALLET_CHAINS,
    pins: w.pins,
    spentTodayMicroUsd: spentToday(w, nowSec),
    spends: w.spends.slice(-100).reverse(),
  };
}

/** Create a new random spending key, or import a 32-byte hex key. Refuses to overwrite an existing wallet. */
export function createOrImport(secretHex) {
  return withLock(() => {
    const w = load();
    if (w.wallet) throw new Error("A wallet already exists. Remove it first.");
    let sk;
    if (secretHex) {
      const h = String(secretHex).trim().toLowerCase().replace(/^0x/, "");
      if (!HEX64.test(h)) throw new Error("A spending key is 64 hex characters.");
      sk = Uint8Array.from(Buffer.from(h, "hex"));
    } else {
      sk = Uint8Array.from(crypto.randomBytes(32));
    }
    let address;
    try {
      address = evmAddress(sk);
    } catch {
      throw new Error("That is not a valid spending key.");
    }
    w.wallet = { family: "evm", address, solanaAddress: solanaAddress(sk), sealed: seal(Buffer.from(sk)), createdAt: Math.floor(Date.now() / 1000) };
    save(w);
    sk.fill(0);
    return { address };
  });
}

/** Remove the spending key (passport, pins and history stay). */
export function removeWallet() {
  return withLock(() => {
    const w = load();
    w.wallet = null;
    w.passport.enabled = false;
    save(w);
  });
}

/** Validate and store passport fields (any subset). */
export function updatePassport(patch) {
  return withLock(() => {
    const w = load();
    const p = { ...w.passport };
    if ("enabled" in patch) p.enabled = patch.enabled === true;
    for (const k of ["maxPerRequestMicroUsd", "maxPerDayMicroUsd", "expiresAt"]) {
      if (k in patch) {
        const v = Number(patch[k]);
        if (!Number.isSafeInteger(v) || v < 0 || (k !== "expiresAt" && v > MAX_MICRO)) throw new Error(`${k} must be a whole number in range`);
        p[k] = v;
      }
    }
    if ("chains" in patch) {
      if (!Array.isArray(patch.chains) || patch.chains.length > 13 || new Set(patch.chains).size !== patch.chains.length ||
          !patch.chains.every((c) => WALLET_CHAINS.includes(c))) {
        throw new Error("chains must be a list of supported chains without repeats");
      }
      p.chains = patch.chains;
    }
    if (p.maxPerRequestMicroUsd > p.maxPerDayMicroUsd) throw new Error("The per-request limit can not be above the daily limit.");
    if (p.enabled && !w.wallet) throw new Error("Create or import a wallet before switching paid use on.");
    w.passport = p;
    save(w);
    return p;
  });
}

/** Pin (or with pubHex null, unpin) a gateway's payment key. */
export function pinGateway(baseUrl, pubHex) {
  return withLock(() => {
    const w = load();
    const id = gatewayId(baseUrl);
    if (pubHex === null) {
      delete w.pins[id];
    } else {
      const h = String(pubHex || "").toLowerCase();
      if (!HEX64.test(h)) throw new Error("A gateway payment key is 64 hex characters.");
      if (!(id in w.pins) && Object.keys(w.pins).length >= MAX_PINS) throw new Error("Too many pinned gateways.");
      w.pins[id] = h;
    }
    save(w);
    return w.pins;
  });
}

/** The pinned key for a gateway base URL, or "". */
export function pinnedKey(baseUrl) {
  try {
    return load().pins[gatewayId(baseUrl)] || "";
  } catch {
    return "";
  }
}

/**
 * Check the passport and reserve the amount before paying (so parallel requests can't overspend).
 * Returns { reservationId, passport, secretKey } — the caller must zero secretKey after signing and call
 * settleReservation or releaseReservation.
 * @throws {NexusPayError} from checkPassport, or Error when there is no wallet.
 */
export function reserve({ priceMicro, quoteId, gateway, nowSec }) {
  return withLock(() => {
    const w = load();
    if (!w.wallet) throw Object.assign(new Error("No network wallet. Create one in Network Wallet."), { code: "nexus_pay_no_wallet", status: 402 });
    const refusal = checkPassport(w.passport, priceMicro, spentToday(w, nowSec), nowSec);
    if (refusal) throw refusal;
    const reservationId = crypto.randomBytes(8).toString("hex");
    w.spends.push({ id: reservationId, day: utcDay(nowSec), at: nowSec, micro: priceMicro, quoteId, gateway, status: "reserved" });
    if (w.spends.length > MAX_SPENDS) w.spends = w.spends.slice(-MAX_SPENDS);
    save(w);
    return { reservationId, passport: w.passport, secretKey: unseal(w.wallet.sealed) };
  });
}

/**
 * Finish a reservation. status: "paid" (receipt verified), "unconfirmed" (payment sent, no valid receipt: still
 * counts against the caps) or "released" (nothing was sent).
 */
export function finishReservation(reservationId, statusWord, extra = {}) {
  return withLock(() => {
    const w = load();
    const s = w.spends.find((x) => x.id === reservationId);
    if (!s) return;
    s.status = statusWord;
    for (const k of ["network", "chain", "transaction", "receiptId", "receipt"]) if (extra[k] !== undefined) s[k] = extra[k];
    save(w);
  });
}
