/**
 * networkWallet.js — the 9Router network wallet for paid NEXUS P2P network use (NSR-32).
 *
 * Holds ONE spending key (EVM / secp256k1) that the person funds with only what they want 9Router to be able to
 * spend, their spending rules ("passport": on/off, per-request cap, per-day cap, expiry, ranked chains), the payment
 * key they pinned for each gateway, and a list of what was spent (with the gateway's signed receipts).
 *
 * Storage: DATA_DIR/network-wallet.json (0600 / private Windows DACL). The spending key inside is encrypted with AES-256-GCM under a
 * random 32-byte key in DATA_DIR/network-wallet.key (0600 / private Windows DACL). Both live outside the SQLite database on purpose, so
 * database backups and cloud sync never carry the wallet. Neither file is ever sent anywhere.
 *
 * Trust boundaries: callers are the dashboard API (authenticated, see dashboardGuard) and the nexus-p2p executor.
 *
 * Security:
 *   - CWE-312 / NIST SC-28: key encrypted at rest (AES-256-GCM, random 96-bit IV, auth tag checked on read).
 *   - CWE-732: files created 0600 on POSIX and restricted via explicit NTFS DACLs (current user + SYSTEM only, inheritance disabled) on Windows; the key file must be a regular file.
 *   - CWE-532: the secret key is never returned by status(), never logged.
 *   - CWE-362: spend checks and reservations run under both an in-process queue and an exclusive NETWORK_WALLET_DIR lockfile (`network-wallet.lock`), so parallel requests across workers cannot both pass the daily cap.
 *   - CWE-20: passport values and pins are allow-list validated.
 *   - NSR-33d prepaid sessions: the open session per gateway (id, deposit, last balance, expiry) is kept here too;
 *     a deposit is reserved against the daily cap like any payment, and session ids are allow-listed.
 * Dependencies: node:crypto, node:fs, node:child_process; @noble/curves 2.5.1 (secp256k1 key generation) via nexusPay.evmAddress.
 */
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import { getDataDir } from "@/lib/dataDir.js";
import { evmAddress, utcDay, WALLET_CHAINS, checkPassport, SESSION_DEPOSIT_MIN, SESSION_DEPOSIT_MAX } from "open-sse/services/nexusPay.js";
import { solanaAddress } from "open-sse/services/nexusPaySolana.js";

const WALLET_FILE = "network-wallet.json";
const KEY_FILE = "network-wallet.key";
const LOCK_FILE = "network-wallet.lock";
const LOCK_TIMEOUT_MS = 10_000;
const LOCK_STALE_MS = 30_000;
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
  // NSR-33d: prepaid session deposit (0 = sessions off). One chain payment covers many jobs on a gateway.
  sessionDepositMicroUsd: 0,
});
const SESSION_ID = /^ps_[0-9a-f]{32}$/;

let cachedWinSid = null;
const securedDirs = new Set();

function windowsSystemExe(name) {
  return path.join(process.env.SystemRoot || "C:\\Windows", "System32", name);
}

function windowsUserSid() {
  if (cachedWinSid) return cachedWinSid;
  const out = execFileSync(windowsSystemExe("whoami.exe"), ["/user", "/fo", "csv", "/nh"], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true,
    timeout: 5000,
  });
  const match = /S-1-\d+(?:-\d+)+/.exec(out);
  if (!match) throw new Error("Could not determine Windows user SID for wallet ACL");
  cachedWinSid = match[0];
  return cachedWinSid;
}

function restrictWindowsDacl(targetPath, { isDir = false } = {}) {
  if (process.platform !== "win32") return;
  const sid = windowsUserSid();
  const perm = isDir ? "(OI)(CI)(F)" : "(F)";
  execFileSync(
    windowsSystemExe("icacls.exe"),
    [targetPath, "/inheritance:r", "/grant:r", `*${sid}:${perm}`, `*S-1-5-18:${perm}`],
    { stdio: ["ignore", "pipe", "pipe"], windowsHide: true, timeout: 5000 }
  );
}

function ensurePrivateDir(directory) {
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  if (process.platform !== "win32") return;
  const st = fs.statSync(directory);
  const key = `${directory}\0${st.dev}\0${st.ino}`;
  if (securedDirs.has(key)) return;
  restrictWindowsDacl(directory, { isDir: true });
  securedDirs.add(key);
}

function isPidAlive(pid) {
  if (!Number.isSafeInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === "EPERM";
  }
}

function tryBreakStaleLock(lockFile) {
  let stat;
  try {
    stat = fs.lstatSync(lockFile);
  } catch {
    return;
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Error("network-wallet.lock must be a regular file");
  }
  const ageMs = Date.now() - stat.mtimeMs;
  if (ageMs < 1000) return;
  let pid = 0;
  try {
    const raw = fs.readFileSync(lockFile, "utf8").trim();
    pid = Number.parseInt(raw.split(/\s+/)[0], 10);
  } catch { /* ignore transient read error */ }
  if (ageMs > LOCK_STALE_MS || (Number.isSafeInteger(pid) && pid > 0 && !isPidAlive(pid))) {
    try { fs.unlinkSync(lockFile); } catch { /* another waiter won cleanup */ }
  }
}

async function acquireDirLock(directory) {
  ensurePrivateDir(directory);
  const lockFile = path.join(directory, LOCK_FILE);
  const deadline = Date.now() + LOCK_TIMEOUT_MS;
  while (true) {
    try {
      const fd = fs.openSync(lockFile, "wx", 0o600);
      try {
        fs.writeFileSync(fd, `${process.pid}\n`);
      } finally {
        fs.closeSync(fd);
      }
      return lockFile;
    } catch (err) {
      if (err?.code !== "EEXIST") throw err;
      tryBreakStaleLock(lockFile);
      if (Date.now() >= deadline) {
        throw Object.assign(new Error("Timed out waiting for the network wallet lock."), {
          code: "nexus_pay_wallet_busy",
          status: 503,
        });
      }
      await new Promise((r) => setTimeout(r, 10 + crypto.randomInt(15)));
    }
  }
}

let lock = Promise.resolve();
/** Run fn while holding the in-process queue and exclusive NETWORK_WALLET_DIR lockfile (CWE-362). */
function withLock(fn) {
  const run = lock.then(async () => {
    const lockFile = await acquireDirLock(dir());
    try {
      return await fn();
    } finally {
      try { fs.unlinkSync(lockFile); } catch { /* best-effort lock release */ }
    }
  });
  lock = run.then(() => undefined, () => undefined);
  return run;
}

function dir() {
  return process.env.NETWORK_WALLET_DIR || getDataDir();
}

function syncDirectory(directory) {
  if (process.platform === "win32") return; // Windows does not support opening directories for fsync through node:fs.
  const fd = fs.openSync(directory, fs.constants.O_RDONLY);
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}

// Atomic, durable replacement: write a same-directory exclusive temp file, fsync it, restrict ACLs, rename, then fsync the parent.
function writePrivate(file, data) {
  const directory = path.dirname(file);
  ensurePrivateDir(directory);
  const tmp = `${file}.${crypto.randomBytes(12).toString("hex")}.tmp`;
  const bytes = Buffer.isBuffer(data) ? data : Buffer.from(String(data), "utf8");
  let renamed = false;
  try {
    const fd = fs.openSync(tmp, "wx", 0o600);
    try {
      let offset = 0;
      while (offset < bytes.length) {
        const written = fs.writeSync(fd, bytes, offset, bytes.length - offset, offset);
        if (written <= 0) throw new Error("wallet file write made no progress");
        offset += written;
      }
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    restrictWindowsDacl(tmp);
    for (let attempt = 0; ; attempt++) {
      try {
        fs.renameSync(tmp, file);
        break;
      } catch (err) {
        if (process.platform !== "win32" || attempt >= 4 || !["EPERM", "EBUSY", "EACCES"].includes(err?.code)) throw err;
      }
    }
    renamed = true;
    if (process.platform !== "win32") fs.chmodSync(file, 0o600);
    syncDirectory(directory);
  } finally {
    if (!renamed) {
      try { fs.unlinkSync(tmp); } catch { /* best-effort cleanup after a failed write */ }
    }
  }
}

// Read bounded private state through one opened regular-file handle. Reject symlinks, path swaps and growth.
function readPrivate(file, maxBytes) {
  for (let attempt = 0; ; attempt++) {
    const before = fs.lstatSync(file);
    if (!before.isFile() || before.isSymbolicLink() || before.size > maxBytes) {
      throw new Error("wallet state must be a bounded regular file");
    }
    const fd = fs.openSync(file, fs.constants.O_RDONLY);
    try {
      const opened = fs.fstatSync(fd);
      const current = fs.statSync(file);
      if (!opened.isFile() || opened.size > maxBytes ||
          opened.dev !== before.dev || opened.ino !== before.ino ||
          current.dev !== opened.dev || current.ino !== opened.ino) {
        if (attempt < 2) continue;
        throw new Error("wallet state changed while opening");
      }
      const buffer = Buffer.alloc(maxBytes + 1);
      let offset = 0;
      while (offset < buffer.length) {
        const count = fs.readSync(fd, buffer, offset, buffer.length - offset, offset);
        if (count === 0) break;
        offset += count;
      }
      if (offset > maxBytes) throw new Error("wallet state exceeds byte limit");
      return buffer.subarray(0, offset).toString("utf8");
    } finally {
      fs.closeSync(fd);
    }
  }
}

/** The at-rest encryption key; created on first use. */
function encKey() {
  const file = path.join(dir(), KEY_FILE);
  if (fs.existsSync(file)) {
    const raw = readPrivate(file, 128).trim();
    if (!HEX64.test(raw)) throw new Error("network-wallet.key is damaged");
    const key = Buffer.from(raw, "hex");
    if (key.length !== 32) {
      key.fill(0);
      throw new Error("network-wallet.key is damaged");
    }
    return key;
  }
  const key = crypto.randomBytes(32);
  try {
    writePrivate(file, key.toString("hex") + "\n");
    return key;
  } catch (error) {
    key.fill(0);
    throw error;
  }
}

function seal(secret) {
  const iv = crypto.randomBytes(12);
  const key = encKey();
  try {
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    const ciphertext = Buffer.concat([cipher.update(secret), cipher.final()]);
    return { iv: iv.toString("hex"), tag: cipher.getAuthTag().toString("hex"), ct: ciphertext.toString("hex") };
  } finally {
    key.fill(0);
  }
}

function unseal(box) {
  const key = encKey();
  let plaintext;
  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(box.iv, "hex"));
    decipher.setAuthTag(Buffer.from(box.tag, "hex"));
    plaintext = Buffer.concat([decipher.update(Buffer.from(box.ct, "hex")), decipher.final()]);
    return Uint8Array.from(plaintext);
  } finally {
    key.fill(0);
    plaintext?.fill(0);
  }
}

function load() {
  const file = path.join(dir(), WALLET_FILE);
  if (!fs.existsSync(file)) return { version: 1, wallet: null, passport: { ...DEFAULT_PASSPORT }, pins: {}, spends: [], sessions: {} };
  const w = JSON.parse(readPrivate(file, 4 * 1024 * 1024));
  if (!w || typeof w !== "object" || Array.isArray(w) || w.version !== 1) {
    throw new Error("network-wallet.json has an unsupported or invalid format");
  }
  if (w.wallet !== null && (!w.wallet || typeof w.wallet !== "object" || Array.isArray(w.wallet))) {
    throw new Error("network-wallet.json contains an invalid wallet record");
  }
  if (w.passport !== undefined && (!w.passport || typeof w.passport !== "object" || Array.isArray(w.passport))) {
    throw new Error("network-wallet.json contains an invalid passport");
  }
  if (w.pins !== undefined && (!w.pins || typeof w.pins !== "object" || Array.isArray(w.pins))) {
    throw new Error("network-wallet.json contains invalid gateway pins");
  }
  if (w.spends !== undefined && (!Array.isArray(w.spends) || w.spends.length > MAX_SPENDS)) {
    throw new Error("network-wallet.json contains invalid spend history");
  }
  if (w.sessions !== undefined && (!w.sessions || typeof w.sessions !== "object" || Array.isArray(w.sessions))) {
    throw new Error("network-wallet.json contains invalid prepaid sessions");
  }
  const result = {
    ...w,
    passport: { ...DEFAULT_PASSPORT, ...(w.passport || {}) },
    pins: w.pins || {},
    spends: w.spends || [],
    sessions: w.sessions || {}
  };
  for (const spend of result.spends) {
    if (!spend || typeof spend !== "object" || !Number.isSafeInteger(spend.micro) || spend.micro < 0 ||
        !/^\d{4}-\d{2}-\d{2}$/.test(spend.day) ||
        !["reserved", "paid", "unconfirmed", "released"].includes(spend.status)) {
      throw new Error("network-wallet.json contains an invalid spend record");
    }
  }
  return result;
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
    sessions: w.sessions,
    spends: w.spends.slice(-100).reverse(),
  };
}

/** Create a new random spending key, or import a 32-byte hex key. Refuses to overwrite an existing wallet. */
export function createOrImport(secretHex) {
  return withLock(() => {
    const w = load();
    if (w.wallet) throw new Error("A wallet already exists. Remove it first.");
    let sk;
    try {
      if (secretHex) {
        const h = String(secretHex).trim().toLowerCase().replace(/^0x/, "");
        if (!HEX64.test(h)) throw new Error("A spending key is 64 hex characters.");
        sk = Uint8Array.from(Buffer.from(h, "hex"));
      } else {
        sk = Uint8Array.from(crypto.randomBytes(32));
      }
      let address;
      let solana;
      try {
        address = evmAddress(sk);
        solana = solanaAddress(sk);
      } catch {
        throw new Error("That is not a valid spending key.");
      }
      const sealed = seal(sk);
      w.wallet = { family: "evm", address, solanaAddress: solana, sealed, createdAt: Math.floor(Date.now() / 1000) };
      save(w);
      return { address };
    } finally {
      sk?.fill(0);
    }
  });
}

/** Remove the spending key (passport, pins and history stay). */
export function removeWallet() {
  return withLock(() => {
    const w = load();
    w.wallet = null;
    w.passport.enabled = false;
    save(w);
    const keyFile = path.join(dir(), KEY_FILE);
    try {
      fs.unlinkSync(keyFile);
      syncDirectory(dir());
    } catch (error) {
      if (error?.code !== "ENOENT") throw error;
    }
  });
}

/** Validate and store passport fields (any subset). */
export function updatePassport(patch) {
  return withLock(() => {
    const w = load();
    const p = { ...w.passport };
    if ("enabled" in patch) p.enabled = patch.enabled === true;
    for (const k of ["maxPerRequestMicroUsd", "maxPerDayMicroUsd", "expiresAt", "sessionDepositMicroUsd"]) {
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
    // NSR-33d: a session deposit is 0 (off) or within the gateway's bounds, and never above the daily limit.
    if (p.sessionDepositMicroUsd && (p.sessionDepositMicroUsd < SESSION_DEPOSIT_MIN || p.sessionDepositMicroUsd > SESSION_DEPOSIT_MAX)) {
      throw new Error("A session deposit is between 0.01 and 10 USD (or 0 for off).");
    }
    if (p.sessionDepositMicroUsd > p.maxPerDayMicroUsd) throw new Error("The session deposit can not be above the daily limit.");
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
export function reserve({ priceMicro, quoteId, gateway, nowSec, deposit = false }) {
  return withLock(() => {
    const w = load();
    if (!w.wallet) throw Object.assign(new Error("No network wallet. Create one in Network Wallet."), { code: "nexus_pay_no_wallet", status: 402 });
    const today = utcDay(nowSec);
    const refusal = checkPassport(w.passport, priceMicro, spentToday(w, nowSec), nowSec, { deposit });
    if (refusal) throw refusal;
    // Never truncate today's spend records: doing so would undercount the daily cap. Old terminal history may
    // be pruned, but current-day and unresolved reservations remain until explicitly reconciled.
    if (w.spends.length >= MAX_SPENDS) {
      const cutoff = utcDay(nowSec - 7 * 24 * 60 * 60);
      w.spends = w.spends.filter(s => s.status !== "released" && (s.day >= cutoff || s.status === "reserved" || s.status === "unconfirmed"));
      if (w.spends.length >= MAX_SPENDS) {
        throw Object.assign(new Error("Wallet spend history is full; refusing additional automatic payments."), {
          code: "nexus_pay_history_full", status: 429
        });
      }
    }
    const reservationId = crypto.randomBytes(16).toString("hex");
    w.spends.push({ id: reservationId, day: today, at: nowSec, micro: priceMicro, quoteId, gateway, status: "reserved", ...(deposit ? { kind: "session_deposit" } : {}) });
    save(w);
    return { reservationId, passport: w.passport, secretKey: unseal(w.wallet.sealed) };
  });
}

/**
 * Finish a reservation exactly once. Terminal states cannot be rewritten: a paid or unconfirmed reservation can
 * never be changed to released, which would otherwise reduce the persisted daily-spend total.
 */
export function finishReservation(reservationId, statusWord, extra = {}) {
  return withLock(() => {
    if (!["paid", "unconfirmed", "released"].includes(statusWord)) {
      throw Object.assign(new Error("Invalid wallet reservation transition."), { code: "nexus_pay_reservation_state", status: 409 });
    }
    const w = load();
    const s = w.spends.find((x) => x.id === reservationId);
    if (!s) return;
    if (s.status !== "reserved") {
      if (s.status === statusWord) return; // idempotent replay
      throw Object.assign(new Error("Wallet reservation is already terminal."), { code: "nexus_pay_reservation_state", status: 409 });
    }
    if (statusWord === "paid" && (!extra.receipt || typeof extra.receipt !== "object" || !extra.receiptId)) {
      throw Object.assign(new Error("A verified receipt is required to mark a reservation paid."), { code: "nexus_pay_receipt_required", status: 409 });
    }
    s.status = statusWord;
    for (const k of ["network", "chain", "transaction", "receiptId", "receipt"]) if (extra[k] !== undefined) s[k] = extra[k];
    save(w);
  });
}

/**
 * NSR-33d: the open prepaid session this wallet holds for a gateway, or "" (none, or about to expire).
 * @param {string} baseUrl gateway base URL
 */
export function sessionFor(baseUrl, nowSec = Math.floor(Date.now() / 1000)) {
  try {
    const s = load().sessions[gatewayId(baseUrl)];
    return s && SESSION_ID.test(String(s.id)) && Number.isSafeInteger(s.balanceMicroUsd) &&
      s.balanceMicroUsd > 0 && s.expiresAt > nowSec + 60 ? s.id : "";
  } catch {
    return "";
  }
}

/** Remember a gateway session; its TTL must match the gateway's bounded 24-hour session contract. */
export function saveSession(baseUrl, { id, depositMicroUsd, expiresAt, receiptId }) {
  return withLock(() => {
    const nowSec = Math.floor(Date.now() / 1000);
    if (!SESSION_ID.test(String(id)) || !Number.isSafeInteger(depositMicroUsd) || depositMicroUsd < SESSION_DEPOSIT_MIN || depositMicroUsd > SESSION_DEPOSIT_MAX ||
        !Number.isSafeInteger(expiresAt) || expiresAt <= nowSec + 60 || expiresAt > nowSec + 24 * 60 * 60 + 60) {
      throw Object.assign(new Error("The gateway sent a malformed or unbounded session."), { code: "nexus_pay_session_bad", status: 502 });
    }
    const w = load();
    const gid = gatewayId(baseUrl);
    if (!(gid in w.sessions) && Object.keys(w.sessions).length >= MAX_PINS) {
      // Keep the store bounded: drop the session that expires first.
      const oldest = Object.entries(w.sessions).sort((a, b) => (a[1].expiresAt || 0) - (b[1].expiresAt || 0))[0];
      if (oldest) delete w.sessions[oldest[0]];
    }
    w.sessions[gid] = { id, depositMicroUsd, balanceMicroUsd: depositMicroUsd, expiresAt, receiptId: String(receiptId || "").slice(0, 64) };
    save(w);
  });
}

/** Note the balance the gateway reported after a job (X-P2P-Pay-Session-Balance). */
export function noteSessionBalance(baseUrl, id, balanceMicroUsd) {
  return withLock(() => {
    const w = load();
    const s = w.sessions[gatewayId(baseUrl)];
    if (!s || s.id !== id || !Number.isSafeInteger(balanceMicroUsd) || balanceMicroUsd < 0 || balanceMicroUsd > s.depositMicroUsd) return;
    s.balanceMicroUsd = balanceMicroUsd;
    save(w);
  });
}

/** Forget a gateway's session (it was closed, used up or is unknown there). */
export function dropSession(baseUrl, id) {
  return withLock(() => {
    const w = load();
    const gid = gatewayId(baseUrl);
    if (w.sessions[gid] && (!id || w.sessions[gid].id === id)) {
      delete w.sessions[gid];
      save(w);
    }
  });
}
