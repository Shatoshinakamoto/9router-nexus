"use client";

/**
 * NetworkWalletClient — dashboard UI for paid nexus-p2p-network jobs (NSR-32).
 *
 * What it does:
 *   - shows the spending wallet's address (never its key), lets the owner create, import or remove it;
 *   - edits the spending passport: on/off switch, per-request and per-day caps (USD), expiry, allowed chains;
 *   - lists nexus-p2p connections, switches each between free and paid, and pins each gateway's quote key;
 *   - shows today's spend and the last payments.
 *
 * Trust boundaries: everything shown comes from our own /api/network-wallet* and /api/providers routes. Text
 * from gateways (ids, keys) is rendered as React text only (auto-escaped, CWE-79); no dangerouslySetInnerHTML.
 * Security: the import field is type="password", cleared right after sending, and the key is never read back
 * (the API never returns it). Spending stays off until the owner switches it on (deny by default, NIST AC-3).
 */

import { useCallback, useEffect, useState } from "react";
import { Card, Button, Input, Select, Toggle, ConfirmModal } from "@/shared/components";
import { SPEND_PER_DAY, SPEND_PER_REQUEST } from "@/shared/utils/easyChoices";

const MICRO = 1_000_000;
const toUsd = (micro) => (Number(micro || 0) / MICRO).toFixed(2);
/** Parse a USD text field into whole micro-dollars; null when it is not a non-negative number. */
const toMicro = (text) => {
  const n = Number(String(text).trim());
  if (!Number.isFinite(n) || n < 0 || n > 1_000_000) return null;
  return Math.round(n * MICRO);
};
const dateText = (sec) => (sec ? new Date(sec * 1000).toISOString().slice(0, 10) : "");

async function api(path, options = {}) {
  const res = await fetch(path, {
    ...options,
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
  });
  let data = {};
  try {
    data = await res.json();
  } catch {
    data = {};
  }
  if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
  return data;
}

export default function NetworkWalletClient() {
  const [state, setState] = useState(null);
  const [connections, setConnections] = useState([]);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [importKey, setImportKey] = useState("");
  const [confirmRemove, setConfirmRemove] = useState(false);
  const [caps, setCaps] = useState({ perRequest: "", perDay: "", expires: "", chains: [] });

  /** Read wallet status and the nexus-p2p connections (no state changes here). */
  const fetchAll = async () => {
    const data = await api("/api/network-wallet");
    const prov = await api("/api/providers");
    return { data, conns: (prov.connections || []).filter((c) => c.provider === "nexus-p2p") };
  };

  const apply = useCallback(({ data, conns }) => {
    setState(data);
    setCaps({
      perRequest: toUsd(data.passport.maxPerRequestMicroUsd),
      perDay: toUsd(data.passport.maxPerDayMicroUsd),
      expires: dateText(data.passport.expiresAt),
      chains: data.passport.chains || [],
      deposit: toUsd(data.passport.sessionDepositMicroUsd || 0),
    });
    setConnections(conns);
  }, []);

  const load = async () => apply(await fetchAll());

  useEffect(() => {
    let live = true;
    fetchAll()
      .then((r) => { if (live) apply(r); })
      .catch((err) => { if (live) setError(err.message); });
    return () => { live = false; };
  }, [apply]);

  const run = async (fn, okText) => {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await fn();
      if (okText) setNotice(okText);
      await load();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const createWallet = () => run(() => api("/api/network-wallet/key", { method: "POST", body: JSON.stringify({ action: "create" }) }), "New spending wallet created.");
  const importWallet = () => {
    const secretKeyHex = importKey;
    setImportKey(""); // SECURITY: drop the key from page state as soon as it is sent.
    return run(() => api("/api/network-wallet/key", { method: "POST", body: JSON.stringify({ action: "import", secretKeyHex }) }), "Spending key imported.");
  };
  const removeWallet = () => {
    setConfirmRemove(false);
    return run(() => api("/api/network-wallet/key", { method: "DELETE" }), "Spending key removed.");
  };

  const patchPassport = (patch, okText) => run(() => api("/api/network-wallet", { method: "PATCH", body: JSON.stringify(patch) }), okText);

  const saveCaps = () => {
    const perRequest = toMicro(caps.perRequest);
    const perDay = toMicro(caps.perDay);
    // NSR-33d: blank or 0 switches prepaid sessions off.
    const deposit = caps.deposit ? toMicro(caps.deposit) : 0;
    if (perRequest === null || perDay === null || deposit === null) return setError("Caps must be dollar amounts like 0.05.");
    let expiresAt = 0;
    if (caps.expires) {
      const t = Date.parse(`${caps.expires}T23:59:59Z`);
      if (!Number.isFinite(t)) return setError("Pick a valid expiry date.");
      expiresAt = Math.floor(t / 1000);
    }
    return patchPassport({ maxPerRequestMicroUsd: perRequest, maxPerDayMicroUsd: perDay, expiresAt, chains: caps.chains, sessionDepositMicroUsd: deposit }, "Spending caps saved.");
  };

  const toggleChain = (chain) =>
    setCaps((c) => ({ ...c, chains: c.chains.includes(chain) ? c.chains.filter((x) => x !== chain) : [...c.chains, chain] }));

  const setPayMode = (conn, payMode) =>
    run(() => api(`/api/providers/${encodeURIComponent(conn.id)}`, { method: "PUT", body: JSON.stringify({ providerSpecificData: { payMode } }) }),
      payMode === "paid" ? `${conn.name || "Connection"} now pays for jobs within your caps.`
        : payMode === "session" ? `${conn.name || "Connection"} now uses prepaid sessions within your caps.`
          : `${conn.name || "Connection"} uses the free network only.`);

  const pinConnection = (conn) =>
    run(() => api("/api/network-wallet/pin", { method: "POST", body: JSON.stringify({ connectionId: conn.id }) }), "Gateway quote key pinned.");
  const unpin = (gateway) =>
    run(() => api("/api/network-wallet/pin", { method: "DELETE", body: JSON.stringify({ baseUrl: gateway }) }), "Gateway unpinned.");

  if (!state) {
    return (
      <div className="flex flex-col gap-6">
        {error ? <Card><p className="text-sm text-red-600 dark:text-red-400">{error}</p></Card> : <Card><p className="text-sm text-text-muted">Loading…</p></Card>}
      </div>
    );
  }

  const { passport, address, solanaAddress, walletChains = [], pins = {}, spends = [], spentTodayMicroUsd = 0, sessions = {} } = state;
  const pinEntries = Object.entries(pins);
  const sessionEntries = Object.entries(sessions);

  return (
    <div className="flex flex-col gap-6">
      {error && <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-700 dark:text-red-400">{error}</div>}
      {notice && <div className="rounded-lg border border-green-500/30 bg-green-500/10 p-3 text-sm text-green-700 dark:text-green-400">{notice}</div>}

      <Card title="Spending wallet" subtitle="Pays nexus-p2p-network gateways for paid jobs. Free jobs never touch it." icon="account_balance_wallet">
        {address ? (
          <div className="flex flex-col gap-3">
            <div className="text-sm">
              <span className="text-text-muted">Address (same on every EVM chain): </span>
              <code className="break-all">{address}</code>
            </div>
            {solanaAddress ? (
              <div className="text-sm">
                <span className="text-text-muted">Solana address: </span>
                <code className="break-all">{solanaAddress}</code>
              </div>
            ) : null}
            <p className="text-xs text-text-muted">
              Keep only a small balance here: this key signs payments without asking each time, within the caps below.
              The key is stored encrypted on this machine and can not be shown again.
            </p>
            <div>
              <Button variant="danger" size="sm" icon="delete" disabled={busy} onClick={() => setConfirmRemove(true)}>Remove key</Button>
            </div>
          </div>
        ) : (
          <div className="flex flex-col gap-3">
            <p className="text-sm text-text-muted">No spending key yet. Create a new one and send it a small USDC balance, or import a key you already hold.</p>
            <div>
              <Button icon="add" disabled={busy} onClick={createWallet}>Create wallet</Button>
            </div>
            <div className="flex gap-2 items-end">
              <Input
                label="Import key (64 hex characters)"
                type="password"
                autoComplete="off"
                value={importKey}
                onChange={(e) => setImportKey(e.target.value)}
                className="flex-1"
              />
              <Button variant="secondary" disabled={busy || !importKey.trim()} onClick={importWallet}>Import</Button>
            </div>
            <p className="text-xs text-text-muted">Importing only works from a browser on this machine.</p>
          </div>
        )}
      </Card>

      <Card title="Spending caps" subtitle={`Spent today (UTC): $${toUsd(spentTodayMicroUsd)} of $${toUsd(passport.maxPerDayMicroUsd)}`} icon="savings">
        <div className="flex flex-col gap-4">
          <Toggle
            checked={passport.enabled}
            disabled={busy || (!address && !passport.enabled)}
            onChange={(v) => patchPassport({ enabled: v }, v ? "Paid use switched on." : "Paid use switched off.")}
            label="Allow paid jobs"
            description="When off, every paid request is refused before anything is signed."
          />
          <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
            <Input label="Max per request (USD)" value={caps.perRequest} choices={SPEND_PER_REQUEST} onChange={(e) => setCaps({ ...caps, perRequest: e.target.value })} />
            <Input label="Max per day (USD)" value={caps.perDay} choices={SPEND_PER_DAY} onChange={(e) => setCaps({ ...caps, perDay: e.target.value })} />
            <Input label="Stop paying after (optional)" type="date" value={caps.expires} onChange={(e) => setCaps({ ...caps, expires: e.target.value })} />
            <Input label="Session deposit (USD, 0 = off)" value={caps.deposit} onChange={(e) => setCaps({ ...caps, deposit: e.target.value })} />
          </div>
          <p className="text-xs text-text-muted">
            A prepaid session pays this deposit once and draws many jobs from it (between $0.01 and $10, counted against
            the daily limit). Unused balance is recorded for a refund when the session is closed or expires.
          </p>
          <div>
            <div className="mb-2 text-sm font-medium">Chains this wallet may pay on</div>
            <div className="flex flex-wrap gap-3">
              {walletChains.map((chain) => (
                <label key={chain} className="flex items-center gap-1.5 text-sm">
                  <input type="checkbox" checked={caps.chains.includes(chain)} onChange={() => toggleChain(chain)} />
                  {chain}
                </label>
              ))}
            </div>
            <p className="mt-1 text-xs text-text-muted">Sui has no x402 payment scheme, so it is never paid on. Order matters: the first allowed chain the gateway accepts is used.</p>
          </div>
          <div>
            <Button icon="save" disabled={busy} onClick={saveCaps}>Save caps</Button>
          </div>
        </div>
      </Card>

      <Card title="Gateways" subtitle="Paid jobs only go to gateways whose quote key you pinned." icon="hub">
        <div className="flex flex-col gap-3">
          {connections.length === 0 && (
            <p className="text-sm text-text-muted">No nexus-p2p connections. Add one under Providers → nexus-p2p-network.</p>
          )}
          {connections.map((conn) => (
            <div key={conn.id} className="flex flex-wrap items-end gap-3 rounded-lg border border-border p-3">
              <div className="min-w-[160px] flex-1">
                <div className="text-sm font-medium">{conn.name || conn.id}</div>
                <div className="text-xs text-text-muted break-all">{conn.providerSpecificData?.baseUrl || "gateway on this machine"}</div>
              </div>
              <Select
                label="Payment"
                value={["paid", "session"].includes(conn.providerSpecificData?.payMode) ? conn.providerSpecificData.payMode : "free"}
                disabled={busy}
                onChange={(e) => setPayMode(conn, e.target.value)}
                options={[
                  { value: "free", label: "Free only" },
                  { value: "paid", label: "Paid allowed" },
                  { value: "session", label: "Prepaid session" },
                ]}
              />
              <Button variant="secondary" size="sm" icon="push_pin" disabled={busy} onClick={() => pinConnection(conn)}>Pin quote key</Button>
            </div>
          ))}
          {sessionEntries.length > 0 && (
            <div className="mt-2">
              <div className="mb-1 text-sm font-medium">Open prepaid sessions</div>
              {sessionEntries.map(([gateway, sess]) => (
                <div key={gateway} className="py-1 text-xs">
                  <span className="break-all"><code>{gateway}</code>: ${toUsd(sess.balanceMicroUsd ?? sess.depositMicroUsd)} left of ${toUsd(sess.depositMicroUsd)}, until {dateText(sess.expiresAt)}</span>
                </div>
              ))}
            </div>
          )}
          {pinEntries.length > 0 && (
            <div className="mt-2">
              <div className="mb-1 text-sm font-medium">Pinned gateway keys</div>
              {pinEntries.map(([gateway, key]) => (
                <div key={gateway} className="flex items-center justify-between gap-2 py-1 text-xs">
                  <span className="break-all"><code>{gateway}</code> → <code>{key.slice(0, 16)}…</code></span>
                  <Button variant="ghost" size="sm" disabled={busy} onClick={() => unpin(gateway)}>Unpin</Button>
                </div>
              ))}
            </div>
          )}
          <p className="text-xs text-text-muted">
            Pinning fetches the key once over the connection&apos;s own URL. Check it against the key your gateway operator published.
          </p>
        </div>
      </Card>

      <Card title="Recent payments" icon="receipt_long">
        {spends.length === 0 ? (
          <p className="text-sm text-text-muted">No paid jobs yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-text-muted">
                <tr><th className="py-1 pr-3">When (UTC)</th><th className="pr-3">Gateway</th><th className="pr-3">USD</th><th className="pr-3">Status</th><th>Transaction</th></tr>
              </thead>
              <tbody>
                {spends.map((s) => (
                  <tr key={s.id} className="border-t border-border">
                    <td className="py-1 pr-3">{new Date((s.at || 0) * 1000).toISOString().replace("T", " ").slice(0, 19)}</td>
                    <td className="pr-3 break-all">{s.gateway}</td>
                    <td className="pr-3">{toUsd(s.micro)}</td>
                    <td className="pr-3">{s.status}</td>
                    <td className="break-all">{s.transaction || ""}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <ConfirmModal
        isOpen={confirmRemove}
        onClose={() => setConfirmRemove(false)}
        onConfirm={removeWallet}
        title="Remove spending key?"
        message="The key is deleted from this machine and can not be shown again. Move any balance off this address first, or keep your own copy of the key."
        confirmText="Remove"
        variant="danger"
      />
    </div>
  );
}
