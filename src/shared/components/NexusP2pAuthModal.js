"use client";

/**
 * NexusP2pAuthModal — sign in to a nexus-p2p gateway with a universal account (NSR-8).
 *
 * Steps: type the gateway address -> check what the gateway says (its id and account service) -> sign in in the
 * browser -> done. When the gateway can't say it, both values can be typed. When 9Router runs on another computer, the
 * person pastes the address their browser ended on.
 *
 * Security: id and account service are always shown before the sign-in opens, because a hostile gateway could name
 * another gateway's id (CWE-441). No code or token passes through this window; the server keeps them.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import PropTypes from "prop-types";
import { Modal, Button, Input, Select } from "@/shared/components";

const POLL_MS = 1500;

/** Send one step to the server. @throws {Error} with the server's text. */
async function send(step, fields = {}) {
  const res = await fetch("/api/oauth/nexus-p2p/sign-in", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ step, ...fields }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || "The sign-in failed");
  return data;
}

export default function NexusP2pAuthModal({ isOpen, connection, onSuccess, onClose }) {
  const saved = connection?.providerSpecificData || {};
  const [phase, setPhase] = useState("address"); // address | confirm | browser
  const [baseUrl, setBaseUrl] = useState(saved.baseUrl || "");
  const [gatewayId, setGatewayId] = useState(saved.gatewayId || "");
  const [service, setService] = useState(saved.accountService || "");
  const [services, setServices] = useState([]);
  const [typed, setTyped] = useState(false); // true when the gateway could not say its id
  const [attempt, setAttempt] = useState(null);
  const [address, setAddress] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const attemptRef = useRef(null);

  const run = async (work) => {
    setBusy(true);
    setError("");
    try {
      await work();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const lookUp = () => run(async () => {
    try {
      const info = await send("look-up", { baseUrl });
      setGatewayId(info.gatewayId);
      setServices(info.accountServices);
      setService(info.accountServices[0]);
      setTyped(false);
    } catch (err) {
      setServices([]);
      setTyped(true);
      setError(err.message);
    }
    setPhase("confirm");
  });

  const start = () => {
    // Opened before the request, because browsers block windows that open after a wait.
    const popup = window.open("about:blank", "_blank", "width=600,height=760");
    return run(async () => {
      try {
        const next = await send("start", {
          baseUrl, gatewayId, accountService: service, ...(connection ? { reconnectConnectionId: connection.id } : {}),
        });
        attemptRef.current = next.state;
        setAttempt(next);
        setPhase("browser");
        if (popup) {
          popup.opener = null; // SECURITY: the sign-in page can't reach back into the dashboard (CWE-1022)
          popup.location.replace(next.authUrl);
        }
      } catch (err) {
        popup?.close();
        throw err;
      }
    });
  };

  const settle = useCallback((result) => {
    if (result.status === "pending") return;
    attemptRef.current = null;
    setAttempt(null);
    if (result.status === "done") {
      onSuccess?.();
      return;
    }
    setError(result.error || "The sign-in failed");
    setPhase("confirm");
  }, [onSuccess]);

  // Ask until the browser part is over; the server ends an attempt after ten minutes by itself.
  useEffect(() => {
    if (!attempt) return undefined;
    let stopped = false;
    let timer;
    const ask = async () => {
      try {
        const result = await send("status", { state: attempt.state });
        if (stopped) return;
        settle(result);
        if (result.status !== "pending") return;
      } catch (err) {
        if (stopped) return;
        settle({ status: "error", error: err.message });
        return;
      }
      timer = setTimeout(ask, POLL_MS);
    };
    timer = setTimeout(ask, POLL_MS);
    return () => { stopped = true; clearTimeout(timer); };
  }, [attempt, settle]);

  // Closing the window ends an open attempt.
  useEffect(() => () => {
    if (attemptRef.current) send("cancel", { state: attemptRef.current }).catch(() => {});
  }, []);

  const back = () => {
    if (attemptRef.current) send("cancel", { state: attemptRef.current }).catch(() => {});
    attemptRef.current = null;
    setAttempt(null);
    setError("");
    setPhase(phase === "browser" ? "confirm" : "address");
  };

  return (
    <Modal isOpen={isOpen} title="Sign in to a NEXUS P2P gateway" onClose={onClose} size="lg">
      <div className="flex flex-col gap-4">
        {phase === "address" && (
          <>
            <p className="text-sm text-text-muted">Use your account instead of an API key. 9Router asks the gateway where to sign in.</p>
            <Input label="Gateway address" value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} placeholder="https://gateway.example.net" />
          </>
        )}

        {phase === "confirm" && (
          <>
            <p className="text-sm text-text-muted">
              {typed
                ? "Enter the values the gateway's operator gave you."
                : "The gateway gave these values. Go on only if you know this gateway and trust this account service."}
            </p>
            <p className="break-all text-sm">Gateway: <strong>{baseUrl}</strong></p>
            {typed ? (
              <>
                <Input label="Gateway id" value={gatewayId} onChange={(e) => setGatewayId(e.target.value)} placeholder="my-gateway" />
                <Input label="Account service" value={service} onChange={(e) => setService(e.target.value)} placeholder="https://accounts.example.net" />
              </>
            ) : (
              <>
                <p className="break-all text-sm">Gateway id: <strong>{gatewayId}</strong></p>
                {services.length > 1 ? (
                  <Select label="Account service" value={service} onChange={(e) => setService(e.target.value)} options={services.map((s) => ({ value: s, label: s }))} />
                ) : (
                  <p className="break-all text-sm">Account service: <strong>{service}</strong></p>
                )}
              </>
            )}
            <p className="text-xs text-text-muted">9Router may then use models and run agents with your account on this gateway, nothing else.</p>
          </>
        )}

        {phase === "browser" && (
          <>
            <p className="text-sm">Finish the sign-in in the browser window. This window goes on by itself.</p>
            <p className="text-xs text-text-muted">
              No window? <a href={attempt?.authUrl} target="_blank" rel="noopener noreferrer" className="text-primary underline">Open the sign-in page</a>
            </p>
            <Input
              label="Only if the browser shows an error at the end: paste its address here"
              value={address}
              onChange={(e) => setAddress(e.target.value)}
              placeholder="http://127.0.0.1:..."
            />
          </>
        )}

        {error && <p className="text-sm text-red-500" role="alert">{error}</p>}

        <div className="flex gap-2">
          {phase === "address" && <Button onClick={lookUp} fullWidth disabled={busy || !baseUrl.trim()} loading={busy}>Continue</Button>}
          {phase === "confirm" && <Button onClick={start} fullWidth disabled={busy || !gatewayId.trim() || !service.trim()} loading={busy}>Sign in</Button>}
          {phase === "browser" && (
            <Button
              onClick={() => run(async () => settle(await send("finish", { state: attempt.state, address })))}
              fullWidth
              disabled={busy || !address.trim()}
              loading={busy}
            >
              Use this address
            </Button>
          )}
          {phase === "address"
            ? <Button onClick={onClose} variant="ghost" fullWidth>Cancel</Button>
            : <Button onClick={back} variant="ghost" fullWidth>Back</Button>}
        </div>
      </div>
    </Modal>
  );
}

NexusP2pAuthModal.propTypes = {
  isOpen: PropTypes.bool.isRequired,
  connection: PropTypes.shape({ id: PropTypes.string.isRequired, providerSpecificData: PropTypes.object }),
  onSuccess: PropTypes.func,
  onClose: PropTypes.func.isRequired,
};
