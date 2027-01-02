/**
 * /api/network-wallet/pin — pin or unpin a NEXUS gateway's payment key (NSR-32).
 *
 * POST   { connectionId }            -> read the key from that nexus-p2p connection's gateway
 *                                       (GET {baseUrl}/v1/p2p/pay/quote-key with the connection's API key) and pin it.
 * POST   { baseUrl, publicKeyHex }   -> pin a key the person got from the gateway operator (out of band).
 * DELETE { baseUrl }                 -> unpin.
 *
 * The executor pays only quotes signed by a pinned key (CWE-347). Pinning by connection trusts the gateway's
 * answer at that moment (trust on first use); the dashboard shows the key so the person can compare it with the
 * operator's published one.
 *
 * Auth: dashboardGuard ALWAYS_PROTECTED.
 * Security: the gateway URL is the connection's saved, already validated base URL (https, or http to loopback;
 * nexusP2p.resolveNexusP2pBaseUrl) — the request body can not choose where 9Router connects (CWE-918); 10 s
 * timeout, redirects refused, 8 KiB answer limit.
 */
import { NextResponse } from "next/server";
import * as wallet from "@/lib/networkWallet.js";
import { getProviderConnectionById } from "@/lib/localDb";
import { resolveNexusP2pBaseUrl, NexusP2pSelectorError } from "open-sse/services/nexusP2p.js";
import { nexusP2pBearer } from "open-sse/services/nexusP2pAuth.js";
import { checkAndRefreshToken } from "@/sse/services/tokenRefresh";

export const dynamic = "force-dynamic";
const NO_STORE = { "Cache-Control": "no-store" };
const HEX64 = /^[0-9a-f]{64}$/;

function bad(msg, status = 400) {
  return NextResponse.json({ error: msg }, { status, headers: NO_STORE });
}

export async function POST(request) {
  let body;
  try {
    body = await request.json();
  } catch {
    return bad("Invalid JSON");
  }
  try {
    if (typeof body?.connectionId === "string") {
      const conn = await getProviderConnectionById(body.connectionId);
      if (!conn || conn.provider !== "nexus-p2p") return bad("No NEXUS P2P connection with that id", 404);
      const baseUrl = resolveNexusP2pBaseUrl(conn.providerSpecificData?.baseUrl);
      const res = await fetch(`${baseUrl}/v1/p2p/pay/quote-key`, {
        headers: { Authorization: `Bearer ${nexusP2pBearer(await checkAndRefreshToken("nexus-p2p", conn))}` },
        redirect: "error",
        signal: AbortSignal.timeout(10_000),
      });
      const text = (await res.text()).slice(0, 8192);
      if (!res.ok) return bad(res.status === 404 ? "This gateway does not offer paid use." : `The gateway answered HTTP ${res.status}.`, 502);
      let info;
      try { info = JSON.parse(text); } catch { return bad("The gateway's answer was not JSON.", 502); }
      const key = String(info?.gateway_pubkey || "").toLowerCase();
      if (!HEX64.test(key)) return bad("The gateway's payment key is malformed.", 502);
      const pins = await wallet.pinGateway(baseUrl, key);
      return NextResponse.json({ pinned: wallet.gatewayId(baseUrl), publicKeyHex: key, pins }, { headers: NO_STORE });
    }
    if (typeof body?.baseUrl === "string" && typeof body?.publicKeyHex === "string") {
      const baseUrl = resolveNexusP2pBaseUrl(body.baseUrl);
      const pins = await wallet.pinGateway(baseUrl, body.publicKeyHex);
      return NextResponse.json({ pinned: wallet.gatewayId(baseUrl), pins }, { headers: NO_STORE });
    }
    return bad("Send { connectionId } or { baseUrl, publicKeyHex }");
  } catch (err) {
    if (err instanceof NexusP2pSelectorError) return bad(err.message);
    if (err?.name === "TimeoutError" || err?.name === "TypeError") return bad("Could not reach the gateway.", 502);
    return bad(String(err?.message || "Could not pin").slice(0, 200));
  }
}

export async function DELETE(request) {
  let body;
  try {
    body = await request.json();
  } catch {
    return bad("Invalid JSON");
  }
  try {
    const pins = await wallet.pinGateway(resolveNexusP2pBaseUrl(body?.baseUrl), null);
    return NextResponse.json({ pins }, { headers: NO_STORE });
  } catch (err) {
    return bad(String(err?.message || "Could not unpin").slice(0, 200));
  }
}
