/**
 * POST /api/oauth/nexus-p2p/sign-in — the dashboard's steps for signing in to a nexus-p2p gateway (NSR-8).
 *
 * Body: { step, ... }
 *   look-up { baseUrl }                                                  -> { gatewayId, accountServices }
 *   start   { baseUrl, gatewayId, accountService, reconnectConnectionId? } -> { state, authUrl }
 *   status  { state }                                                    -> { status: pending|done|error, error? }
 *   finish  { state, address }                                           -> same as status (pasted browser address)
 *   cancel  { state }                                                    -> { ok: true }
 *
 * Trust boundary: dashboard users only (dashboardGuard protects /api/oauth). Work is in src/lib/oauth/utils/nexusP2pSignIn.js.
 * Security: JSON only, so a foreign page can't send it as a form (CWE-352); bounded text fields (CWE-20); fixed error
 * texts (CWE-209); no code, verifier or token in any answer (CWE-200).
 */
import { NextResponse } from "next/server";
import { NexusP2pSelectorError } from "open-sse/services/nexusP2p.js";
import { lookUpSignIn } from "open-sse/services/nexusP2pAuth.js";
import { beginSignIn, cancelSignIn, finishWithAddress, signInStatus } from "@/lib/oauth/utils/nexusP2pSignIn";

export const dynamic = "force-dynamic";
const MAX_TEXT = 4096;

const STEPS = {
  "look-up": (b) => lookUpSignIn(b.baseUrl),
  start: (b) => beginSignIn(b),
  status: (b) => signInStatus(b.state),
  finish: (b) => finishWithAddress(b.state, b.address),
  cancel: (b) => { cancelSignIn(b.state); return { ok: true }; },
};

const answer = (status, body) => NextResponse.json(body, { status, headers: { "Cache-Control": "no-store" } });

export async function POST(request) {
  if (!/^application\/json\s*(;|$)/i.test(request.headers.get("content-type") || "")) return answer(415, { error: "Send application/json" });
  let body;
  try {
    body = await request.json();
  } catch {
    return answer(400, { error: "Invalid JSON" });
  }
  const texts = body && typeof body === "object" && !Array.isArray(body) ? Object.values(body) : [null];
  if (texts.some((v) => typeof v !== "string" || v.length > MAX_TEXT) || !Object.hasOwn(STEPS, body.step || "")) {
    return answer(400, { error: "Unknown step or bad field" });
  }
  try {
    return answer(200, await STEPS[body.step](body));
  } catch (err) {
    if (err instanceof NexusP2pSelectorError) return answer(400, { error: err.message });
    console.log("nexus-p2p sign-in failed:", err?.name);
    return answer(500, { error: "The sign-in failed" });
  }
}
