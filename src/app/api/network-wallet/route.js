/**
 * /api/network-wallet — status and spending rules of the 9Router network wallet (NSR-32).
 *
 * GET   -> address, spending rules (passport), pinned gateway keys, today's spend, recent spends. Never the key.
 * PATCH -> update spending rules: { enabled, maxPerRequestMicroUsd, maxPerDayMicroUsd, expiresAt, chains, sessionDepositMicroUsd }.
 *
 * Auth: dashboardGuard ALWAYS_PROTECTED (dashboard session required even when requireLogin is off).
 * Security: strict field allow-list (CWE-915), values validated in networkWallet.updatePassport (CWE-20),
 * no-store responses, error texts are our own (CWE-209).
 */
import { NextResponse } from "next/server";
import * as wallet from "@/lib/networkWallet.js";

export const dynamic = "force-dynamic";
const NO_STORE = { "Cache-Control": "no-store" };
const PASSPORT_KEYS = new Set(["enabled", "maxPerRequestMicroUsd", "maxPerDayMicroUsd", "expiresAt", "chains", "sessionDepositMicroUsd"]);

export async function GET() {
  try {
    return NextResponse.json(wallet.status(), { headers: NO_STORE });
  } catch {
    return NextResponse.json({ error: "Could not read the network wallet." }, { status: 500, headers: NO_STORE });
  }
}

export async function PATCH(request) {
  let body;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON" }, { status: 400, headers: NO_STORE });
  }
  if (!body || typeof body !== "object" || Array.isArray(body) || !Object.keys(body).every((k) => PASSPORT_KEYS.has(k))) {
    return NextResponse.json({ error: "Unknown field" }, { status: 400, headers: NO_STORE });
  }
  try {
    const passport = await wallet.updatePassport(body);
    return NextResponse.json({ passport }, { headers: NO_STORE });
  } catch (err) {
    return NextResponse.json({ error: String(err?.message || "Could not save").slice(0, 200) }, { status: 400, headers: NO_STORE });
  }
}
