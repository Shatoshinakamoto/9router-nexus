/**
 * /api/network-wallet/key — create, import or remove the network wallet's spending key (NSR-32).
 *
 * POST   { action: "create" }                     -> new random key; answers the address only.
 * POST   { action: "import", secretKeyHex: "..." } -> import a 32-byte hex key; answers the address only.
 * DELETE                                            -> remove the key and switch paid use off.
 *
 * Auth: dashboardGuard ALWAYS_PROTECTED and LOCAL_ONLY (loopback browser with a loopback Origin), because a secret
 * key passes through this route on import (CWE-319, CWE-352 via the Origin check).
 * Security: the key is never echoed or logged (CWE-532); it is encrypted at rest by networkWallet (CWE-312).
 */
import { NextResponse } from "next/server";
import * as wallet from "@/lib/networkWallet.js";

export const dynamic = "force-dynamic";
const NO_STORE = { "Cache-Control": "no-store" };

export async function POST(request) {
  let body;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON" }, { status: 400, headers: NO_STORE });
  }
  const action = body?.action;
  if (action !== "create" && action !== "import") {
    return NextResponse.json({ error: 'action must be "create" or "import"' }, { status: 400, headers: NO_STORE });
  }
  if (action === "import" && typeof body.secretKeyHex !== "string") {
    return NextResponse.json({ error: "secretKeyHex is required to import" }, { status: 400, headers: NO_STORE });
  }
  try {
    const { address } = await wallet.createOrImport(action === "import" ? body.secretKeyHex : null);
    return NextResponse.json({ address }, { headers: NO_STORE });
  } catch (err) {
    // Our own messages only; never the key (CWE-209, CWE-532).
    return NextResponse.json({ error: String(err?.message || "Could not save the key").slice(0, 200) }, { status: 400, headers: NO_STORE });
  }
}

export async function DELETE() {
  try {
    await wallet.removeWallet();
    return NextResponse.json({ removed: true }, { headers: NO_STORE });
  } catch {
    return NextResponse.json({ error: "Could not remove the wallet." }, { status: 500, headers: NO_STORE });
  }
}
