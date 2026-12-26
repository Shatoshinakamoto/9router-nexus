"use client";

/**
 * FirstSteps.js — three steps on the start page for a person who has not connected anything yet (UIX-32).
 * It leaves once a provider is connected. It only links to pages; it reads the list of connections and keeps nothing.
 * Security: only the number of connections is used, never their names or keys. A failed read shows nothing.
 */
import { useEffect, useState } from "react";
import Link from "next/link";
import Card from "./Card";

const STEPS = [
  { href: "/dashboard/providers", title: "1. Connect an AI", text: "Sign in to an account, paste an API key, or add a server on this computer such as LM Studio." },
  { href: "/dashboard/cli-tools", title: "2. Set up your app", text: "Pick Claude Code, Codex, OpenCode or another app. 9Router fills in the address and the key." },
  { href: "/dashboard/combos", title: "3. Add a fallback (optional)", text: "Put several models behind one name, so that work goes on when one has reached its limit." },
];

export default function FirstSteps() {
  const [empty, setEmpty] = useState(false);
  useEffect(() => {
    let live = true;
    fetch("/api/providers", { cache: "no-store" })
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => { if (live) setEmpty(Array.isArray(d?.connections) && d.connections.length === 0); })
      .catch(() => {});
    return () => { live = false; };
  }, []);
  if (!empty) return null;
  return (
    <section aria-label="First steps">
      <Card className="lg-pane">
        <h2 className="mb-4 text-lg font-semibold">What to do first</h2>
        <ol className="grid gap-3 md:grid-cols-3">
          {STEPS.map((s) => (
            <li key={s.href}>
              <Link href={s.href} className="flex h-full flex-col gap-1 rounded-[14px] border border-border p-4 transition-colors hover:bg-surface-2">
                <span className="text-sm font-medium text-text-main">{s.title}</span>
                <span className="text-xs text-text-muted">{s.text}</span>
              </Link>
            </li>
          ))}
        </ol>
        <p className="mt-4 text-xs text-text-muted">Looking for something else? Press Ctrl+K and type what you want to do.</p>
      </Card>
    </section>
  );
}
