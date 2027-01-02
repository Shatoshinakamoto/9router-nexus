"use client";

/**
 * QuickGo.js — "Go to" (Ctrl+K or the search button in the header): finds every page by what it does (UIX-32).
 * Security: the pages are a fixed list in the code (no open redirect, CWE-601); typed text is only compared (CWE-1333).
 */
import { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { useRouter } from "next/navigation";
import { findPlaces } from "@/shared/utils/easyChoices";
import { translate } from "@/i18n/runtime";
import { useDialogBehavior } from "./Modal";
import { cn } from "@/shared/utils/cn";

export default function QuickGo() {
  const [open, setOpen] = useState(false);
  useEffect(() => {
    const onKey = (e) => {
      if (!(e.ctrlKey || e.metaKey) || e.shiftKey || e.altKey || e.key.toLowerCase() !== "k") return;
      // Another dialog keeps the keyboard: leaving the page would lose what was typed there.
      if (document.querySelector('[role="dialog"], [role="alertdialog"]')) return;
      e.preventDefault();
      setOpen(true);
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);
  return (
    <>
      <button
        type="button" onClick={() => setOpen(true)} title="Go to… (Ctrl+K)" aria-label="Go to…"
        className="flex h-9 items-center gap-2 rounded-full px-3 text-xs text-text-muted transition-colors lg-inset hover:text-text-main"
      >
        <span aria-hidden="true" className="material-symbols-outlined text-[18px]">search</span>
        <span className="hidden md:inline">Go to…</span>
        <kbd className="hidden lg:inline font-mono text-[10px] opacity-70">Ctrl K</kbd>
      </button>
      {open && createPortal(<Panel onClose={() => setOpen(false)} />, document.body)}
    </>
  );
}

function Panel({ onClose }) {
  const router = useRouter();
  const panelRef = useRef(null);
  const listRef = useRef(null);
  const [text, setText] = useState("");
  const [at, setAt] = useState(0);
  const found = findPlaces(text);
  useDialogBehavior({ isOpen: true, onClose, panelRef });
  useEffect(() => { listRef.current?.children[at]?.scrollIntoView({ block: "nearest" }); }, [at]);
  const go = (p) => { if (p) { onClose(); router.push(p.href); } };

  return (
    <div className="fixed inset-0 z-50 flex justify-center p-4 pt-[12vh]">
      <div className="absolute inset-0 lg-scrim" onClick={onClose} />
      <div ref={panelRef} role="dialog" aria-modal="true" aria-label="Go to a page" tabIndex={-1} className="relative flex h-fit max-h-[70vh] w-full max-w-xl flex-col rounded-[22px] border border-border bg-bg shadow-xl">
        <input
          role="combobox" aria-expanded={found.length > 0} aria-controls="quick-go-list" aria-autocomplete="list"
          aria-activedescendant={found[at] ? `quick-go-${at}` : undefined}
          aria-label="What do you want to do?" placeholder="What do you want to do?" autoComplete="off" spellCheck={false} maxLength={100}
          value={text}
          onChange={(e) => { setText(e.target.value); setAt(0); }}
          onKeyDown={(e) => {
            if (e.key === "Enter") { e.preventDefault(); go(found[at]); }
            else if ((e.key === "ArrowDown" || e.key === "ArrowUp") && found.length) {
              e.preventDefault();
              setAt((i) => (i + (e.key === "ArrowDown" ? 1 : found.length - 1)) % found.length);
            }
          }}
          className="m-3 rounded-[14px] px-3.5 py-2.5 text-[16px] text-text-main lg-inset focus:outline-none focus:ring-2 focus:ring-brand-500/25 sm:text-sm"
        />
        <ul ref={listRef} id="quick-go-list" role="listbox" aria-label="Pages" className="min-h-0 overflow-y-auto custom-scrollbar px-2 pb-2">
          {found.map((p, i) => (
            <li
              key={p.title} id={`quick-go-${i}`} role="option" aria-selected={i === at}
              onMouseDown={(e) => e.preventDefault()} onClick={() => go(p)}
              className={cn("cursor-pointer rounded-[12px] px-3 py-2 text-sm text-text-main", i === at ? "bg-primary/15" : "hover:bg-surface-2")}
            >
              {translate(p.title)}
              <span className="block text-xs text-text-muted">{translate(p.text)}</span>
            </li>
          ))}
        </ul>
        {found.length === 0 && <p role="status" className="px-5 pb-4 text-sm text-text-muted">Nothing has these words. Try one word, for example &quot;key&quot;.</p>}
      </div>
    </div>
  );
}
