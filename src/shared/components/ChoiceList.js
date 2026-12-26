"use client";

/**
 * ChoiceList.js — the list of choices below a text field (used by Input with `choices`, UIX-32).
 *
 * Purpose: keyboard, placing and drawing of a combobox list (ARIA combobox pattern). The field stays a plain text field:
 * typing always works, and a choice only fills it in.
 * Security: choices are drawn as text by React (CWE-79); the picked value passes the same checks as typed text (CWE-20).
 * The list is drawn at the end of the page, because a dialog with a transform would otherwise cut it off.
 */
import { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { filterChoices, lastEntry, pickInto } from "@/shared/utils/easyChoices";
import { cn } from "@/shared/utils/cn";

/**
 * State and handlers of one choice field.
 * @param {object} p
 * @param {React.RefObject<HTMLInputElement>} p.inputRef the text field
 * @param {string} p.value its text
 * @param {(text: string) => void} p.onText sets the text
 * @param {Array} [p.choices] undefined switches everything off
 * @param {string} [p.separator] "," or " " for a field with several values
 * @param {(choice: object) => void} [p.onPick] told after a pick
 */
export function useChoices({ inputRef, value, onText, choices, separator, onPick, disabled }) {
  const listId = useId();
  const listRef = useRef(null);
  const [open, setOpen] = useState(false);
  const [typing, setTyping] = useState(false); // the list narrows only after typing, never on opening
  const [at, setAt] = useState(-1);
  const [, setMoved] = useState(0);
  const on = Array.isArray(choices) && choices.length > 0 && !disabled;
  const typed = separator ? lastEntry(value, separator) : value;
  const shown = on && open ? filterChoices(choices, typing ? typed : "") : [];
  const visible = shown.length > 0;

  const show = () => { setTyping(false); setAt(-1); setOpen(true); };
  const hide = () => setOpen(false);
  const pick = (c) => {
    onText(separator ? pickInto(value, c.value, separator, typing) : c.value);
    onPick?.(c);
    hide();
    inputRef.current?.focus();
  };

  // Below the field, or above it when there is more room there.
  useLayoutEffect(() => {
    if (!visible || !inputRef.current || !listRef.current) return;
    const r = inputRef.current.getBoundingClientRect();
    const below = window.innerHeight - r.bottom;
    const up = below < 200 && r.top > below;
    Object.assign(listRef.current.style, {
      left: `${r.left}px`,
      width: `${r.width}px`,
      maxHeight: `${Math.max(96, Math.min(280, (up ? r.top : below) - 12))}px`,
      top: up ? "auto" : `${r.bottom + 4}px`,
      bottom: up ? `${window.innerHeight - r.top + 4}px` : "auto",
    });
  });
  useEffect(() => {
    if (!visible) return;
    const follow = (e) => { if (!(e.target instanceof Node && listRef.current?.contains(e.target))) setMoved((n) => n + 1); };
    window.addEventListener("scroll", follow, true);
    window.addEventListener("resize", follow);
    return () => { window.removeEventListener("scroll", follow, true); window.removeEventListener("resize", follow); };
  }, [visible]);
  useEffect(() => { if (visible && at >= 0) listRef.current?.children[at]?.scrollIntoView({ block: "nearest" }); }, [visible, at]);

  const onKeyDown = (e) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (!visible) return show();
      setAt((i) => (e.key === "ArrowDown" ? (i + 1) % shown.length : i <= 0 ? shown.length - 1 : i - 1));
    } else if (e.key === "Enter" && visible && at >= 0 && shown[at]) {
      e.preventDefault(); // picks; it does not send the form
      pick(shown[at]);
    } else if (e.key === "Escape" && visible) {
      e.preventDefault();
      // Closes only the list, not the dialog around it. The dialog listens on `document`, where React listens too, so
      // the event has to stop for the later listeners of the same node.
      e.nativeEvent.stopImmediatePropagation();
      hide();
    } else return false;
    return true;
  };

  const inputProps = on ? {
    role: "combobox", autoComplete: "off", spellCheck: false,
    "aria-autocomplete": "list", "aria-expanded": visible, "aria-controls": visible ? listId : undefined,
    "aria-activedescendant": visible && at >= 0 ? `${listId}-${at}` : undefined,
  } : {};

  const list = visible ? createPortal(
    // The mouse button must not take the focus from the field, also on the scroll bar of the list.
    <ul ref={listRef} id={listId} role="listbox" aria-label="Choices" onMouseDown={(e) => e.preventDefault()} className="fixed z-[90] overflow-y-auto custom-scrollbar rounded-[14px] border border-border bg-bg p-1 text-sm text-text-main shadow-xl">
      {shown.map((c, i) => (
        <li
          key={c.value} id={`${listId}-${i}`} role="option" aria-selected={i === at}
          onClick={() => pick(c)}
          className={cn("cursor-pointer rounded-[10px] px-2.5 py-1.5", i === at ? "bg-primary/15" : "hover:bg-surface-2")}
        >
          <span className="block break-all">{c.label || c.value}</span>
          {c.note && <span className="block text-xs text-text-muted">{c.note}</span>}
        </li>
      ))}
    </ul>,
    document.body,
  ) : null;

  return { on, visible, show, hide, onKeyDown, inputProps, list, typed: () => { setTyping(true); setAt(-1); setOpen(true); } };
}
