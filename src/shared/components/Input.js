"use client";

import { useId, useRef } from "react";
import { cn } from "@/shared/utils/cn";
import { useChoices } from "./ChoiceList";

/**
 * A text field with label, hint, error and a clear button.
 * With `choices` it also offers a list (arrow button, Down key); typing your own value still works. `separator` ("," or
 * " ") makes a pick add to the values that are there. `onPick` is told which choice was taken. `onChange` always gets an
 * object with `target.value`, as from a real change event.
 */
export default function Input({
  label,
  type = "text",
  placeholder,
  value,
  onChange,
  error,
  hint,
  icon,
  disabled = false,
  required = false,
  className,
  inputClassName,
  choices,
  separator,
  onPick,
  ...props
}) {
  const generatedId = useId();
  const inputRef = useRef(null);
  const { id: providedId, ...inputProps } = props;
  const inputId = providedId || generatedId;
  const errorId = `${inputId}-error`;
  const hintId = `${inputId}-hint`;
  const describedBy = [
    error ? errorId : null,
    hint && !error ? hintId : null,
    inputProps["aria-describedby"],
  ].filter(Boolean).join(" ") || undefined;
  const canClear =
    !disabled &&
    !inputProps.readOnly &&
    typeof onChange === "function" &&
    value !== undefined &&
    value !== null &&
    String(value).length > 0;

  const pick = useChoices({
    inputRef, value: value === undefined || value === null ? "" : String(value), choices, separator, onPick,
    disabled: disabled || inputProps.readOnly, onText: (text) => onChange?.({ target: { value: text } }),
  });

  return (
    <div className={cn("flex flex-col gap-1.5", className)}>
      {label && (
        <label htmlFor={inputId} className="text-sm font-medium text-text-main">
          {label}
          {required && <span className="text-red-500 ml-1">*</span>}
        </label>
      )}
      <div className="relative">
        {icon && (
          <div className="absolute inset-y-0 left-0 flex items-center pl-3 pointer-events-none text-text-muted">
            <span className="material-symbols-outlined text-[20px]">{icon}</span>
          </div>
        )}
        <input
          {...inputProps}
          {...pick.inputProps}
          ref={inputRef}
          id={inputId}
          // A number field cannot be a combobox (ARIA), so with choices it is a text field with the number keyboard.
          type={pick.on && type === "number" ? "text" : type}
          inputMode={pick.on && type === "number" ? "decimal" : inputProps.inputMode}
          onKeyDown={(e) => { if (!(pick.on && pick.onKeyDown(e))) inputProps.onKeyDown?.(e); }}
          onBlur={(e) => { pick.hide(); inputProps.onBlur?.(e); }}
          placeholder={placeholder}
          value={value}
          onChange={(e) => { onChange?.(e); if (pick.on) pick.typed(); }}
          disabled={disabled}
          required={required}
          aria-required={required || undefined}
          aria-invalid={error ? true : undefined}
          aria-describedby={describedBy}
          aria-errormessage={error ? errorId : undefined}
          className={cn(
            "w-full py-2.5 px-3.5 text-sm text-text-main rounded-[14px] lg-inset",
            "placeholder-text-muted/70",
            "focus:outline-none focus:ring-2 focus:ring-brand-500/25 focus:border-brand-500/40 focus:bg-white/55 dark:focus:bg-white/8",
            "transition-all duration-200 ease-out disabled:opacity-50 disabled:cursor-not-allowed",
            // iOS zoom fix
            "text-[16px] sm:text-sm",
            icon && "pl-10",
            canClear && !pick.on && "pr-10",
            pick.on && (canClear ? "pr-16" : "pr-10"),
            error && "ring-1 ring-red-500 focus:ring-2 focus:ring-red-500/40 border-red-500/40",
            inputClassName
          )}
        />
        {canClear && (
          <button
            type="button"
            tabIndex={-1}
            aria-label="Clear"
            onClick={() => {
              onChange({ target: { value: "" } });
              inputRef.current?.focus();
            }}
            className={cn("absolute inset-y-0 flex items-center text-text-muted transition-colors hover:text-text-main", pick.on ? "right-9" : "right-0 pr-3")}
          >
            <span aria-hidden="true" className="material-symbols-outlined text-[18px]">close</span>
          </button>
        )}
        {pick.on && (
          <button
            type="button"
            tabIndex={-1}
            aria-label="Show choices"
            title="Show choices"
            onMouseDown={(e) => e.preventDefault()}
            onClick={() => { inputRef.current?.focus(); if (pick.visible) pick.hide(); else pick.show(); }}
            className="absolute inset-y-0 right-0 flex items-center pr-3 text-text-muted transition-colors hover:text-text-main"
          >
            <span aria-hidden="true" className="material-symbols-outlined text-[18px]">expand_more</span>
          </button>
        )}
        {pick.list}
      </div>
      {error && (
        <p id={errorId} role="alert" className="text-xs text-red-500 flex items-center gap-1">
          <span aria-hidden="true" className="material-symbols-outlined text-[14px]">error</span>
          {error}
        </p>
      )}
      {hint && !error && (
        <p id={hintId} className="text-xs text-text-muted">{hint}</p>
      )}
    </div>
  );
}
