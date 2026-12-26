# Easy-to-use dashboard: first steps, page search, choices

Row **UIX-32** of the shared plan (nexus-engine `docs/roadmap/EASY-USE-INTERFACE-PLAN.md`), built 2026-12-26.

## 1. Overview

| Part | What it does |
|---|---|
| **First steps** | While no provider is connected, the start page shows what to do first: connect an AI, set up an app, add a fallback |
| **Go to…** | `Ctrl+K` (`Cmd+K` on a Mac) or the button in the header finds every page by what people do there, for example "lm studio" or "password" |
| **Choices** | Fields that only took typed text offer the usual values. Typing your own value always works |

## 2. How it works

- `src/shared/utils/easyChoices.js`: all lists and the search, without any page code.
- `src/shared/components/ChoiceList.js`: keyboard, placing and drawing of a list (ARIA combobox pattern).
- `src/shared/components/Input.js` got three optional properties:

| Property | Meaning |
|---|---|
| `choices` | texts, or `{ value, label?, note? }`. Without it the field is as before |
| `separator` | `","` or `" "` for a field with several values: a pick adds to them. A `key=value` pick replaces the entry with the same key |
| `onPick(choice)` | told after a pick, for example to fill in a name that is still empty |

- `QuickGo.js` is the search, `FirstSteps.js` the card on the start page.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| Markup in names or typed text | Drawn as text by React | CWE-79 |
| Slow search text, long lists | Plain substring search, at most 60 rows | CWE-1333, CWE-400 |
| A link to somewhere else | The search opens only the fixed list of pages in the code | CWE-601 |
| A choice skips a check | It only fills in the field. The API checks it like typed text, including the guard for server addresses | CWE-20, CWE-918 |
| A picked prefix hides a built-in provider | A test compares the prefixes with all provider ids and aliases | |
| Keys in lists | No list holds a key; a test looks for the known forms. Key fields offer nothing | CWE-798 |

## 4. How to use it

Press the arrow in a field, or the Down key, and pick with Enter or a click. Esc closes the list and leaves the dialog open.
**Example:** Providers, **Add OpenAI Compatible**, open the list of **Base URL**, pick **LM Studio**, press **Create**.

To offer choices in another field: `<Input label="Region" value={v} onChange={…} choices={AWS_REGIONS} />`.

## 5. Dependencies

None added.

## 6. Limits

- The addresses are the usual ports of those programs. 9Router does not look whether one is running; **Check** does.
- Lists of regions and API versions hold common values, not all of them. Type any other.
- The new texts are in English; the translation files do not have them yet.

## 7. Troubleshooting

| You see | Do this |
|---|---|
| `Ctrl+K` does nothing | A dialog is open. Close it first, so that nothing you typed gets lost |
| The first steps are gone | A provider is connected. All pages are in the menu and in **Go to…** |

## 8. Tests

- `cd tests && npx vitest run unit/easy-choices.test.js` (8 tests)
- `npm run build && NODE_PATH="$(npm root -g)" node tests/browser/easy-use.mjs` (13 checks in Chromium, with an empty data
  folder of its own; Playwright must be installed on the computer)
