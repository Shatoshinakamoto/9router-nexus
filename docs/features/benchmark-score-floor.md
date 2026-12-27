# Benchmark score floor for combos (NBS-49)

## Overview

A combo is a list of models that 9Router tries in turn. A **score floor** lets a combo say "use only models that
reach at least N on a NEXUS benchmark type score", for example text-to-text 600 of 1000. Models under the floor are
skipped before the combo runs; optionally the rest is tried best first. This fits tasks where a weak fallback model is
worse than an error, such as tool use or code review.

The scores are not fetched from anywhere. They come from one local file in the `nexus-bench-scores-v1` format that
you make with `nexus-bench export` in nexus-engine (see that repository's `docs/files/bench-record-formats.md`).
Scores in that file that are only imported claims from other leaderboards keep that label here (`imported`), and a
combo can refuse them (`view: "network"`).

It is off by default: a combo without a `scoreFloor` behaves exactly as before, and no file is read.

## How it works

```mermaid
flowchart LR
  C[client request for a combo] --> H[src/sse/handlers/chat.js]
  H -- "combo models + scoreFloor setting" --> F[open-sse/services/benchFloor.js]
  S[(NEXUS_BENCH_SCORES_FILE<br/>nexus-bench-scores-v1)] -- "strict read, cached" --> F
  F -- "kept models, skipped with reasons" --> H
  H -- "kept models only" --> K[combo strategy: fallback, round-robin, smart, fusion]
  F -- "error: floor can't be checked / nobody meets it" --> E[HTTP 503 to the client]
```

| File | Role |
|---|---|
| `open-sse/services/benchFloor.js` | scores-file reader, floor validation, the filter, `floorCombo` |
| `src/sse/services/comboFloor.js` | `applyComboFloor`, used by the chat, image, speech, search and fetch handlers |
| `src/sse/handlers/chat.js` | applies the floor before any strategy; capacity-adapter models and a fusion judge must pass it too (a judge under the floor is replaced by the first panel model) |
| `src/shared/components/ScoreFloorModal.js` | the dashboard form |
| `src/shared/utils/comboStrategy.js` | changing a combo's strategy keeps its floor; `PUT /api/combos/[id]` moves it on rename |
| `tests/unit/bench-floor.test.js` | 18 tests; fixture `tests/fixtures/nexus-bench/scores-real-qwen.json` is a file written by the real `nexus-bench export` |

A combo model is matched to a scores entry by name: the part after the last `/`, without a `#selector`, lower-case,
punctuation folded to `-` (`nexus-p2p/qwen2.5:7b#tier=apex` gives `qwen2.5-7b`). It must equal the entry's id or one
of its `names` after the same folding. Nothing is matched by prefix or similarity. Where names differ, pin the exact
id with `models` (below).

## How to use it

1. Make the scores file on the machine that holds your signed records, and copy it to the 9Router host:
   `nexus-bench export records/ --out scores.json`
2. Start 9Router with the absolute path: `NEXUS_BENCH_SCORES_FILE=/home/me/.9router/scores.json`
3. In the dashboard open **Combos** and press **Floor** on the combo (for image and speech combos: **Score floor** on
   the media combo's page). Or add `scoreFloor` to the combo's entry in the `comboStrategies` setting (same place as `fallbackStrategy`):

```bash
curl -X PATCH http://localhost:20128/api/settings -H 'Content-Type: application/json' --cookie "$SESSION_COOKIE" -d '{
  "comboStrategies": { "careful": { "fallbackStrategy": "fallback",
    "scoreFloor": { "type": "t2t", "min": 600, "order": true } } } }'
```

Send `comboStrategies` with every combo's entry: the setting is replaced as a whole.

### `scoreFloor` keys

| Key | Type | Default | Allowed | Meaning | Security note |
|---|---|---|---|---|---|
| `min` | integer | required | 0..1000 | Lowest accepted score, inclusive | |
| `type` | string | `"t2t"` | a NEXUS type signature (`t2t`, `it2t`, `t2i`, ...) or `"universal"` | Which score is judged | |
| `view` | string | `"all"` | `"all"`, `"network"` | `"network"` accepts only scores proven by runs on the NEXUS network | Use `"network"` when a vendor's own claim must not be enough (CWE-345) |
| `unknown` | string | `"skip"` | `"skip"`, `"keep"` | What to do with a combo model the file does not know at all | `"keep"` lets unmeasured models through: only for combos where that is acceptable |
| `order` | boolean | `false` | | `true` tries the best score first; ties and unknown models keep the combo's order | |
| `models` | object | `{}` | up to 256 entries, values 1..200 characters | Combo model string to the exact id in the scores file (`"name:gpt-5"`, `"id:..."` or a CID) | A pinned id that the file lacks is skipped, never guessed |

### Environment

| Variable | Default | Meaning | Security note |
|---|---|---|---|
| `NEXUS_BENCH_SCORES_FILE` | unset | Absolute path of the scores file. Read again when its size or change time differs; no restart needed | Not a secret. Must be absolute; a symlink or special file is refused; at most 32 MiB and 200,000 models. Keep it writable by the 9Router user only: whoever can write it decides which models pass |

### What the caller sees

- Floor met by at least one model: the combo runs with those models only. Skipped models and reasons
  (`below_floor`, `no_score`, `not_network_verified`, `ambiguous_name`) are in the server log.
- No model meets the floor, the floor setting is malformed, or the file is missing or invalid: HTTP 503 with a
  message such as `Combo "careful": no model in this combo meets the score floor (t2t >= 600)`.

## How it is secure

Threat model: a wrong or tampered scores file, a mistyped setting, or a look-alike model name must not widen what a
combo may use; a request must not be able to choose the file.

| Control | Where | Standard |
|---|---|---|
| Fail closed: an uncheckable floor or an empty result stops the combo | `floorCombo`, `chat.js` | CWE-636, NIST SP 800-53 SI-17 |
| A malformed floor is an error, never "no floor" | `normalizeFloor` | CWE-636, CWE-20 |
| Strict parsing: types, ranges, sizes; one bad entry refuses the file | `parseScoresFile` | CWE-20, OWASP ASVS V5.1 |
| File path only from the server environment, absolute, lstat first, size cap before parsing | `loadScores` | CWE-73, CWE-59, CWE-400 |
| Exact name match; a name shared by two models matches nothing | `parseScoresFile`, `applyScoreFloor` | CWE-345 |
| Keys kept in a `Map`, so names like `__proto__` are plain keys | `parseScoresFile` | CWE-1321 |
| Imported claims labelled, refusable with `view: "network"` | `applyScoreFloor` | CWE-345 |
| Error text holds a fixed code, never the path or file content | `floorCombo` | CWE-209 |

The check runs before credentials are looked at, and it only ever removes or reorders models of the combo: it cannot
add one, so API-key model restrictions still apply to what is left.

## Dependencies

None added. `node:fs`, `node:path` (Node standard library). CVE check: nothing to check for this change.

## Limitations and known risks

- The scores file is unsigned, derived data. 9Router trusts whoever can write it. Mitigation: make it yourself from
  signed records with `nexus-bench export`, and keep the file owner-writable only.
- Type scores mix all evidence. `view: "network"` therefore refuses any model with an imported share for a type
  score; for `type: "universal"` it uses the network-only Universal Score instead.
- Search and fetch combos hold providers, which have no model scores. A floor set on one (through the API) stops it
  unless `unknown` is `keep`; the dashboard does not offer it there.
- Scores do not say anything about a provider's live speed or availability; the combo strategies still handle that.

## Troubleshooting

| Message | Cause and fix |
|---|---|
| `... the scores file is not usable (not_configured)` | `NEXUS_BENCH_SCORES_FILE` is not set for the server process |
| `... (bad_path)` | The path is not absolute |
| `... (unreadable)` | Missing file, a folder, a symlink, or no read permission |
| `... (bad_json)`, `(bad_format)`, `(bad_model)` | Not a `nexus-bench-scores-v1` file; export it again |
| `... (too_big)`, `(too_many_models)` | Over 32 MiB or 200,000 models; export fewer records |
| `no model in this combo meets the score floor` | See the server log for each model's reason; lower `min`, pin names with `models`, or add measured models |
| `the combo's score floor setting is not valid` | Check the keys and ranges in the table above |

## Tests

`cd tests && npx vitest run unit/bench-floor.test.js` (18 tests). Recommended beside it: `npx eslint
open-sse/services/benchFloor.js`, a secret scan (`gitleaks detect`) and `npm audit` before a release.
