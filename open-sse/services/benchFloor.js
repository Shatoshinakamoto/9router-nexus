/**
 * benchFloor.js — a minimum benchmark score per combo (NEXUS network benchmark scoring, plan row NBS-49).
 *
 * A combo may state a floor: "only models whose NEXUS type score (for example text-to-text) is at least N". Before
 * the combo runs, models under the floor are skipped, and optionally the rest is ordered best first. The scores come
 * from a local `nexus-bench-scores-v1` file that the person makes with `nexus-bench export` (nexus-engine).
 *
 * Pure functions plus one small cached file reader:
 *   - parseScoresFile: strict reader of the scores file text.
 *   - normalizeFloor: validates the combo's `scoreFloor` setting.
 *   - applyScoreFloor: the filter itself (no file or network access).
 *   - loadScores: reads the file named by NEXUS_BENCH_SCORES_FILE, cached by size and change time.
 *   - floorCombo: what the chat handler calls; joins the three above and never throws.
 *
 * Trust boundaries: the scores file is local, unsigned, derived data from the person's own machine (it is not
 * fetched from anywhere here). It is still parsed strictly, because a wrong file must not widen what a combo may
 * use. Combo model strings and the floor setting come from the dashboard settings.
 *
 * Security:
 *   - Fail closed (CWE-636): with a floor set, a missing, unreadable or malformed scores file, or no model that
 *     meets the floor, stops the combo with an error instead of running models that were never checked.
 *   - CWE-20: every field is type- and range-checked; unknown `format` refused; the file is size-capped before it
 *     is parsed and the model list is bounded (CWE-400, CWE-770).
 *   - CWE-73: the path must be absolute; it is read with lstat first, so a link or a special file is refused
 *     (CWE-59). The path comes from the server's environment only, never from a request.
 *   - CWE-345: a score that is only an imported claim (not a run on the NEXUS network) is labelled `imported`, and
 *     `view: "network"` refuses it. Names are matched exactly after normalisation, never by prefix or guess.
 *   - CWE-209: error text names the combo and the floor, never file contents or paths.
 * Dependencies: node:fs and node:path only (no new packages).
 */
import fs from "node:fs";
import path from "node:path";

export const SCORES_FORMAT = "nexus-bench-scores-v1";
/** Largest scores file read (the export of ~100,000 models is well under this). */
export const MAX_SCORES_BYTES = 32 * 1024 * 1024;
/** Most models accepted from one file. */
export const MAX_SCORE_MODELS = 200000;
const SIGNATURE_RE = /^[a-z0-9]{1,12}$/;

/**
 * Lower-case key of a model name: the part after the last "/", without a "#selector", with every run of characters
 * other than letters, digits and "." turned into one "-".
 * "OpenAI/GPT-5 Mini" -> "gpt-5-mini"; "nexus-p2p/qwen2.5:7b#tier=apex" -> "qwen2.5-7b".
 *
 * @param {string} name model string from a combo or a scores file
 * @returns {string} the key ("" when nothing usable is left)
 */
export function nameKey(name) {
  if (typeof name !== "string") return "";
  const noSelector = name.split("#")[0];
  const last = noSelector.slice(noSelector.lastIndexOf("/") + 1);
  return last.toLowerCase().replace(/[^a-z0-9.]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 200);
}

function isInt(v, lo, hi) {
  return Number.isInteger(v) && v >= lo && v <= hi;
}

/**
 * Strict reader of a `nexus-bench-scores-v1` file.
 *
 * @param {string} text the file content
 * @returns {{byKey: Map<string, object>, models: number, createdAt: string, scoringVersion: string}}
 * @throws {Error} with a fixed code as message: bad_json, bad_format, too_many_models, bad_model
 * Security: rejects instead of skipping, so one bad entry can't hide behind good ones (CWE-20).
 */
export function parseScoresFile(text) {
  let doc;
  try {
    doc = JSON.parse(text);
  } catch {
    throw new Error("bad_json");
  }
  if (!doc || typeof doc !== "object" || doc.format !== SCORES_FORMAT || !Array.isArray(doc.models)) {
    throw new Error("bad_format");
  }
  if (doc.models.length > MAX_SCORE_MODELS) throw new Error("too_many_models");
  // SECURITY: a Map, not a plain object, so a model called "__proto__" is just a key (CWE-1321).
  const byKey = new Map();
  for (const m of doc.models) {
    if (!m || typeof m !== "object" || typeof m.model !== "string" || !m.model || m.model.length > 200) {
      throw new Error("bad_model");
    }
    const names = m.names === undefined ? [] : m.names;
    if (!Array.isArray(names) || names.length > 16 || names.some((n) => typeof n !== "string" || n.length > 200)) {
      throw new Error("bad_model");
    }
    const types = m.types === undefined ? [] : m.types;
    if (!Array.isArray(types) || types.length > 32) throw new Error("bad_model");
    const typeScores = new Map();
    for (const t of types) {
      if (!t || typeof t.signature !== "string" || !SIGNATURE_RE.test(t.signature) || !isInt(t.score, 0, 1000)) {
        throw new Error("bad_model");
      }
      typeScores.set(t.signature, { score: t.score, provisional: t.provisional === true });
    }
    const imported = m.imported_milli === undefined ? 0 : m.imported_milli;
    if (!isInt(imported, 0, 1000)) throw new Error("bad_model");
    for (const f of ["universal", "universal_network"]) {
      if (m[f] !== undefined && !isInt(m[f], 0, 1000)) throw new Error("bad_model");
    }
    const entry = {
      model: m.model,
      types: typeScores,
      universal: m.universal,
      universalNetwork: m.universal_network,
      importedMilli: imported,
    };
    // The id itself ("name:<key>", "id:<vendor id>" or a CID) and every listed name lead to the entry.
    const keys = new Set([m.model.toLowerCase(), nameKey(m.model.replace(/^(name|id):/, "")), ...names.map(nameKey)]);
    for (const k of keys) {
      if (!k) continue;
      // SECURITY: two different models under one key = ambiguous; the key is poisoned and matches nothing (CWE-345).
      byKey.set(k, byKey.has(k) && byKey.get(k).model !== m.model ? null : entry);
    }
  }
  return {
    byKey,
    models: doc.models.length,
    createdAt: typeof doc.created_at === "string" ? doc.created_at.slice(0, 20) : "",
    scoringVersion: typeof doc.scoring_version === "string" ? doc.scoring_version.slice(0, 40) : "",
  };
}

/**
 * Validates a combo's `scoreFloor` setting.
 *
 * @param {unknown} raw e.g. { type: "t2t", min: 600, view: "all", unknown: "skip", order: true, models: {...} }
 *   - type: NEXUS type signature (default "t2t"); "universal" judges the Universal Score instead.
 *   - min: 0..1000, required.
 *   - view: "all" (default) or "network" (only scores proven by runs on the NEXUS network; imported claims refused).
 *   - unknown: "skip" (default) or "keep" for combo models the scores file does not know.
 *   - order: true = best score first; false (default) keeps the combo's own order.
 *   - models: optional map from a combo model string to the exact id in the scores file.
 * @returns {{floor: object|null, error: string|null}} floor null and error null = no floor set
 * Security: a floor that is present but malformed is an error, never "no floor" (CWE-636).
 */
export function normalizeFloor(raw) {
  if (raw === undefined || raw === null || raw === false) return { floor: null, error: null };
  if (typeof raw !== "object" || Array.isArray(raw)) return { floor: null, error: "bad_floor" };
  const type = raw.type === undefined ? "t2t" : raw.type;
  const view = raw.view === undefined ? "all" : raw.view;
  const unknown = raw.unknown === undefined ? "skip" : raw.unknown;
  const models = raw.models === undefined ? {} : raw.models;
  const ok =
    typeof type === "string" && (type === "universal" || SIGNATURE_RE.test(type)) &&
    isInt(raw.min, 0, 1000) &&
    (view === "all" || view === "network") &&
    (unknown === "skip" || unknown === "keep") &&
    (raw.order === undefined || typeof raw.order === "boolean") &&
    models && typeof models === "object" && !Array.isArray(models) &&
    Object.keys(models).length <= 256 &&
    Object.values(models).every((v) => typeof v === "string" && v.length > 0 && v.length <= 200);
  if (!ok) return { floor: null, error: "bad_floor" };
  return {
    floor: { type, min: raw.min, view, unknown, order: raw.order === true, models: new Map(Object.entries(models)) },
    error: null,
  };
}

/**
 * Applies a floor to a combo's models.
 *
 * @param {string[]} models combo model strings, in the combo's order
 * @param {object} floor from normalizeFloor
 * @param {{byKey: Map<string, object>}} scores from parseScoresFile
 * @returns {{models: string[], skipped: {model: string, reason: string}[], scored: object[]}}
 *   reasons: below_floor, no_score, not_network_verified, ambiguous_name.
 *   scored: one entry per kept model with a known score: { model, score, imported, provisional }.
 * Security: no file or network access; a model is kept only when its own entry proves the floor, or when the
 * person chose unknown: "keep" for models the file does not know (CWE-636).
 */
export function applyScoreFloor(models, floor, scores) {
  const kept = [];
  const skipped = [];
  for (const model of models) {
    const pinned = floor.models.get(model);
    const key = pinned ? pinned.toLowerCase() : nameKey(model);
    const entry = scores.byKey.get(key);
    if (entry === null) {
      skipped.push({ model, reason: "ambiguous_name" });
      continue;
    }
    let score;
    let provisional = false;
    if (entry) {
      if (floor.type === "universal") {
        score = floor.view === "network" ? entry.universalNetwork : entry.universal;
      } else {
        const t = entry.types.get(floor.type);
        score = t?.score;
        provisional = t?.provisional === true;
      }
    }
    if (score === undefined) {
      if (floor.unknown === "keep" && !entry) kept.push({ model, score: null, at: kept.length });
      else skipped.push({ model, reason: "no_score" });
      continue;
    }
    const imported = entry.importedMilli > 0;
    // SECURITY: a type score is one number over all evidence; with any imported share it is not network-proven,
    // so the "network" view refuses it rather than trust a claim (CWE-345).
    if (floor.view === "network" && floor.type !== "universal" && imported) {
      skipped.push({ model, reason: "not_network_verified" });
      continue;
    }
    if (score < floor.min) {
      skipped.push({ model, reason: "below_floor" });
      continue;
    }
    kept.push({ model, score, imported, provisional, at: kept.length });
  }
  if (floor.order) {
    // Best first; unknown scores last; ties keep the combo's own order (stable and deterministic).
    kept.sort((a, b) => (b.score ?? -1) - (a.score ?? -1) || a.at - b.at);
  }
  return {
    models: kept.map((k) => k.model),
    skipped,
    scored: kept.filter((k) => k.score !== null).map(({ model, score, imported, provisional }) => ({ model, score, imported, provisional })),
  };
}

let cache = null; // { file, size, mtimeMs, scores }

/**
 * Reads and caches the scores file.
 *
 * @param {string|undefined} file absolute path (normally process.env.NEXUS_BENCH_SCORES_FILE)
 * @returns {{scores: object|null, error: string|null}} error codes: not_configured, bad_path, unreadable, too_big,
 *   or a parseScoresFile code
 * Security: absolute path only (CWE-73); lstat before reading so links and special files are refused (CWE-59);
 * size cap before parsing (CWE-400). Re-read only when size or change time differ.
 */
export function loadScores(file) {
  if (!file) return { scores: null, error: "not_configured" };
  if (typeof file !== "string" || !path.isAbsolute(file)) return { scores: null, error: "bad_path" };
  let st;
  try {
    st = fs.lstatSync(file);
  } catch {
    return { scores: null, error: "unreadable" };
  }
  if (!st.isFile()) return { scores: null, error: "unreadable" };
  if (st.size > MAX_SCORES_BYTES) return { scores: null, error: "too_big" };
  if (cache && cache.file === file && cache.size === st.size && cache.mtimeMs === st.mtimeMs) {
    return { scores: cache.scores, error: null };
  }
  try {
    const scores = parseScoresFile(fs.readFileSync(file, "utf8"));
    cache = { file, size: st.size, mtimeMs: st.mtimeMs, scores };
    return { scores, error: null };
  } catch (e) {
    cache = null;
    const code = ["bad_json", "bad_format", "too_many_models", "bad_model"].includes(e?.message) ? e.message : "unreadable";
    return { scores: null, error: code };
  }
}

/** Forgets the cached file (tests). */
export function resetScoresCache() {
  cache = null;
}

/**
 * What the chat handler calls for a combo. Never throws.
 *
 * @param {string[]} models combo models
 * @param {unknown} rawFloor the combo's `scoreFloor` setting
 * @param {string|undefined} file scores file path
 * @returns {{models: string[], applied: boolean, error: string|null, skipped: object[], scored: object[]}}
 *   applied false + error null: no floor is set, `models` is the input unchanged.
 *   error set: the combo must not run (fail closed); the text is safe to show to the caller.
 */
export function floorCombo(models, rawFloor, file) {
  const { floor, error } = normalizeFloor(rawFloor);
  if (error) return { models: [], applied: true, error: "the combo's score floor setting is not valid", skipped: [], scored: [] };
  if (!floor) return { models, applied: false, error: null, skipped: [], scored: [] };
  const loaded = loadScores(file);
  if (loaded.error) {
    // SECURITY: never the path or file content, only a fixed code (CWE-209).
    return { models: [], applied: true, error: `a score floor is set but the scores file is not usable (${loaded.error})`, skipped: [], scored: [] };
  }
  const out = applyScoreFloor(models, floor, loaded.scores);
  if (out.models.length === 0) {
    return { ...out, applied: true, error: `no model in this combo meets the score floor (${floor.type} >= ${floor.min})` };
  }
  return { ...out, applied: true, error: null };
}
