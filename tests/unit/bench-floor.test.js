/**
 * bench-floor.test.js — the combo score floor (NBS-49), open-sse/services/benchFloor.js.
 *
 * What is checked: the strict scores-file reader (including a file written by the real `nexus-bench export`),
 * the floor setting validation, the filter (skip, keep unknown, network view, ordering, pinned ids, ambiguous
 * names) and the fail-closed behaviour of floorCombo with a missing, linked, oversized or malformed file.
 * Security cases: prototype-named models (CWE-1321), relative path (CWE-73), symlink (CWE-59), malformed floor
 * never treated as "no floor" (CWE-636). No network; files live in a mkdtemp folder removed at the end.
 */
import { describe, it, expect, beforeEach, afterAll } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  nameKey, parseScoresFile, normalizeFloor, applyScoreFloor, loadScores, floorCombo, resetScoresCache,
  SCORES_FORMAT, MAX_SCORES_BYTES,
} from "open-sse/services/benchFloor.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const REAL = path.join(here, "../fixtures/nexus-bench/scores-real-qwen.json");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "bench-floor-"));
afterAll(() => fs.rmSync(tmp, { recursive: true, force: true }));
beforeEach(() => resetScoresCache());

const model = (id, names, t2t, extra = {}) => ({
  model: id, names, imported_milli: 0, benchmarks: 3,
  types: t2t === null ? [] : [{ signature: "t2t", score: t2t, coverage_milli: 500, provisional: false }],
  ...extra,
});
const file = (models) => JSON.stringify({ format: SCORES_FORMAT, scoring_version: "NBS-2026.4", created_at: "2026-12-22T10:00:00Z", models });
const SCORES = parseScoresFile(file([
  model("name:gpt-5", ["GPT-5"], 800, { imported_milli: 1000, universal: 780 }),
  model("name:gpt-5-mini", ["GPT-5 mini"], 610, { imported_milli: 1000 }),
  model("bafybeigftn5b3wtrgftgzqmytpj3pj7ibpkpu7pk4mih6fxpd3v6pdwhfa", ["Qwen2.5 7B"], 640, { universal: 600, universal_network: 600 }),
  model("name:tiny", ["Tiny"], 120),
  model("name:no-text", ["Image Only"], null),
]));
const floor = (raw) => normalizeFloor(raw).floor;

describe("nameKey", () => {
  it("drops provider, selector and punctuation", () => {
    expect(nameKey("OpenAI/GPT-5 Mini")).toBe("gpt-5-mini");
    expect(nameKey("nexus-p2p/qwen2.5:7b#tier=apex,engine=nexus-native")).toBe("qwen2.5-7b");
    expect(nameKey("  ")).toBe("");
    expect(nameKey(null)).toBe("");
  });
});

describe("parseScoresFile", () => {
  it("reads a file written by the real nexus-bench export", () => {
    const s = parseScoresFile(fs.readFileSync(REAL, "utf8"));
    expect(s.models).toBe(1);
    const e = s.byKey.get("bafybeigftn5b3wtrgftgzqmytpj3pj7ibpkpu7pk4mih6fxpd3v6pdwhfa");
    expect(e.types.get("t2t")).toEqual({ score: 92, provisional: true });
    expect(s.byKey.get("qwen2.5-0.5b-instruct-q4-k-m")).toBe(e);
    expect(e.importedMilli).toBe(0);
  });
  it("refuses anything malformed instead of skipping it", () => {
    expect(() => parseScoresFile("{")).toThrow("bad_json");
    expect(() => parseScoresFile(JSON.stringify({ format: "other", models: [] }))).toThrow("bad_format");
    expect(() => parseScoresFile(JSON.stringify({ format: SCORES_FORMAT }))).toThrow("bad_format");
    for (const bad of [
      { model: "" }, { model: 5 }, { model: "a", names: "x" }, { model: "a", names: new Array(17).fill("n") },
      { model: "a", types: [{ signature: "t2t", score: 1001 }] }, { model: "a", types: [{ signature: "T2T!", score: 1 }] },
      { model: "a", types: [{ signature: "t2t", score: 1.5 }] }, { model: "a", imported_milli: -1 },
      { model: "a", universal: 2000 }, null,
    ]) {
      expect(() => parseScoresFile(file([model("name:ok", [], 1), bad]))).toThrow("bad_model");
    }
  });
  it("treats prototype names as plain keys and poisons ambiguous names", () => {
    const s = parseScoresFile(file([
      model("name:__proto__", ["constructor"], 900),
      model("name:a", ["Shared Name"], 900), model("name:b", ["shared name"], 100),
    ]));
    expect(s.byKey.get("name:__proto__").types.get("t2t").score).toBe(900);
    expect(s.byKey.get("constructor").types.get("t2t").score).toBe(900);
    expect(applyScoreFloor(["x/constructor", "x/toString"], floor({ min: 1 }), s).models).toEqual(["x/constructor"]);
    expect({}.polluted).toBeUndefined();
    expect(s.byKey.get("shared-name")).toBeNull();
    const out = applyScoreFloor(["x/shared name"], floor({ min: 1 }), s);
    expect(out).toMatchObject({ models: [], skipped: [{ model: "x/shared name", reason: "ambiguous_name" }] });
  });
});

describe("normalizeFloor", () => {
  it("means no floor only when nothing is set", () => {
    for (const v of [undefined, null, false]) expect(normalizeFloor(v)).toEqual({ floor: null, error: null });
  });
  it("fills defaults", () => {
    expect(floor({ min: 600 })).toMatchObject({ type: "t2t", min: 600, view: "all", unknown: "skip", order: false });
  });
  it("refuses a malformed floor (never treats it as no floor)", () => {
    for (const bad of [
      true, "600", [], {}, { min: "600" }, { min: -1 }, { min: 1001 }, { min: 1.5 }, { min: 1, type: "T2T" },
      { min: 1, type: 5 }, { min: 1, view: "claims" }, { min: 1, unknown: "allow" }, { min: 1, order: "yes" },
      { min: 1, models: [] }, { min: 1, models: { a: 5 } }, { min: 1, models: { a: "" } },
    ]) {
      expect(normalizeFloor(bad), JSON.stringify(bad)).toEqual({ floor: null, error: "bad_floor" });
    }
  });
});

describe("applyScoreFloor", () => {
  const combo = ["openai/gpt-5-mini", "nexus-p2p/qwen2.5:7b#tier=apex", "x/tiny", "openai/gpt-5", "x/unknown-model", "x/no-text"];
  it("skips models under the floor, unknown ones and ones without that type score", () => {
    const out = applyScoreFloor(combo, floor({ min: 620, models: { "nexus-p2p/qwen2.5:7b#tier=apex": "name:missing" } }), SCORES);
    expect(out.models).toEqual(["openai/gpt-5"]);
    expect(out.skipped).toEqual([
      { model: "openai/gpt-5-mini", reason: "below_floor" },
      { model: "nexus-p2p/qwen2.5:7b#tier=apex", reason: "no_score" }, // a pinned id that the file lacks is not guessed
      { model: "x/tiny", reason: "below_floor" },
      { model: "x/unknown-model", reason: "no_score" },
      { model: "x/no-text", reason: "no_score" },
    ]);
  });
  it("keeps the combo order by default, labels imported scores, and the floor is inclusive", () => {
    const out = applyScoreFloor(combo, floor({ min: 610 }), SCORES);
    expect(out.models).toEqual(["openai/gpt-5-mini", "nexus-p2p/qwen2.5:7b#tier=apex", "openai/gpt-5"]);
    expect(out.scored).toEqual([
      { model: "openai/gpt-5-mini", score: 610, imported: true, provisional: false },
      { model: "nexus-p2p/qwen2.5:7b#tier=apex", score: 640, imported: false, provisional: false },
      { model: "openai/gpt-5", score: 800, imported: true, provisional: false },
    ]);
  });
  it("orders best first on request; unknown kept models go last", () => {
    const out = applyScoreFloor(combo, floor({ min: 610, order: true, unknown: "keep" }), SCORES);
    expect(out.models).toEqual(["openai/gpt-5", "nexus-p2p/qwen2.5:7b#tier=apex", "openai/gpt-5-mini", "x/unknown-model"]);
    // "keep" is for models the file does not know; a known model without this type score is still skipped.
    expect(out.skipped.map((s) => s.model)).toEqual(["x/tiny", "x/no-text"]);
  });
  it("the network view refuses imported claims", () => {
    const out = applyScoreFloor(combo, floor({ min: 100, view: "network" }), SCORES);
    expect(out.models).toEqual(["nexus-p2p/qwen2.5:7b#tier=apex", "x/tiny"]);
    expect(out.skipped.filter((s) => s.reason === "not_network_verified").map((s) => s.model))
      .toEqual(["openai/gpt-5-mini", "openai/gpt-5"]);
  });
  it("can judge the Universal Score, per view", () => {
    expect(applyScoreFloor(combo, floor({ min: 600, type: "universal" }), SCORES).models)
      .toEqual(["nexus-p2p/qwen2.5:7b#tier=apex", "openai/gpt-5"]);
    expect(applyScoreFloor(combo, floor({ min: 600, type: "universal", view: "network" }), SCORES).models)
      .toEqual(["nexus-p2p/qwen2.5:7b#tier=apex"]);
  });
  it("a pinned id wins over the name", () => {
    const out = applyScoreFloor(["local/my-finetune"], floor({ min: 600, models: { "local/my-finetune": "bafybeigftn5b3wtrgftgzqmytpj3pj7ibpkpu7pk4mih6fxpd3v6pdwhfa" } }), SCORES);
    expect(out.models).toEqual(["local/my-finetune"]);
  });
});

describe("loadScores and floorCombo", () => {
  const good = path.join(tmp, "scores.json");
  fs.writeFileSync(good, file([model("name:gpt-5", [], 800), model("name:tiny", [], 100)]));
  const combo = ["openai/gpt-5", "x/tiny"];

  it("no floor: the combo is untouched and no file is needed", () => {
    expect(floorCombo(combo, undefined, undefined)).toMatchObject({ models: combo, applied: false, error: null });
  });
  it("applies the floor from the file", () => {
    const out = floorCombo(combo, { min: 500 }, good);
    expect(out).toMatchObject({ models: ["openai/gpt-5"], applied: true, error: null });
    expect(out.skipped).toEqual([{ model: "x/tiny", reason: "below_floor" }]);
  });
  it("sees a changed file without a restart", () => {
    const f = path.join(tmp, "changing.json");
    fs.writeFileSync(f, file([model("name:tiny", [], 100)]));
    expect(floorCombo(["x/tiny"], { min: 500 }, f).error).toMatch(/no model in this combo meets/);
    fs.writeFileSync(f, file([model("name:tiny", [], 900), model("name:other", [], 1)]));
    expect(floorCombo(["x/tiny"], { min: 500 }, f)).toMatchObject({ models: ["x/tiny"], error: null });
  });
  it("fails closed when the floor can't be checked", () => {
    const cases = [
      [undefined, "not_configured"], ["scores.json", "bad_path"], [path.join(tmp, "missing.json"), "unreadable"],
      [tmp, "unreadable"],
    ];
    const bad = path.join(tmp, "bad.json");
    fs.writeFileSync(bad, "{not json");
    cases.push([bad, "bad_json"]);
    const link = path.join(tmp, "link.json");
    fs.symlinkSync(good, link);
    cases.push([link, "unreadable"]);
    const big = path.join(tmp, "big.json");
    fs.writeFileSync(big, "");
    fs.truncateSync(big, MAX_SCORES_BYTES + 1);
    cases.push([big, "too_big"]);
    for (const [f, code] of cases) {
      expect(loadScores(f), String(code)).toEqual({ scores: null, error: code });
      const out = floorCombo(combo, { min: 500 }, f);
      expect(out.models).toEqual([]);
      expect(out.error).toBe(`a score floor is set but the scores file is not usable (${code})`);
      expect(out.error).not.toContain(tmp); // SECURITY: no path in the message (CWE-209)
    }
  });
  it("fails closed on a malformed floor and when nothing meets it", () => {
    expect(floorCombo(combo, { min: "high" }, good)).toMatchObject({ models: [], error: "the combo's score floor setting is not valid" });
    expect(floorCombo(combo, { min: 900 }, good)).toMatchObject({ models: [], error: "no model in this combo meets the score floor (t2t >= 900)" });
  });
});
