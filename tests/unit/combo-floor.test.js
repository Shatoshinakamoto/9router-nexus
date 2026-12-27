/**
 * NBS-49: the floor applied by the request handlers, and keeping it when a combo's strategy changes.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { applyComboFloor } from "../../src/sse/services/comboFloor.js";
import { mergeComboStrategy } from "../../src/shared/utils/comboStrategy.js";

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "combo-floor-"));
const file = path.join(dir, "scores.json");
const before = process.env.NEXUS_BENCH_SCORES_FILE;
const entry = (model, score) => ({ model: `name:${model}`, types: [{ signature: "t2i", score }] });

beforeAll(() => {
  fs.writeFileSync(file, JSON.stringify({ format: "nexus-bench-scores-v1", models: [entry("good", 800), entry("weak", 100)] }));
  process.env.NEXUS_BENCH_SCORES_FILE = file;
});
afterAll(() => {
  if (before === undefined) delete process.env.NEXUS_BENCH_SCORES_FILE;
  else process.env.NEXUS_BENCH_SCORES_FILE = before;
  fs.rmSync(dir, { recursive: true, force: true });
});

const settings = (scoreFloor) => ({ comboStrategies: { c: { scoreFloor } } });

describe("applyComboFloor", () => {
  it("leaves a combo without a floor alone", () => {
    const r = applyComboFloor("T", "c", ["a/weak", "a/other"], {});
    expect(r).toMatchObject({ applied: false, response: null, models: ["a/weak", "a/other"] });
    expect(r.allows("anything")).toBe(true);
  });

  it("keeps only models at the floor and judges other models by the same rule", () => {
    const r = applyComboFloor("T", "c", ["a/weak", "a/good"], settings({ type: "t2i", min: 500 }));
    expect(r.models).toEqual(["a/good"]);
    expect(r.allows("b/good")).toBe(true);
    expect(r.allows("b/weak")).toBe(false);
    expect(r.allows("b/unmeasured")).toBe(false);
  });

  it("answers 503 when nobody meets the floor or the setting is wrong", async () => {
    for (const floor of [{ type: "t2i", min: 900 }, { min: "high" }]) {
      const r = applyComboFloor("T", "c", ["a/good"], settings(floor));
      expect(r.response.status).toBe(503);
      expect(r.models).toEqual([]);
      expect((await r.response.text()).includes(dir)).toBe(false);
    }
  });
});

describe("mergeComboStrategy", () => {
  const floor = { type: "t2t", min: 600 };

  it("keeps the floor when the strategy changes or goes back to the default", () => {
    const start = { c: { fallbackStrategy: "fusion", scoreFloor: floor } };
    expect(mergeComboStrategy(start, "c", { fallbackStrategy: "fallback" })).toEqual({ c: { scoreFloor: floor } });
    expect(mergeComboStrategy(start, "c", { fallbackStrategy: undefined })).toEqual({ c: { scoreFloor: floor } });
    expect(start.c.fallbackStrategy).toBe("fusion");
  });

  it("removes an entry with nothing left but the default", () => {
    expect(mergeComboStrategy({ c: { scoreFloor: floor } }, "c", { scoreFloor: undefined })).toEqual({});
    expect(mergeComboStrategy({ c: { fallbackStrategy: "round-robin" } }, "c", { fallbackStrategy: "fallback" })).toEqual({});
  });
});
