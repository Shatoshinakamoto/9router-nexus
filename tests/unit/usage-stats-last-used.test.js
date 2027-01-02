/**
 * Usage stats "last used" overlay (usageRepo.getUsageStats).
 * The overlay reads one grouped row per key rather than one row per request, because it runs on
 * the server's only thread after every request while the dashboard is open. This test pins that
 * grouping still reports the newest request time for each model, account, key and endpoint.
 * Inputs: a throwaway SQLite data folder and made-up keys. No network, no real credentials.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";

let tempDir;
let db;

beforeEach(async () => {
  tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "9router-last-used-"));
  process.env.DATA_DIR = tempDir;
  vi.resetModules();
  db = await import("@/lib/db/index.js");
  await db.initDb();
});

afterEach(() => {
  delete process.env.DATA_DIR;
});

describe("Usage stats last used", () => {
  it("reports the newest request per key, whatever the insert order", async () => {
    const now = Date.now();
    const at = (minutesAgo) => new Date(now - minutesAgo * 60_000).toISOString();
    const base = {
      provider: "openai",
      model: "gpt-4",
      connectionId: "c1",
      apiKey: "sk-test-not-a-real-key-0001",
      endpoint: "/v1/chat",
      status: "ok",
    };
    // Newest in the middle, so neither "first row wins" nor "last row wins" passes.
    for (const [i, minutesAgo] of [30, 1, 20].entries()) {
      await db.saveRequestUsage({ ...base, timestamp: at(minutesAgo), tokens: { prompt_tokens: 10 + i, completion_tokens: 1 } });
    }
    // Rows without an account, key or endpoint form their own groups.
    await db.saveRequestUsage({ provider: "openai", model: "gpt-4", timestamp: at(5), tokens: { prompt_tokens: 7, completion_tokens: 1 } });

    const stats = await db.getUsageStats("7d");
    const only = (bucket) => Object.values(bucket).map((v) => v.lastUsed).sort();

    expect(only(stats.byModel)).toEqual([at(1)]);
    expect(only(stats.byAccount)).toEqual([at(1)]);
    expect(only(stats.byApiKey)).toEqual([at(5), at(1)].sort());
    expect(only(stats.byEndpoint)).toEqual([at(5), at(1)].sort());
  });
});
