// easy-choices.test.js -- rules behind the choices in text fields and the page search (UIX-32):
// hostile and long lists, fields with several values, lists that agree with what the engine accepts, links that exist.
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import * as easy from "../../src/shared/utils/easyChoices.js";
import { parseSelector } from "../../open-sse/services/nexusP2p.js";
import { KIRO_RUNTIME_REGIONS } from "../../open-sse/config/kiroConstants.js";
import { AI_PROVIDERS } from "../../src/shared/constants/providers.js";

describe("choices in text fields", () => {
  it("are capped, unique and compared as plain text", () => {
    const huge = Array.from({ length: 5000 }, (_, i) => `m${i}`);
    expect(easy.filterChoices(huge, "")).toHaveLength(easy.MAX_CHOICES);
    expect(easy.filterChoices(["a", "a", null, "", { value: 3 }, { value: "b" }], "").map((c) => c.value)).toEqual(["a", "b"]);
    expect(easy.filterChoices(["aaaaaaaaaaaaaaaaaaaaaaaa"], "(a+)+$")).toEqual([]);
    expect(easy.filterChoices(easy.LANGUAGES, "vietnam")[0].value).toBe("vi");
  });

  it("a pick keeps the other values of the field", () => {
    expect(easy.pickInto("localhost,.lo", ".local", ",", true)).toBe("localhost,.local");
    expect(easy.pickInto("localhost,127.0.0.1", "::1", ",", false)).toBe("localhost,127.0.0.1,::1");
    expect(easy.pickInto("openid profile", "email", " ", false)).toBe("openid profile email");
    expect(easy.pickInto("openid", "openid", " ", false)).toBe("openid");
    expect(easy.pickInto("trust=public,engine=ollama", "trust=private", ",", false)).toBe("engine=ollama,trust=private");
  });

  it("routing defaults are all accepted by the engine, alone and together", () => {
    for (const c of easy.P2P_ROUTING) expect(() => parseSelector(c.value), c.value).not.toThrow();
    let text = "";
    for (const c of easy.P2P_ROUTING.filter((x) => x.value.startsWith("trust=") || x.value.startsWith("engine="))) text = easy.pickInto(text, c.value, ",", false);
    expect(() => parseSelector(text)).not.toThrow();
  });

  it("Kiro regions are the ones its service runs in", () => {
    expect(easy.KIRO_REGIONS.map((r) => r.value).sort()).toEqual([...KIRO_RUNTIME_REGIONS].sort());
  });

  it("a prefix that is filled in belongs to no built-in provider", () => {
    const taken = new Set(Object.values(AI_PROVIDERS).flatMap((p) => [p.id, p.alias, ...(p.aliases || [])]));
    for (const s of easy.EMBEDDING_SERVERS) expect(taken.has(s.prefix), s.prefix).toBe(false);
  });

  it("no list holds anything that looks like a key", () => {
    expect(JSON.stringify(easy)).not.toMatch(/sk-|AKIA|ghp_|Bearer /);
  });
});

describe("page search", () => {
  it("every place is a page of this app", () => {
    const root = fileURLToPath(new URL("../../src/app/(dashboard)", import.meta.url));
    for (const p of easy.PLACES) {
      expect(p.href).toMatch(/^\/dashboard\/[a-z/-]+$/);
      const page = existsSync(`${root}${p.href}/page.js`) || (p.href.startsWith("/dashboard/media-providers/") && existsSync(`${root}/dashboard/media-providers/[kind]/page.js`));
      expect(page, p.href).toBe(true);
    }
    expect(new Set(easy.PLACES.map((p) => p.title)).size).toBe(easy.PLACES.length);
  });

  it("finds pages by what people want to do, the closest title first", () => {
    expect(easy.findPlaces("claude")[0].href).toBe("/dashboard/cli-tools");
    expect(easy.findPlaces("lm studio")[0].href).toBe("/dashboard/providers");
    expect(easy.findPlaces("usage")[0].title).toBe("Usage");
    expect(easy.findPlaces("")).toHaveLength(easy.PLACES.length);
    expect(easy.findPlaces("<script>")).toEqual([]);
  });
});
