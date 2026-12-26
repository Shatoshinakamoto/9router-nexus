/**
 * nexus-p2p provider tests: selector parsing (allow-list + malicious input), header mapping that
 * matches the gateway's grammar, gateway URL rules, and a real HTTP round trip through the
 * executor to a local server that records what 9Router sent.
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import http from "node:http";
import {
  parseSelector,
  mergeSelectors,
  selectorToHeaders,
  selectorFromClientHeaders,
  resolveNexusP2pRequest,
  resolveNexusP2pBaseUrl,
  splitModelSelector,
  NexusP2pSelectorError,
  networkInfoFromHeaders,
  servedEngineOf,
  normalizeNexusP2pModels,
  fetchNexusP2pCatalogue,
} from "open-sse/services/nexusP2p.js";
import { getExecutor } from "open-sse/executors/index.js";
import { PROVIDERS } from "open-sse/config/providers.js";
import { handleComboChat } from "open-sse/services/combo.js";

describe("nexus-p2p selector", () => {
  it("splits model and selector on #", () => {
    expect(splitModelSelector("qwen2.5:7b#tier=apex")).toEqual({ model: "qwen2.5:7b", selector: "tier=apex" });
    expect(splitModelSelector("org/model@v1")).toEqual({ model: "org/model@v1", selector: "" });
  });

  it("maps tier + engine to a custom route with per-step lanes", () => {
    const sel = parseSelector("tier=mid|apex,engine=nexus-native,trust=trusted");
    expect(selectorToHeaders(sel)).toEqual({
      "X-P2P-Route": "custom:mid/nexus-native,apex/nexus-native",
      "X-P2P-Engine-Policy": "nexus-native",
      "X-P2P-Trust": "trusted",
    });
  });

  it("keeps auto/mixed engines out of route steps (gateway refuses them there)", () => {
    expect(selectorToHeaders(parseSelector("tier=edge,engine=auto"))).toEqual({
      "X-P2P-Cluster": "edge",
      "X-P2P-Route": "custom:edge",
      "X-P2P-Engine-Policy": "auto",
    });
  });

  it("maps route, mode and distributed", () => {
    expect(selectorToHeaders(parseSelector("route=climb-down,mode=tiered"))).toEqual({ "X-P2P-Route": "climb-down", "X-P2P-Mode": "tiered" });
    expect(selectorToHeaders(parseSelector("distributed"))).toEqual({ "X-P2P-Cluster": "distributed" });
    expect(selectorToHeaders(parseSelector("pool=distributed"))).toEqual({ "X-P2P-Cluster": "distributed" });
  });

  it.each([
    ["unknown key", "peer=abc"],
    ["bad engine", "engine=vllm"],
    ["CRLF injection in tier", "tier=apex\r\nX-Evil: 1"],
    ["space in tier", "tier=a b"],
    ["duplicate key", "trust=public,trust=private"],
    ["tier with route", "tier=apex,route=climb-up"],
    ["distributed with tier", "distributed,tier=apex"],
    ["too many tiers", "tier=a|b|c|d|e|f|g|h|i"],
    ["repeated tier", "tier=a|a"],
    ["no value", "tier"],
    ["over-long", "tier=" + "a".repeat(300)],
  ])("refuses %s", (_name, input) => {
    expect(() => parseSelector(input)).toThrow(NexusP2pSelectorError);
  });

  it("error text never echoes the input", () => {
    try {
      parseSelector("engine=<script>alert(1)</script>");
    } catch (e) {
      expect(e.message).not.toContain("<script>");
      return;
    }
    throw new Error("expected refusal");
  });

  it("precedence: model suffix > client headers > connection defaults", () => {
    const creds = {
      providerSpecificData: { p2pSelector: "tier=edge,trust=trusted,engine=ollama" },
      rawHeaders: { "x-p2p-engine-policy": "nexus", "x-p2p-mode": "climb" },
    };
    const r = resolveNexusP2pRequest("llama3.1:8b#route=climb-up", creds);
    expect(r.model).toBe("llama3.1:8b");
    expect(r.selector).toEqual({ trust: "trusted", engine: "nexus", mode: "climb", route: "climb-up" });
    expect(r.headers["X-P2P-Route"]).toBe("climb-up");
  });

  it("later distributed choice clears earlier tier choice", () => {
    expect(mergeSelectors(parseSelector("tier=apex"), parseSelector("distributed"))).toEqual({ distributed: true });
  });

  it("reads client X-P2P-Route custom steps as tiers and refuses repeats / bad values", () => {
    expect(selectorFromClientHeaders({ "x-p2p-route": "custom:mid/ollama,apex" })).toEqual({ tiers: ["mid", "apex"] });
    expect(() => selectorFromClientHeaders({ "x-p2p-trust": ["public", "private"] })).toThrow(NexusP2pSelectorError);
    expect(() => selectorFromClientHeaders({ "x-p2p-route": "ladder" })).toThrow(NexusP2pSelectorError);
  });
});

describe("nexus-p2p gateway URL", () => {
  it("defaults to the gateway's loopback listen address", () => {
    expect(resolveNexusP2pBaseUrl("")).toBe("http://127.0.0.1:8080");
  });
  it("normalizes trailing slash and /v1", () => {
    expect(resolveNexusP2pBaseUrl("https://gw.example.net/v1/")).toBe("https://gw.example.net");
    expect(resolveNexusP2pBaseUrl("http://localhost:9000/p2p")).toBe("http://localhost:9000/p2p");
  });
  it.each([
    ["plain http to a remote host", "http://10.0.0.5:8080"],
    ["file scheme", "file:///etc/passwd"],
    ["userinfo", "https://user:pw@gw.example.net"],
    ["query", "https://gw.example.net/?x=1"],
    ["garbage", "not a url"],
  ])("refuses %s", (_n, url) => {
    expect(() => resolveNexusP2pBaseUrl(url)).toThrow(NexusP2pSelectorError);
  });
});

describe("nexus-p2p executor (real HTTP round trip)", () => {
  let server;
  let seen = [];
  let base;

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        seen.push({ url: req.url, headers: req.headers, body: JSON.parse(body || "{}") });
        res.writeHead(200, { "Content-Type": "application/json", "X-P2P-Job-Id": "job_abc123", "X-P2P-Combo-Model": "bad value\twith tab" });
        res.end(JSON.stringify({ id: "x", object: "chat.completion", model: "qwen2.5:7b", choices: [{ index: 0, message: { role: "assistant", content: "ok" }, finish_reason: "stop" }], served_model_engine: "nexus-native" }));
      });
    });
    await new Promise((r) => server.listen(0, "127.0.0.1", r));
    base = `http://127.0.0.1:${server.address().port}`;
  });
  afterAll(() => new Promise((r) => server.close(r)));

  it("is registered with an OpenAI-format transport", () => {
    expect(PROVIDERS["nexus-p2p"]?.format).toBe("openai");
    expect(getExecutor("nexus-p2p").constructor.name).toBe("NexusP2pExecutor");
  });

  it("sends the bare model, Bearer key and routing headers to the gateway", async () => {
    seen = [];
    const ex = getExecutor("nexus-p2p");
    const credentials = { apiKey: "test-key-123", providerSpecificData: { baseUrl: base, p2pSelector: "trust=trusted" } };
    const { response } = await ex.execute({
      model: "qwen2.5:7b#tier=apex,engine=nexus-native",
      body: { model: "qwen2.5:7b#tier=apex,engine=nexus-native", messages: [{ role: "user", content: "hi" }], stream: false },
      stream: false,
      credentials,
    });
    expect(response.status).toBe(200);
    expect(seen).toHaveLength(1);
    const got = seen[0];
    expect(got.url).toBe("/v1/chat/completions");
    expect(got.body.model).toBe("qwen2.5:7b");
    expect(got.headers.authorization).toBe("Bearer test-key-123");
    expect(got.headers["x-p2p-route"]).toBe("custom:apex/nexus-native");
    expect(got.headers["x-p2p-engine-policy"]).toBe("nexus-native");
    expect(got.headers["x-p2p-trust"]).toBe("trusted");
    expect(got.headers["x-p2p-cluster"]).toBe("apex"); // one tier also works on a gateway without engine routing
  });

  // NSR-6: a 9Router combo can end in a network model, so work goes on when a cloud key has no quota left.
  it.each([
    [429, "Rate limit reached for requests per day"],
    [402, "You exceeded your current quota, please check your plan and billing details"],
  ])("a combo falls back from a cloud provider (%i) to the network", async (status, message) => {
    seen = [];
    const models = ["openai/gpt-x", "nexus-p2p/qwen2.5:7b#tier=mid"];
    const tried = [];
    const body = { messages: [{ role: "user", content: "hi" }], stream: false };
    const response = await handleComboChat({
      body, models, comboName: "cloud-then-network", comboStrategy: "fallback", log: { info() {}, warn() {} },
      handleSingleModel: async (b, m) => {
        tried.push(m);
        if (!m.startsWith("nexus-p2p/")) return Response.json({ error: { message } }, { status });
        const model = m.slice("nexus-p2p/".length);
        const r = await getExecutor("nexus-p2p").execute({
          model, body: { ...b, model }, stream: false, credentials: { apiKey: "k", providerSpecificData: { baseUrl: base } },
        });
        return r.response;
      },
    });
    expect(response.status).toBe(200);
    expect((await response.json()).choices[0].message.content).toBe("ok");
    expect(tried).toEqual(models);
    expect(seen).toHaveLength(1);
    expect(seen[0].body.model).toBe("qwen2.5:7b");
    expect(seen[0].headers["x-p2p-cluster"]).toBe("mid");
  });

  it("keeps allow-listed served-by facts for the request log (NSR-3)", async () => {
    const ex = getExecutor("nexus-p2p");
    const result = await ex.execute({
      model: "qwen2.5:7b", body: { model: "qwen2.5:7b", messages: [{ role: "user", content: "hi" }], stream: false }, stream: false,
      credentials: { apiKey: "k", providerSpecificData: { baseUrl: base } },
    });
    // The hostile combo-model value (control character) is dropped, the job id is kept.
    expect(result.network).toEqual({ jobId: "job_abc123" });
    expect(servedEngineOf(await result.response.json())).toBe("nexus-native");
  });

  it("answers a bad selector locally with 400 and sends nothing upstream", async () => {
    seen = [];
    const ex = getExecutor("nexus-p2p");
    const { response } = await ex.execute({
      model: "qwen2.5:7b#engine=evil",
      body: { model: "qwen2.5:7b#engine=evil", messages: [{ role: "user", content: "hi" }] },
      stream: false,
      credentials: { apiKey: "k", providerSpecificData: { baseUrl: base } },
    });
    expect(response.status).toBe(400);
    const j = await response.json();
    expect(j.error.code).toBe("nexus_p2p_selector");
    expect(seen).toHaveLength(0);
  });

  it("refuses plain http to a remote gateway before any request", async () => {
    const ex = getExecutor("nexus-p2p");
    const { response } = await ex.execute({
      model: "m", body: { model: "m", messages: [] }, stream: false,
      credentials: { apiKey: "k", providerSpecificData: { baseUrl: "http://203.0.113.9:8080" } },
    });
    expect(response.status).toBe(400);
  });
});

describe("nexus-p2p served-by facts (NSR-3)", () => {
  it("drops values that could inject log lines or are too long", () => {
    const h = new Headers({ "x-p2p-job-id": "a".repeat(129), "x-p2p-combo": "fast", "x-p2p-combo-model": "x;rm -rf" });
    expect(networkInfoFromHeaders(h)).toEqual({ combo: "fast" });
    expect(networkInfoFromHeaders(new Headers())).toBe(null);
    expect(networkInfoFromHeaders(undefined, { paid: { status: "paid" } })).toEqual({ paid: { status: "paid" } });
    expect(servedEngineOf({ served_model_engine: "<script>" })).toBe(undefined);
    expect(servedEngineOf(null)).toBe(undefined);
  });
});

describe("nexus-p2p gateway combos and auto (NSR-4)", () => {
  const models = { data: [{ id: "m1", p2p: { clusters: ["mid"] } }] };
  const reply = (combos) => async (url, opts) => {
    expect(opts.redirect).toBe("error");
    expect(opts.headers.Authorization).toBe("Bearer k");
    return url.endsWith("/v1/combos") ? combos() : Response.json(models);
  };
  const ids = async (combos) => (await fetchNexusP2pCatalogue("http://gw", "k", reply(combos))).models.map((r) => r.id);

  it("lists the gateway's combos and auto", async () => {
    const { models: rows } = await fetchNexusP2pCatalogue("http://gw", "k", reply(() => Response.json({ data: [
      { id: "combo:fast", models: 2, description: "<img src=x onerror=alert(1)>" }, { id: "combo:fast", models: 1 },
      { id: "combo:<b>", models: 1 }, { id: "fast" }, null, { id: "combo:one", models: 1 },
    ] })));
    expect(rows[0].id).toBe("auto");
    expect(rows.find((r) => r.id === "combo:fast").name).toBe("Gateway combo fast (2 models)");
    expect(rows.find((r) => r.id === "combo:one").name).toBe("Gateway combo one (1 model)");
    expect(rows.filter((r) => r.id.startsWith("combo:") && !r.virtual).map((r) => r.id)).toEqual(["combo:fast", "combo:one", "combo:auto"]);
    expect(JSON.stringify(rows)).not.toContain("<");
  });

  it("still lists the models of an older or broken gateway", async () => {
    for (const bad of [
      () => new Response("", { status: 404 }), () => new Response("not json"), () => { throw new Error("down"); }, () => Response.json([]),
    ]) expect(await ids(bad)).toContain("m1");
    expect(await ids(() => new Response("", { status: 404 }))).not.toContain("auto"); // an old gateway doesn't know it
  });

  it("reports a refused model list", async () => {
    const r = await fetchNexusP2pCatalogue("http://gw", "k", async () => new Response("", { status: 401 }));
    expect(r).toEqual({ error: "Failed to fetch models: 401", status: 401 });
  });

  it("reads one tier from X-P2P-Cluster and refuses a list there", () => {
    expect(selectorFromClientHeaders({ "x-p2p-cluster": "mid" })).toEqual({ tiers: ["mid"] });
    for (const bad of ["mid|apex", "mid,trust=public", "a b", "x".repeat(33)]) {
      expect(() => selectorFromClientHeaders({ "x-p2p-cluster": bad })).toThrow(NexusP2pSelectorError);
    }
  });

  it("keeps the served model and tier for the request log (NSR-13)", () => {
    const h = new Headers({ "x-p2p-served-model": "good:8b", "x-p2p-served-tier": "mid" });
    expect(networkInfoFromHeaders(h)).toEqual({ servedModel: "good:8b", servedTier: "mid" });
  });
});

describe("nexus-p2p virtual models (NSR-5)", () => {
  it("offers a row per tier and route rows, all with valid selectors", () => {
    const rows = normalizeNexusP2pModels({ data: [
      { id: "qwen2.5:7b", p2p: { clusters: ["edge", "apex"], engines: ["ollama"] } },
      { id: "nomic-embed", p2p: { clusters: ["edge"], embeddings: true } },
      { id: "bad\nname", p2p: { clusters: ["x"] } },
      { id: "m2", p2p: { clusters: ["bad tier!"] } },
    ] });
    const ids = rows.map((r) => r.id);
    expect(ids).toContain("qwen2.5:7b#tier=edge");
    expect(ids).toContain("qwen2.5:7b#tier=apex");
    expect(ids).toContain("combo:auto#route=climb-up");
    expect(ids).toContain("combo:auto#distributed");
    expect(ids.some((i) => i.startsWith("nomic-embed#"))).toBe(false); // embeddings have no tier routing
    expect(ids.some((i) => i.startsWith("m2#"))).toBe(false);          // refused tier name never becomes a row
    for (const id of ids.filter((i) => i.includes("#"))) {
      const { selector } = splitModelSelector(id);
      expect(() => parseSelector(selector)).not.toThrow();
    }
  });

  it("caps the number of extra rows", () => {
    const data = Array.from({ length: 500 }, (_, i) => ({ id: `m${i}`, p2p: { clusters: ["a", "b"] } }));
    const virtual = normalizeNexusP2pModels({ data }).filter((r) => r.virtual);
    expect(virtual.length).toBe(300);
  });
});
