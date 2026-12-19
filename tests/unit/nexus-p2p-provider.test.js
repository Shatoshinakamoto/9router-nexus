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
} from "open-sse/services/nexusP2p.js";
import { getExecutor } from "open-sse/executors/index.js";
import { PROVIDERS } from "open-sse/config/providers.js";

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
    expect(() => selectorFromClientHeaders({ "x-p2p-cluster": "apex" })).toThrow(NexusP2pSelectorError);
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
        res.writeHead(200, { "Content-Type": "application/json" });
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
