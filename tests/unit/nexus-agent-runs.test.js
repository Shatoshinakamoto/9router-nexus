/**
 * Agent runs through 9Router (NSR-7): real routes, real SQLite, and a local HTTP server that plays the gateway.
 * The refusal cases matter most: one client must never see, approve or stop another client's run (CWE-639).
 */
import { describe, it, expect, beforeAll, beforeEach, afterAll, vi } from "vitest";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { buildRunRequest, createEventReader } from "open-sse/services/nexusAgentRuns.js";

const PID = "a".repeat(32);
const originalDataDir = process.env.DATA_DIR;
let tempDir, server, base, db, list, one, action, alice, bob, connA;
let seen = [];
let gw; // the stand-in gateway's state

const state = (id) => ({
  object: "agent.run", id, project_id: PID, model: "qwen2.5:7b", state: gw.ended ? "completed" : "running", created_at: 1798300000,
  usage: { prompt_tokens: 30, completion_tokens: 12, total_tokens: 42 }, ...(gw.ended ? { result: "done", finished_at: 1798300100 } : {}),
});

beforeAll(async () => {
  tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "9router-runs-"));
  process.env.DATA_DIR = tempDir;
  vi.resetModules();
  server = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      const key = req.headers.authorization;
      seen.push({ method: req.method, url: req.url, headers: req.headers, key, body: raw ? JSON.parse(raw) : null });
      const send = (status, body, headers = {}) => { res.writeHead(status, { "Content-Type": "application/json", ...headers }); res.end(JSON.stringify(body)); };
      const u = new URL(req.url, "http://gw");
      if (req.method === "POST" && u.pathname === "/v1/agents/runs") {
        if (key === "Bearer gw-empty") return send(404, { error: { code: "not_found", message: "no such project" } });
        if (gw.refuse) return send(429, { error: { code: "rate_limited", message: "slow down" } }, { "Retry-After": "7", "X-Secret": "x" });
        const id = `run_${String(++gw.count).padStart(32, "0")}`;
        gw.ids.push(id);
        return send(202, state(id));
      }
      if (u.pathname === "/v1/agents/runs") return send(200, { object: "list", data: [...gw.ids, "run_" + "f".repeat(32)].map(state) });
      const m = /^\/v1\/agents\/runs\/(run_[0-9a-f]{32})(?:\/(\w+))?$/.exec(u.pathname);
      if (!m) return send(404, { error: { code: "not_found" } });
      if (m[2] === "events") {
        res.writeHead(200, { "Content-Type": "text/event-stream" });
        res.write(`id: 1\nevent: run.created\ndata: {}\n\nid: 2\nevent: tool.started\ndata: {"SECRET":1}\n\n`);
        if (gw.ended) return res.end("id: 3\nevent: run.completed\ndata: {}\n\n");
        gw.streams.push(res);
        return undefined;
      }
      return send(200, m[2] ? { object: m[2], run_id: m[1] } : state(m[1]));
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  base = `http://127.0.0.1:${server.address().port}`;

  db = await import("@/lib/db/index.js");
  await db.initDb();
  const conn = (name, apiKey, priority) => db.createProviderConnection({
    provider: "nexus-p2p", authType: "apikey", name, apiKey, priority, isActive: true, providerSpecificData: { baseUrl: base },
  });
  await conn("empty", "gw-empty", 1); // a first gateway that doesn't have the project
  connA = await conn("main", "gw-key", 2);
  alice = (await db.createApiKey("alice", "m1")).key;
  bob = (await db.createApiKey("bob", "m1")).key;
  list = await import("@/app/api/v1/agents/runs/route.js");
  one = await import("@/app/api/v1/agents/runs/[id]/route.js");
  action = await import("@/app/api/v1/agents/runs/[id]/[action]/route.js");
});

beforeEach(async () => {
  await db.updateSettings({ requireApiKey: false }); // the stricter default has its own test
  for (const s of gw?.streams || []) s.end();
  gw = { count: (gw?.count || 0) + 1, ids: [], streams: [], ended: false, refuse: false };
  seen = [];
});

afterAll(async () => {
  gw.ended = true;
  for (const s of gw.streams) s.end();
  server.closeAllConnections();
  await new Promise((r) => server.close(r));
  fs.rmSync(tempDir, { recursive: true, force: true });
  if (originalDataDir === undefined) delete process.env.DATA_DIR;
  else process.env.DATA_DIR = originalDataDir;
});

const req = (p, key, { method = "GET", body, type = "application/json", headers = {} } = {}) => new Request(`http://localhost${p}`, {
  method, headers: { ...(key ? { Authorization: `Bearer ${key}` } : {}), ...(method === "POST" ? { "Content-Type": type } : {}), ...headers },
  ...(method === "POST" && body !== undefined ? { body: typeof body === "string" ? body : JSON.stringify(body) } : {}),
});
const run = (extra = {}) => ({ project_id: PID, model: "nexus-p2p/qwen2.5:7b", messages: [{ role: "user", content: "PROMPT-MARK" }], ...extra });
const create = (key, body = run(), opts = {}) => list.POST(req("/v1/agents/runs", key, { method: "POST", body, ...opts }));
const call = (id, act, key, opts) => (act
  ? action[opts?.method || "GET"](req(`/v1/agents/runs/${id}/${act}`, key, opts), { params: Promise.resolve({ id, action: act }) })
  : one.GET(req(`/v1/agents/runs/${id}`, key, opts), { params: Promise.resolve({ id }) }));
const until = async (check) => { for (let i = 0; i < 200 && !(await check()); i++) await new Promise((r) => setTimeout(r, 20)); return check(); };

describe("starting an agent run", () => {
  it("sends it to the gateway that has the project, with the selector as run settings", async () => {
    const res = await create(alice, run({ model: "nexus-p2p/qwen2.5:7b#trust=trusted,engine=ollama", tools: ["read_file"] }));
    expect(res.status).toBe(202);
    expect((await res.json()).id).toBe(gw.ids[0]);
    const posts = seen.filter((s) => s.method === "POST");
    expect(posts.map((s) => s.key)).toEqual(["Bearer gw-empty", "Bearer gw-key"]);
    expect(posts[1].body).toEqual({ ...run(), model: "qwen2.5:7b", tools: ["read_file"], model_engine: "ollama" });
    expect(posts[1].headers["x-p2p-trust"]).toBe("trusted");
    expect(JSON.stringify(seen)).not.toContain(alice); // the client's 9Router key stays here
  });

  it.each([
    ["a tier", { model: "nexus-p2p/qwen2.5:7b#tier=mid" }],
    ["an engine a run can't use", { model: "nexus-p2p/qwen2.5:7b#engine=nexus-slice" }],
    ["the shared key's connectors", { connectors: ["github"] }],
    ["another run as parent", { parent_run: "run_" + "0".repeat(32) }],
    ["helper runs", { tools: ["spawn_agent"] }],
    ["an unknown field", { evil: 1 }],
    ["another provider's model", { model: "openai/gpt-x" }],
    ["no model", { model: undefined }],
  ])("refuses %s and sends nothing", async (_n, extra) => {
    expect((await create(alice, run(extra))).status).toBe(400);
    expect(seen).toHaveLength(0);
  });

  it("refuses a form post, a broken body and a bad key", async () => {
    expect((await create(null, JSON.stringify(run()), { type: "text/plain" })).status).toBe(400);
    expect((await create(alice, "{")).status).toBe(400);
    expect((await create(alice, "null")).status).toBe(400);
    await db.updateSettings({ requireApiKey: true });
    expect((await create(null)).status).toBe(401);
    expect((await create("sk-unknown")).status).toBe(401);
    expect(seen).toHaveLength(0);
  });

  it("refuses a paused key and a key without this model", async () => {
    const paused = await db.createApiKey("paused", "m1");
    await db.updateApiKey(paused.id, { isActive: false });
    expect((await create(paused.key)).status).toBe(401);
    const limited = await db.createApiKey("limited", "m1");
    await db.updateApiKey(limited.id, { access: { restricted: true, allow: ["nexus-p2p/other"] } });
    expect((await create(limited.key)).status).toBe(403);
    expect(seen).toHaveLength(0);
  });

  it("passes a gateway refusal on with Retry-After only", async () => {
    gw.refuse = true;
    const res = await create(alice);
    expect(res.status).toBe(429);
    expect(res.headers.get("retry-after")).toBe("7");
    expect(res.headers.get("x-secret")).toBeNull();
    expect(res.headers.get("access-control-allow-origin")).toBeNull();
  });
});

describe("following an agent run", () => {
  it("shows a run to its own client only", async () => {
    const id = (await (await create(alice)).json()).id;
    const local = (await (await create(null)).json()).id;
    expect((await call(id, "", alice)).status).toBe(200);
    seen = [];
    const calls = [["", "GET"], ["events", "GET"], ["tools", "GET"], ["artifacts", "GET"], ["approvals", "GET"], ["approvals", "POST"], ["cancel", "POST"]];
    for (const other of [bob, null]) for (const [act, method] of calls) {
      const res = await call(id, act, other, method === "POST" ? { method, body: {} } : undefined);
      expect(res.status, `${act} ${method}`).toBe(404);
    }
    expect((await call(local, "", alice)).status).toBe(404);
    expect(seen.filter((s) => s.url.includes(id) && !s.url.includes("/events") && s.url.split("/").length > 5)).toHaveLength(0);

    const ids = async (k) => (await (await list.GET(req("/v1/agents/runs?limit=200", k))).json()).data.map((r) => r.id);
    expect(await ids(alice)).toEqual([id]);
    expect(await ids(bob)).toEqual([]);
    expect(await ids(null)).toEqual([local]);
  });

  it("passes approvals and cancel on, and refuses everything else", async () => {
    const id = (await (await create(alice)).json()).id;
    const decision = { approval_id: "apr_1", decision: "approve", arguments_sha256: "ab" };
    expect((await call(id, "approvals", alice, { method: "POST", body: decision })).status).toBe(200);
    expect(seen.at(-1)).toMatchObject({ method: "POST", url: `/v1/agents/runs/${id}/approvals`, body: decision });
    expect((await call(id, "cancel", alice, { method: "POST", body: {} })).status).toBe(200);
    seen = [];
    expect((await call(id, "approvals", alice, { method: "POST", body: { ...decision, more: 1 } })).status).toBe(400);
    expect((await call(id, "cancel", alice, { method: "POST", type: "text/plain" })).status).toBe(400);
    expect((await call(id, "tools", alice, { method: "POST", body: {} })).status).toBe(405);
    expect((await call(id, "constructor", alice)).status).toBe(404);
    expect((await call("../../admin", "", alice)).status).toBe(404);
    expect((await call(id, "events", alice, { headers: { "Last-Event-ID": "1&x=2" } })).status).toBe(400);
    expect((await list.GET(req("/v1/agents/runs?limit=0", alice))).status).toBe(400);
    expect(seen.filter((s) => !s.url.includes("/events"))).toHaveLength(0);
  });

  it("streams the events, logs their names and counts the tokens once", async () => {
    const lines = [];
    const spy = vi.spyOn(console, "log").mockImplementation((...a) => { lines.push(a.join(" ")); });
    try {
      const id = (await (await create(bob)).json()).id;
      await until(() => gw.streams.length > 0);
      gw.ended = true;
      for (const s of gw.streams) s.end("id: 3\nevent: run.completed\ndata: {}\n\n");
      const { getApiKeyPeriodUsage } = await import("@/lib/db/repos/apiKeysRepo.js");
      const tokens = async () => (await getApiKeyPeriodUsage(bob, "never")).tokens;
      expect(await until(async () => (await tokens()) > 0)).toBe(true);
      const events = await call(id, "events", bob);
      expect(events.headers.get("content-type")).toBe("text/event-stream");
      expect(await events.text()).toContain("event: run.completed");
      expect((await (await call(id, "", bob)).json()).result).toBe("done"); // asking again must not count again
      expect(await tokens()).toBe(42);
      const text = lines.join("\n");
      for (const name of ["#1 run.created", "#2 tool.started", "#3 run.completed"]) expect(text).toContain(`run=${id} ${name}`);
      expect(text).not.toMatch(/SECRET|PROMPT-MARK/);
      expect(text).not.toContain(bob);
    } finally {
      spy.mockRestore();
    }
  });

  it("does not move a run to another account when its connection is off", async () => {
    const id = (await (await create(alice)).json()).id;
    await db.updateProviderConnection(connA.id, { isActive: false });
    seen = [];
    expect((await call(id, "", alice)).status).toBe(503);
    expect((await (await list.GET(req("/v1/agents/runs", alice))).json()).incomplete).toBe(true);
    expect(seen).toHaveLength(0);
    await db.updateProviderConnection(connA.id, { isActive: true });
  });
});

describe("agent run rules", () => {
  it("refuses a tier from the connection's defaults instead of dropping it", () => {
    expect(() => buildRunRequest(run(), "m", { providerSpecificData: { p2pSelector: "tier=mid" } })).toThrow(/tier/);
    expect(buildRunRequest(run(), "m", { providerSpecificData: { p2pSelector: "trust=private" } }).headers).toEqual({ "X-P2P-Trust": "private" });
  });

  it("reads events in any split and drops names that could forge a log line", () => {
    const got = [];
    const text = "id: 1\nevent: run.created\ndata: {}\n\n: keep-alive\n\nid: 2\r\nevent: tool.started\r\n\r\nid: 3\nevent: Bad\u001b[31m\n\nevent: x y\n\n";
    const read = createEventReader((e) => got.push(`${e.seq} ${e.type}`));
    for (const ch of text) read(ch);
    expect(got).toEqual(["1 run.created", "2 tool.started"]);
    expect(() => createEventReader(() => {})("x".repeat((1 << 20) + 1))).toThrow();
  });
});
