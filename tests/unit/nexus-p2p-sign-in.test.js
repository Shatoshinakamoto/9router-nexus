/**
 * Signing in to a nexus-p2p gateway (NSR-8): the real route, listener and SQLite store against a local server that plays
 * both the gateway and the account service. The stand-in ends a session when an old refresh token returns, as the real
 * account service does, so every test that renews also proves that 9Router never sends a spent token.
 */
import { describe, it, expect, beforeAll, beforeEach, afterAll, vi } from "vitest";
import { createHash } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";

const originalDataDir = process.env.DATA_DIR;
let tempDir, server, base, db, route, auth, svc;

const send = (res, status, body, headers = {}) => { res.writeHead(status, { "Content-Type": "application/json", ...headers }); res.end(JSON.stringify(body)); };
const issue = (gw) => {
  const n = ++svc.count;
  svc.live = `p2prt_${String(n).padStart(24, "0")}`;
  return { access_token: `eyJ.access-${n}.${"s".repeat(20)}`, refresh_token: svc.live, expires_in: svc.life, audience: gw, account_id: svc.account, token_type: "Bearer" };
};

beforeAll(async () => {
  tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "9router-signin-"));
  process.env.DATA_DIR = tempDir;
  vi.resetModules();
  server = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", async () => {
      const u = new URL(req.url, base);
      const f = Object.fromEntries(new URLSearchParams(raw));
      svc.seen.push({ path: u.pathname, form: f, auth: req.headers.authorization });
      if (u.pathname === "/v1/sign-in") return svc.info ? send(res, 200, svc.info) : send(res, 404, {});
      if (u.pathname === "/v1/models") return req.headers.authorization === `Bearer eyJ.access-${svc.count}.${"s".repeat(20)}` && svc.accepts ? send(res, 200, { data: [{ id: "good:8b" }] }) : send(res, 401, {});
      if (u.pathname === "/revoke") { svc.revoked.push(f.token); return send(res, 200, {}); }
      if (u.pathname === "/token") {
        if (svc.redirect) { res.writeHead(307, { Location: `${base}/stolen` }); return res.end(); }
        if (svc.down) return send(res, 503, {});
        if (f.client_id !== "9router") return send(res, 401, { error: "invalid_client" });
        if (f.grant_type === "authorization_code") {
          const ok = f.code === svc.code?.value && createHash("sha256").update(f.code_verifier).digest("base64url") === svc.code.challenge && f.redirect_uri === svc.code.redirect;
          svc.code = null;
          if (!ok) return send(res, 400, { error: "invalid_grant" });
          if (svc.mustChange) return send(res, 200, { refresh_token: issue().refresh_token, password_change_required: true });
          return send(res, 200, issue(f.resource));
        }
        await new Promise((r) => setTimeout(r, 20)); // lets requests overlap
        if (f.refresh_token !== svc.live) { svc.live = null; svc.reused++; return send(res, 400, { error: "invalid_grant", error_description: f.refresh_token }); }
        return send(res, 200, issue(f.resource));
      }
      return send(res, 404, {});
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  base = `http://127.0.0.1:${server.address().port}`;
  db = await import("@/lib/localDb");
  route = await import("@/app/api/oauth/nexus-p2p/sign-in/route.js");
  auth = await import("open-sse/services/nexusP2pAuth.js");
});

beforeEach(async () => {
  svc = { ...svc, count: svc?.count || 0, seen: [], revoked: [], reused: 0, life: 300, accepts: true, account: "acct_1", code: null, mustChange: false, down: false, redirect: false,
    info: { object: "sign_in", gateway_id: "gw-one", account_services: [base], scopes: ["chat"] } };
  for (const c of await db.getProviderConnections({ provider: "nexus-p2p" })) await db.deleteProviderConnection(c.id);
});

afterAll(() => {
  server?.close();
  if (originalDataDir === undefined) delete process.env.DATA_DIR; else process.env.DATA_DIR = originalDataDir;
  fs.rmSync(tempDir, { recursive: true, force: true });
});

const step = async (name, fields = {}, type = "application/json") => {
  const res = await route.POST(new Request("http://localhost/api/oauth/nexus-p2p/sign-in", { method: "POST", headers: { "Content-Type": type }, body: JSON.stringify({ step: name, ...fields }) }));
  return { code: res.status, ...(await res.json()) };
};
const start = (more = {}) => step("start", { baseUrl: base, gatewayId: "gw-one", accountService: base, ...more });
/** What the account service does after the person signed in: give a code and send the browser back. */
const comeBack = (authUrl, change = {}) => {
  const q = new URL(authUrl).searchParams;
  svc.code = { value: "p2pac_code-1", challenge: q.get("code_challenge"), redirect: q.get("redirect_uri") };
  const back = new URL(q.get("redirect_uri"));
  for (const [k, v] of Object.entries({ code: "p2pac_code-1", state: q.get("state"), iss: base, ...change })) if (v !== null) back.searchParams.set(k, v);
  return back.toString();
};
const connections = () => db.getProviderConnections({ provider: "nexus-p2p" });
const signIn = async (more) => {
  const s = await start(more);
  const res = await fetch(comeBack(s.authUrl));
  return { page: await res.text(), headers: res.headers, ...(await step("status", { state: s.state })) };
};

describe("nexus-p2p sign-in", () => {
  it("looks the values up at the gateway and refuses unusable ones", async () => {
    expect(await step("look-up", { baseUrl: base })).toEqual({ code: 200, gatewayId: "gw-one", accountServices: [base] });
    svc.info.account_services = ["http://accounts.example", "javascript:alert(1)", 7];
    expect((await step("look-up", { baseUrl: base })).code).toBe(400);
    svc.info = { gateway_id: "../x", account_services: [base] };
    expect((await step("look-up", { baseUrl: base })).code).toBe(400);
    svc.info = null;
    expect((await step("look-up", { baseUrl: base })).error).toMatch(/does not offer/);
    expect((await step("look-up", { baseUrl: "http://gw.example" })).error).toMatch(/https/);
  });

  it("opens a PKCE sign-in with only the needed scopes and saves the connection", async () => {
    const s = await start();
    const u = new URL(s.authUrl);
    expect(Object.fromEntries(u.searchParams)).toMatchObject({ client_id: "9router", scope: "chat missions", response_type: "code", code_challenge_method: "S256", state: s.state });
    expect(u.searchParams.get("redirect_uri")).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/callback$/);
    expect(Object.keys(s).sort()).toEqual(["authUrl", "code", "state"]); // no verifier for the browser
    expect((await step("status", { state: s.state })).status).toBe("pending");
    const page = await fetch(comeBack(s.authUrl));
    expect(page.headers.get("content-security-policy")).toContain("default-src 'none'");
    expect(await page.text()).toContain("Signed in");
    const done = await step("status", { state: s.state });
    expect(done.status).toBe("done");
    expect(JSON.stringify(done)).not.toMatch(/eyJ|p2prt_/);
    const [c] = await connections();
    expect(c).toMatchObject({ authType: "oauth", accessToken: expect.stringMatching(/^eyJ/), providerSpecificData: { baseUrl: base, accountService: base, gatewayId: "gw-one" } });
    expect(c.apiKey).toBeUndefined();
    await expect(fetch(u.searchParams.get("redirect_uri"))).rejects.toThrow(); // the listener is closed
    expect((await step("status", { state: s.state })).code).toBe(400); // forgotten
  });

  it("ignores forged callbacks and lets the real one through", async () => {
    const s = await start();
    expect((await fetch(comeBack(s.authUrl, { state: "x".repeat(43) }))).status).toBe(400);
    const u = new URL(comeBack(s.authUrl));
    const status = await new Promise((resolve) => http.get({ host: "127.0.0.1", port: u.port, path: u.pathname + u.search, headers: { Host: "evil.example" } }, (r) => { r.resume(); resolve(r.statusCode); }));
    expect(status).toBe(400);
    expect(svc.seen.filter((x) => x.path === "/token")).toHaveLength(0);
    await fetch(u);
    expect((await step("status", { state: s.state })).status).toBe("done");
  });

  it.each([
    ["another issuer", { iss: "https://evil.example" }, /another account service/],
    ["no issuer", { iss: null }, /another account service/],
    ["a refusal", { error: "access_denied" }, /refused or cancelled/],
    ["a wrong code", { code: "p2pac_wrong-1" }, /refused the sign-in/],
  ])("saves nothing after %s", async (_n, change, text) => {
    const s = await start();
    const page = await (await fetch(comeBack(s.authUrl, change))).text();
    expect(page).toContain("Not signed in");
    const r = await step("status", { state: s.state });
    expect(r).toMatchObject({ status: "error", error: expect.stringMatching(text) });
    expect(await connections()).toHaveLength(0);
  });

  it("ends the new session when the gateway does not take it or the password is a one-time one", async () => {
    svc.accepts = false;
    expect((await signIn()).error).toMatch(/did not accept/);
    svc.accepts = true;
    svc.mustChange = true;
    expect((await signIn()).error).toMatch(/Choose your own password/);
    expect(svc.revoked).toHaveLength(2);
    expect(await connections()).toHaveLength(0);
  });

  it("never follows a redirect with the code", async () => {
    svc.redirect = true;
    expect((await signIn()).status).toBe("error");
    expect(svc.seen.some((x) => x.path === "/stolen")).toBe(false);
  });

  it("finishes with a pasted address, but only its own", async () => {
    const s = await start();
    const good = comeBack(s.authUrl);
    expect((await step("finish", { state: s.state, address: good.replace("127.0.0.1", "10.0.0.1") })).code).toBe(400);
    expect((await step("finish", { state: s.state, address: "nonsense" })).code).toBe(400);
    expect((await step("finish", { state: s.state, address: good })).status).toBe("done");
  });

  it("signs the same account in again on the same connection and ends the old session", async () => {
    await signIn();
    const [first] = await connections();
    const old = svc.live;
    await signIn();
    const [again, ...rest] = await connections();
    expect(rest).toHaveLength(0);
    expect(again.id).toBe(first.id);
    expect(again.refreshToken).toBe(svc.live);
    await vi.waitFor(() => expect(svc.revoked).toEqual([old]));
    svc.account = "acct_2";
    await signIn();
    expect(await connections()).toHaveLength(2);
    const key = await db.createProviderConnection({ provider: "nexus-p2p", authType: "apikey", name: "k", apiKey: "gw-key", providerSpecificData: { baseUrl: base } });
    expect((await signIn({ reconnectConnectionId: key.id })).error).toMatch(/Only a signed-in/);
    expect((await start({ reconnectConnectionId: "nope" })).code).toBe(400);
  });

  it("limits open attempts, and cancel frees one", async () => {
    const open = [];
    for (let i = 0; i < 5; i++) open.push(await start());
    expect((await start()).error).toMatch(/Too many/);
    for (const s of open) await step("cancel", { state: s.state });
    const s = await start();
    expect(s.code).toBe(200);
    await step("cancel", { state: s.state });
  });

  it("refuses other content types, unknown steps and fields that are not text", async () => {
    expect((await step("look-up", { baseUrl: base }, "text/plain")).code).toBe(415);
    expect((await step("constructor")).code).toBe(400);
    expect((await step("start", { baseUrl: { a: 1 } })).code).toBe(400);
    expect((await step("status", { state: "x".repeat(5000) })).code).toBe(400);
  });
});

describe("nexus-p2p token renewal", () => {
  it("renews once for many requests and never sends a spent refresh token", async () => {
    await signIn();
    const [old] = await connections();
    const got = await Promise.all(Array.from({ length: 6 }, () => auth.refreshNexusP2pToken(old)));
    expect(new Set(got.map((t) => t.accessToken)).size).toBe(1);
    // A later request that still holds the spent token gets the renewed one without a call.
    expect((await auth.refreshNexusP2pToken(old)).accessToken).toBe(got[0].accessToken);
    expect(svc.reused).toBe(0);
    expect(svc.seen.filter((x) => x.form.grant_type === "refresh_token")).toHaveLength(1);
    expect(svc.seen.at(-1).form).toMatchObject({ resource: "gw-one", client_id: "9router" });
  });

  it("follows the chain of renewals when each token is short-lived", async () => {
    await signIn();
    const [old] = await connections();
    svc.life = 1;
    for (let i = 0; i < 4; i++) expect((await auth.refreshNexusP2pToken(old)).accessToken).toMatch(/^eyJ/);
    expect(svc.reused).toBe(0);
  });

  it("says that the sign-in ended, and tries later when the service is down", async () => {
    await signIn();
    const [c] = await connections();
    const lines = [];
    const log = { warn: (...a) => lines.push(a.join(" ")) };
    svc.down = true;
    expect(await auth.refreshNexusP2pToken(c, log)).toBeNull();
    svc.down = false;
    svc.live = "ended";
    expect(await auth.refreshNexusP2pToken(c, log)).toEqual({ error: "invalid_grant" });
    expect(lines.join("\n")).not.toMatch(/p2prt_|eyJ/);
  });

  it("uses the renewed token everywhere the key was used, and saves it", async () => {
    await signIn();
    const [c] = await connections();
    await db.updateProviderConnection(c.id, { expiresAt: new Date(Date.now() + 5000).toISOString() });
    const models = await import("@/app/api/providers/[id]/models/route.js");
    const res = await models.GET(new Request("http://localhost/"), { params: Promise.resolve({ id: c.id }) });
    expect((await res.json()).models.map((m) => m.id)).toContain("good:8b");
    const [now] = await connections();
    expect(now.refreshToken).toBe(svc.live);
    expect(now.refreshToken).not.toBe(c.refreshToken);
    const { testSingleConnection } = await import("@/app/api/providers/[id]/test/testUtils.js");
    expect((await testSingleConnection(c.id)).valid).toBe(true);
    const { NexusP2pExecutor } = await import("open-sse/executors/nexus-p2p.js");
    expect(new NexusP2pExecutor().buildHeaders(now, false, "", "good:8b").Authorization).toBe(`Bearer ${now.accessToken}`);
    expect(svc.reused).toBe(0);
  });

  it("leaves idle connections alone in the background and signs out on removal", async () => {
    await signIn();
    const [c] = await connections();
    const { selectConnectionsNeedingRefresh } = await import("@/sse/services/backgroundTokenRefresh.js");
    expect(selectConnectionsNeedingRefresh([{ ...c, expiresAt: new Date().toISOString() }])).toEqual([]);
    const one = await import("@/app/api/providers/[id]/route.js");
    expect((await one.DELETE(new Request("http://localhost/", { method: "DELETE" }), { params: Promise.resolve({ id: c.id }) })).status).toBe(200);
    await vi.waitFor(() => expect(svc.revoked).toEqual([c.refreshToken]));
  });
});
