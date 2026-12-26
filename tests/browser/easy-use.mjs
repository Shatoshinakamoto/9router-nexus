// easy-use.mjs -- checks the easy-to-use parts of the dashboard in a real browser (UIX-32): first steps, page search,
// choices in text fields, also inside a dialog, with mouse and keyboard, in light and dark.
//
// Run (needs Playwright with Chromium, which is no dependency of this repository):
//   npm run build && NODE_PATH="$(npm root -g)" node tests/browser/easy-use.mjs [folder for pictures]
// It starts the built server on 127.0.0.1 with a new, empty data folder and a random password, and removes the folder.
// Security: nothing of the person's own 9Router data is opened; no provider is called.
import { randomBytes } from "node:crypto";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const { chromium } = createRequire(import.meta.url)("playwright");
const root = fileURLToPath(new URL("../..", import.meta.url));
const shots = process.argv[2];
const port = 20931;
const base = `http://127.0.0.1:${port}`;
const data = mkdtempSync(join(tmpdir(), "9router-easy-"));
const password = randomBytes(12).toString("hex");
const server = spawn(process.execPath, ["custom-server.js"], {
  cwd: join(root, ".next", "standalone"), stdio: ["ignore", "pipe", "pipe"],
  env: { PATH: process.env.PATH, HOME: data, DATA_DIR: data, PORT: String(port), HOSTNAME: "127.0.0.1", NODE_ENV: "production", INITIAL_PASSWORD: password, JWT_SECRET: randomBytes(32).toString("hex"), API_KEY_SECRET: randomBytes(32).toString("hex") },
});
let log = "";
for (const s of [server.stdout, server.stderr]) s.on("data", (d) => { log = (log + d).slice(-4000); });

let failed = 0;
const check = (name, ok, more = "") => { if (!ok) failed++; console.log(`${ok ? "PASS" : "FAIL"} ${name}${ok ? "" : ` -- ${more}`}`); };
let browser;
try {
  for (let i = 0; ; i++) {
    if (await fetch(`${base}/login`).then((r) => r.ok, () => false)) break;
    if (i > 60) throw new Error(`the server did not start: ${log}`);
    await new Promise((r) => setTimeout(r, 500));
  }
  browser = await chromium.launch();
  const page = await (await browser.newContext({ viewport: { width: 1360, height: 860 } })).newPage();
  page.setDefaultTimeout(15000);
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  const shot = async (n) => { if (shots) { await page.waitForTimeout(500); await page.screenshot({ path: join(shots, `${n}.png`) }); } };

  await page.goto(`${base}/login`);
  await page.locator('input[type="password"]').first().fill(password);
  await page.keyboard.press("Enter");
  await page.waitForURL(/dashboard/);
  // The first sign-in may ask for something else first; the start page is what is checked.
  await page.goto(`${base}/dashboard`);

  const steps = page.getByRole("region", { name: "First steps" });
  await steps.waitFor();
  check("the start page shows three first steps while nothing is connected", (await steps.getByRole("link").count()) === 3);
  await shot("first-steps");

  await page.keyboard.press("Control+k");
  const go = page.getByRole("dialog", { name: "Go to a page" });
  await go.waitFor();
  const box = go.getByRole("combobox");
  await box.fill("<img src=x onerror=1>");
  check("the search shows typed text nowhere as markup", (await go.locator("img").count()) === 0 && /Nothing has these words/.test(await go.innerText()));
  await box.fill("proxy");
  check("the search finds pages by their words", (await go.getByRole("option").count()) >= 2);
  await shot("go-to");
  await page.keyboard.press("Enter");
  await page.waitForURL(/proxy-pools/);
  check("Enter opens the page", true);

  // A choice field inside a dialog.
  await page.getByRole("button", { name: /Add Proxy|Add Pool|New Proxy/i }).first().click();
  const dialog = page.getByRole("dialog").last();
  const none = dialog.getByLabel("No Proxy");
  await none.fill("");
  await none.press("ArrowDown");
  const list = page.getByRole("listbox", { name: "Choices" });
  await list.waitFor();
  const a = await none.boundingBox(), b = await list.boundingBox();
  check("the list lies directly at its field, inside the window", Math.abs(a.x - b.x) < 3 && b.y >= 0 && b.y + b.height <= 860 && (Math.abs(b.y - a.y - a.height) < 8 || Math.abs(a.y - b.y - b.height) < 8), JSON.stringify([a, b]));
  await shot("choices");
  await page.keyboard.press("Enter");
  check("Enter without a marked row picks nothing", (await none.inputValue()) === "");
  await none.press("ArrowDown");
  if (!(await list.isVisible())) await none.press("ArrowDown");
  await list.getByRole("option", { name: /^localhost/ }).click();
  await none.press("ArrowDown");
  await list.getByRole("option", { name: /^\.local/ }).click();
  check("several picks are put behind each other", (await none.inputValue()) === "localhost,.local", await none.inputValue());
  await none.press("End");
  await none.pressSequentially(",my.host");
  check("own text can still be typed", (await none.inputValue()) === "localhost,.local,my.host");
  await none.press("ArrowDown");
  await none.press("Escape");
  await page.waitForTimeout(100);
  check("Esc closes the list and not the dialog", await none.isVisible());
  const proxyUrl = dialog.getByLabel("Proxy URL");
  await proxyUrl.fill("clash verge");
  await list.getByRole("option").first().click();
  check("typed words find a choice by its note", (await proxyUrl.inputValue()) === "http://127.0.0.1:7897");
  await page.keyboard.press("Control+k");
  check("the page search does not open over a dialog with typed text", (await page.getByRole("dialog", { name: "Go to a page" }).count()) === 0);
  await dialog.getByRole("button", { name: "Close" }).click();

  // A server on this computer in two clicks.
  await page.goto(`${base}/dashboard/providers`);
  await page.getByRole("button", { name: /OpenAI.?Compatible/i }).first().click();
  const add = page.getByRole("dialog").last();
  const url = add.getByLabel("Base URL");
  await url.fill("");
  await url.press("ArrowDown");
  await list.getByRole("option", { name: /LM Studio/ }).click();
  check("picking LM Studio fills address, name and prefix", (await url.inputValue()) === "http://localhost:1234/v1" && (await add.getByLabel("Name", { exact: true }).inputValue()) === "LM Studio" && (await add.getByLabel("Prefix").inputValue()) === "lmstudio");
  await page.evaluate(() => document.documentElement.classList.toggle("dark"));
  await url.press("ArrowDown");
  await shot("add-server");
  check("no page errors", errors.length === 0, errors.slice(0, 2).join(" | "));
} catch (e) {
  check("the run finished", false, `${String(e).split("\n").slice(0, 5).join(" | ")}`);
} finally {
  await browser?.close();
  server.kill();
  await new Promise((r) => { if (server.exitCode !== null || server.signalCode) r(); else server.once("exit", r); });
  rmSync(data, { recursive: true, force: true });
}
console.log(failed ? `${failed} failed` : "all passed");
process.exit(failed ? 1 : 0);
