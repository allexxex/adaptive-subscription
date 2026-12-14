// Optional browser QA against a disposable, offline Worker. Set CVA_PLAYWRIGHT
// and CVA_JSQR to absolute local package paths. CVA_BROWSER_SHOTS is optional.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import path from "node:path";
import { LocalOrigin } from "./local-origin.mjs";

const require = createRequire(import.meta.url);
function modulePath(name) {
  const value = process.env[name];
  assert.ok(value && path.isAbsolute(value), "Set " + name + " to an absolute local module path");
  return require.resolve(value);
}
const { chromium } = require(modulePath("CVA_PLAYWRIGHT"));
const jsqr = modulePath("CVA_JSQR");
const shots = process.env.CVA_BROWSER_SHOTS;
const images = new Map();
const desktop = { width: 1360, height: 900 }, mobile = { width: 390, height: 844 };
const compact = { width: 320, height: 640 };
const temp = await mkdtemp(path.join(tmpdir(), "cva-feed-browser-"));
const origin = new LocalOrigin(process.cwd(), temp, "", "");
const password = randomBytes(32).toString("hex");
const upstream = "https://provider.example.org/mixed?ticket=" + randomBytes(16).toString("hex");
let browser, step = "startup";

try {
  origin.protocol = "https";
  await origin.initialize({ providerFixture: true });
  await origin.start();
  browser = await chromium.launch({
    channel: "msedge", headless: true, downloadsPath: temp,
    args: ["--disable-background-networking", "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"],
  });
  // Keep the independent decoder out of the app and its security policy.
  const decoder = await browser.newPage();
  await decoder.route("**/*", route => route.abort());
  await decoder.addScriptTag({ path: jsqr });
  async function checkQR(png, expected) {
    assert.ok(png.subarray(0, 8).equals(Buffer.from("89504e470d0a1a0a", "hex")));
    const result = await decoder.evaluate(async base64 => {
      const bytes = Uint8Array.from(atob(base64), c => c.charCodeAt(0));
      const bitmap = await createImageBitmap(new Blob([bytes], { type: "image/png" }));
      const canvas = document.createElement("canvas");
      const w = canvas.width = bitmap.width, h = canvas.height = bitmap.height;
      const ctx = canvas.getContext("2d");
      ctx.drawImage(bitmap, 0, 0);
      bitmap.close();
      return window.jsQR(ctx.getImageData(0, 0, w, h).data, w, h)?.data;
    }, png.toString("base64"));
    assert.ok(result === expected);
  }

  const context = await browser.newContext({
    viewport: desktop, timezoneId: "UTC", acceptDownloads: true, serviceWorkers: "block", ignoreHTTPSErrors: true,
  });
  let blocked = 0, errors = 0;
  const auth = [], feedOps = [];
  await context.route("**/*", async route => {
    const request = route.request(), url = new URL(request.url());
    if (url.origin !== origin.base || url.pathname === "/api/keys" || /^\/[fr]\//.test(url.pathname)) {
      blocked++;
      return route.abort();
    }
    if (url.pathname === "/api/feed") {
      const data = request.postDataJSON();
      feedOps.push(data.op);
      if (data.op === "shadow" && (request.method() !== "POST" || Object.keys(data).length !== 1)) {
        blocked++;
        return route.abort();
      }
      if (Object.hasOwn(data, "password")) auth.push(data.op);
    }
    return route.continue();
  });
  // Do not use the system clipboard for private fixture links.
  await context.addInitScript(() => {
    let last = "";
    Object.defineProperty(navigator, "clipboard", { value: {
      writeText: async text => { last = text; }, readText: async () => last,
    } });
  });
  const page = await context.newPage();
  page.setDefaultTimeout(15_000);
  page.on("pageerror", () => errors++);
  const id = name => page.locator("#" + name);
  const shown = name => id(name).waitFor({ state: "visible" });
  const value = () => id("feed-url").inputValue();
  const format = name => page.locator('[data-format="' + name + '"]');
  async function checkDownload(button, name, expected) {
    const [download] = await Promise.all([page.waitForEvent("download"), id(button).click()]);
    assert.equal(download.suggestedFilename(), "adaptive-" + name + ".png");
    await checkQR(await readFile(await download.path()), expected);
    await download.delete();
  }
  async function fit(size, capture) {
    await page.setViewportSize(size);
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    for (const panel of ["feed", "shadow"]) {
      if (!await id(panel + "-panel").isVisible()) continue;
      assert.ok(await id(panel + "-qr").evaluate(node => {
        const rect = node.getBoundingClientRect();
        return rect.width > 0 && rect.left >= 0 && rect.right <= innerWidth;
      }));
    }
    if (shots && capture) {
      assert.ok(await page.evaluate(() => !Array.from(document.querySelectorAll("input[type=password]")).some(el => el.value)));
      await page.evaluate(() => window.scrollTo(0, 0));
      images.set(capture, await page.screenshot({ fullPage: true, animations: "disabled" }));
    }
  }
  async function masked() {
    assert.ok(await id("shadow-panel").isHidden());
    assert.ok(!await id("shadow-url").inputValue());
    assert.ok(!await id("shadow-status").textContent());
    assert.ok(!await id("shadow-open").getAttribute("href"));
    assert.ok(await id("shadow-qr").evaluate(node => node.width === 1 && node.height === 1));
    assert.ok(await id("feed-panel").isHidden());
    assert.ok(!await value() && !await id("feed-source").inputValue());
    assert.ok(!await id("feed-status").textContent());
    assert.ok(await id("feed-qr").evaluate(node => node.width === 1 && node.height === 1));
    assert.ok(await page.evaluate(() => !localStorage.length && !sessionStorage.length));
  }
  async function manage(op) {
    await page.locator("#feed-panel .feed-tools > summary").click();
    await id("feed-" + op).click();
    await shown("key-dialog");
    assert.ok(!await id("key-password").inputValue());
    await id("key-password").fill(password);
    await id("key-submit").click();
    await id("key-dialog").waitFor({ state: "hidden" });
  }

  step = "bootstrap";
  await page.goto(origin.base);
  await shown("bootstrap-form");
  await id("bootstrap-token").fill(origin.bootstrapToken);
  await id("bootstrap-password").fill(password);
  await id("bootstrap-confirm").fill(password);
  await id("bootstrap-form").locator("button[type=submit]").click();
  await shown("view-overview");
  const uid = await id("sync-user-id").textContent();
  assert.match(uid, /^[A-F0-9]{12}$/);
  await page.locator('[data-view="subscriptions"]').click();
  await shown("feed-form");
  assert.ok(!await id("advanced-import").evaluate(el => el.open));

  step = "Shadowrocket without importing a provider";
  await fit(compact);
  await id("shadow-start").click();
  await shown("shadow-panel");
  assert.ok(await id("hosted-feed").isHidden() && await id("shadow-start").isHidden());
  assert.ok((await id("shadow-status").textContent()).includes("等待首次同步"));
  assert.ok(await id("key-dialog").isHidden() && await id("shadow-open").isHidden());
  assert.ok(await id("shadow-url").evaluate(node => node.readOnly));
  const moduleUrl = await id("shadow-url").inputValue();
  const remote = new URL(moduleUrl);
  assert.ok(remote.origin === origin.base && !remote.search && !remote.hash);
  assert.ok(/^\/r\/[0-9a-f]{32}_[0-9a-f]{64}\/adaptive\.module$/.test(remote.pathname));
  const configUrl = new URL("shadow.conf", moduleUrl).href;
  const mode = key => page.locator('[data-mode="' + key + '"]');
  for (const [key, expected] of [["module", moduleUrl], ["config", configUrl]]) {
    step = "provider-free Shadowrocket " + key;
    if (key === "config") await mode(key).click();
    assert.equal(await mode(key).getAttribute("aria-pressed"), "true");
    assert.ok(await id("shadow-url").inputValue() === expected);
    await checkDownload("shadow-save", "shadow-" + key, expected);
    await id("shadow-copy").click();
    assert.ok(await page.evaluate(() => navigator.clipboard.readText()) === expected);
    const result = await origin.request(new URL(expected).pathname);
    assert.equal(result.status, 200);
    assert.ok(result.body.includes("[Rule]") && !result.body.includes("provider.example.org"));
    if (key === "config") assert.ok(result.body.includes("FINAL,PROXY") && result.body.includes(expected));
    else assert.ok(!result.body.includes("FINAL,") && !result.body.includes("https://"));
    for (const size of [desktop, compact]) {
      step = key + " QR at " + size.width;
      await fit(size, "shadow-" + key + "-" + size.width + ".png");
      await checkQR(await id("shadow-qr").screenshot({ animations: "disabled" }), expected);
    }
  }
  await mode("module").click();
  assert.ok(await id("shadow-url").inputValue() === moduleUrl);
  assert.deepEqual(feedOps, ["info", "shadow"]);
  await id("shadow-hide").click();
  await shown("feed-form");
  await masked();
  await id("shadow-start").click();
  await shown("shadow-panel");
  await page.locator('[data-view="overview"]').click();
  await shown("view-overview");
  await masked();
  await page.locator('[data-view="subscriptions"]').click();
  await shown("feed-form");
  assert.ok(!feedOps.includes("save") && !await id("feed-source").inputValue());

  step = "generate hosted subscription";
  await fit(mobile);
  await id("feed-source").fill(upstream);
  await page.locator("#feed-form .feed-tools > summary").click();
  await id("feed-minutes").fill("23");
  await id("feed-submit").click();
  await shown("feed-panel");
  const base = await value();
  assert.ok(base.startsWith(origin.base + "/f/") && !base.includes("ticket"));
  assert.ok((await id("feed-status").textContent()).includes(uid));
  assert.ok((await id("feed-counts").textContent()).includes("4 个节点"));
  assert.ok((await id("feed-interval").textContent()).includes("23 分钟"));
  assert.ok(!await id("feed-source").inputValue() && await id("key-dialog").isHidden());

  const formats = { auto: "", clash: "/clash.yaml", shadow: "/shadow.txt", rules: "/shadow.conf", sing: "/sing-box.json" };
  for (const [name, suffix] of Object.entries(formats)) {
    const shadow = name === "shadow" || name === "rules";
    const expected = base + suffix;
    step = "format " + name;
    if (name === "rules") await page.locator('[data-shadow="rules"]').click();
    else await format(name).click();
    assert.equal(await format(shadow ? "shadow" : name).getAttribute("aria-pressed"), "true");
    assert.equal(await id("shadow-tabs").isVisible(), shadow);
    assert.ok(await value() === expected);
    await id("copy-feed").click();
    assert.ok(await page.evaluate(() => navigator.clipboard.readText()) === expected);
    const response = await origin.request(new URL(expected).pathname);
    assert.equal(response.status, 200);
    const body = response.body;
    assert.ok(!body.includes(upstream));
    if (name === "sing") assert.ok(JSON.parse(body).outbounds.some(node => node.type === "hysteria2"));
    else if (name === "shadow") assert.ok(Buffer.from(body, "base64").toString().includes("vmess://"));
    else if (name === "rules") assert.ok(body.includes("FINAL,PROXY"));
    else assert.ok(body.includes("hy.example.test") && body.includes("MATCH,"));

    step = name + " PNG download";
    await checkDownload("save-qr", name, expected);
    for (const size of [desktop, mobile]) {
      step = name + " visible QR " + size.width;
      const capture = name === "auto" ? (size === mobile ? "feed-mobile.png" : "feed-desktop.png") :
        name === "rules" && size === mobile ? "feed-shadow-mobile.png" : null;
      await fit(size, capture);
      await checkQR(await id("feed-qr").screenshot({ animations: "disabled" }), expected);
    }
    if (name === "rules") {
      await page.locator('[data-shadow="nodes"]').click();
      assert.ok(await value() === base + formats.shadow);
    }
  }

  step = "hide, unlock and navigation";
  await id("feed-hide").click();
  await shown("feed-locked");
  await masked();
  await id("feed-unlock").click();
  await shown("feed-panel");
  assert.ok(await value() === base);
  await page.locator('[data-view="overview"]').click();
  await shown("view-overview");
  await masked();
  await page.locator('[data-view="subscriptions"]').click();
  await shown("feed-panel");
  assert.ok(await value() === base);
  assert.deepEqual(auth, []);

  step = "renew and revoke all old links";
  await fit(desktop);
  await manage("renew");
  const renewed = await value();
  assert.ok(renewed.startsWith(origin.base + "/f/") && renewed !== base);
  for (const suffix of Object.values(formats)) {
    assert.equal((await origin.request(new URL(base + suffix).pathname)).status, 404);
  }
  assert.equal((await origin.request(new URL(renewed).pathname)).status, 200);
  step = "delete feed";
  await manage("delete");
  await shown("feed-form");
  await masked();
  assert.equal((await origin.request(new URL(renewed).pathname)).status, 404);
  assert.deepEqual(auth, ["renew", "delete"]);

  step = "iPhone import links with simulated app handoff";
  // Keep the real UI and local Worker, but intercept navigation before the
  // browser can hand a custom protocol to an installed application.
  const iphone = await context.newPage();
  iphone.setDefaultTimeout(12_000);
  iphone.on("pageerror", () => errors++);
  await iphone.setViewportSize(compact);
  await iphone.addInitScript(() => {
    Object.defineProperty(navigator, "userAgent", { value: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)" });
    window.captureImport = url => { window.importUrl = url; };
  });
  const script = await origin.request("/feed.js");
  assert.equal(script.status, 200);
  const intercepted = script.body.replaceAll("location.assign(", "window.captureImport(");
  assert.ok(intercepted !== script.body);
  await iphone.route(origin.base + "/feed.js", route => route.fulfill({ contentType: "text/javascript", body: intercepted }));
  await iphone.goto(origin.base);
  await iphone.locator('[data-view="subscriptions"]').click();
  await iphone.locator("#feed-form").waitFor();
  await iphone.locator("#shadow-start").click();
  const open = iphone.locator("#shadow-open");
  await open.waitFor();
  assert.ok(await open.evaluate(el => !el.hasAttribute("href") && String(el.onclick).includes("captureImport")));
  for (const [key, expected] of [
    ["module", "shadowrocket://install?module=" + moduleUrl],
    ["config", "shadowrocket://config/add/" + configUrl],
  ]) {
    await iphone.locator('[data-mode="' + key + '"]').click();
    if (shots) images.set("shadow-" + key + "-iphone.png", await iphone.screenshot({ fullPage: true, animations: "disabled" }));
    await open.click();
    assert.ok(await iphone.evaluate(() => window.importUrl) === expected);
    assert.ok(await iphone.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  }
  await iphone.close();
  assert.deepEqual(auth, ["renew", "delete"]);
  assert.equal(blocked, 0);
  assert.equal(errors, 0);

  // The standalone rule links live independently of hosted feeds. Shut down
  // the disposable origin before writing any screenshots.
  if (shots) {
    step = "save screenshots";
    await origin.stop();
    await mkdir(shots, { recursive: true });
    for (const [filename, png] of images) await writeFile(path.join(shots, filename), png, { flag: "wx" });
  }
  console.log("PASS: provider-free Shadowrocket module and config, simulated iPhone handoff, hosted feeds, 7 copies, 7 PNG downloads, 14 rendered QR scans, hiding, renewal and deletion");
} catch (error) {
  const line = /feed-browser\.mjs:(\d+:\d+)/.exec(error.stack)?.[1] || "unknown";
  throw new Error("Feed browser test failed during " + step + " (" + error.name + ", line " + line + ")");
} finally {
  try { await browser?.close(); } finally {
    await origin.stop();
    assert.ok(path.dirname(temp) === path.resolve(tmpdir()) && path.basename(temp).startsWith("cva-feed-browser-"));
    await rm(temp, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  }
}
