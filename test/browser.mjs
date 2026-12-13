// Optional smoke test. CVA_PLAYWRIGHT must name a local package directory or module.
// CVA_BROWSER_SHOTS may name an output directory for two non-sensitive screenshots.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { LocalOrigin, route, signSnapshot } from "./local-origin.mjs";

const modulePath = process.env.CVA_PLAYWRIGHT;
assert.ok(modulePath && path.isAbsolute(modulePath), "Set CVA_PLAYWRIGHT to an absolute local Playwright path");
const entry = createRequire(import.meta.url).resolve(modulePath);
const pw = await import(pathToFileURL(entry).href);
const { chromium } = pw.default ?? pw;
const shots = process.env.CVA_BROWSER_SHOTS;
const temp = await mkdtemp(path.join(tmpdir(), "cva-browser-"));
const origin = new LocalOrigin(process.cwd(), temp, "", "");
const secret = () => randomBytes(32).toString("hex");
const marker = "synthetic-marker-" + secret();
const provider = "https://provider.invalid:9443/list?token=" + marker;
const admin = secret(), member = secret(), username = "sample_member";
let browser, step = "loopback startup";

try {
  origin.protocol = "https";
  await origin.initialize();
  await origin.start();
  browser = await chromium.launch({
    channel: "msedge", headless: true, downloadsPath: temp,
    args: ["--disable-background-networking", "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"],
  });
  const desktop = { width: 1360, height: 900 };
  // LocalOrigin uses a temporary self-signed loopback certificate. The guard
  // below aborts every request outside that one HTTPS origin.
  const context = await browser.newContext({ viewport: desktop, acceptDownloads: true, serviceWorkers: "block", ignoreHTTPSErrors: true });
  let blocked = 0, pageErrors = 0, requests = 0;
  await context.route("**/*", async (route) => {
    const req = route.request();
    const data = [req.url(), req.postData(), ...Object.values(req.headers())];
    if (new URL(req.url()).origin !== origin.base || data.some((v) => v?.includes(marker))) {
      console.warn("Blocked unexpected browser request", { phase: step, type: req.resourceType(), hasMarker: data.some(v => v?.includes(marker)) });
      blocked++;
      return route.abort();
    }
    requests++;
    return route.continue();
  });
  await context.addInitScript(() => {
    let last = "";
    Object.defineProperty(navigator, "clipboard", { value: {
      writeText: async (text) => { last = text; },
      readText: async () => last,
    } });
  });
  const page = await context.newPage();
  page.setDefaultTimeout(15_000);
  page.on("pageerror", () => pageErrors++);
  const id = (name) => page.locator("#" + name);
  const shown = (name) => id(name).waitFor({ state: "visible" });
  const fill = (name, value) => id(name).fill(value);
  const submit = (form) => id(form + "-form").locator("button[type=submit]").click();
  async function view(name) {
    await page.locator('[data-view="' + name + '"]').click();
    await shown("view-" + name);
  }
  async function fit(name, screenshot = false) {
    step = "layout " + name;
    for (const size of [desktop, { width: 390, height: 844 }]) {
      await page.setViewportSize(size);
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      if (shots && screenshot) {
        assert.ok(await page.evaluate(() => !Array.from(document.querySelectorAll("input[type=password]")).some((el) => el.value)));
        await mkdir(shots, { recursive: true });
        assert.ok(await id("keys-panel").isHidden() && await id("invitation-result").isHidden());
        const filename = name + (size === desktop ? "" : "-mobile") + ".png";
        await writeFile(path.join(shots, filename), await page.screenshot({ fullPage: true }), { flag: "wx" });
      }
    }
    await page.setViewportSize(desktop);
  }
  async function masked() {
    assert.ok(await id("keys-panel").isHidden() && await id("invitation-result").isHidden());
    for (const field of ["read-key", "write-key", "direct-link", "proxy-link", "shadow-link", "invitation-token", "provider-url"]) {
      assert.ok(!(await id(field).inputValue()), "Private field retained its value");
    }
    assert.ok(await page.evaluate(() => !localStorage.length && !sessionStorage.length &&
      Array.from(document.querySelectorAll("input[type=password]")).every((el) => !el.value)));
  }
  async function logout() {
    step = "logout clears keys, forms and account data";
    await id("logout").click();
    await shown("login-form");
    await masked();
    assert.ok(await id("app-shell").isHidden() && await id("retry-logout").isHidden());
    assert.ok(!(await id("account-name").textContent()) && !(await id("users-list").textContent()));
    assert.ok(!(await context.cookies(origin.base)).some((cookie) => cookie.httpOnly));
  }
  async function login(name, password) {
    step = "login";
    await fill("login-username", name);
    await fill("login-password", password);
    await submit("login");
    await shown("view-overview");
    assert.equal(await id("account-name").textContent(), name);
  }
  async function unlock(password) {
    step = "unlock private subscriptions";
    await id("unlock-keys").click();
    await fill("key-password", password);
    await id("key-submit").click();
    await shown("keys-panel");
  }

  await page.goto(origin.base);
  await shown("bootstrap-form");
  await fit("auth", true);
  step = "bootstrap";
  await fill("bootstrap-token", origin.bootstrapToken);
  await fill("bootstrap-password", admin);
  await fill("bootstrap-confirm", admin);
  await submit("bootstrap");
  await shown("view-overview");
  assert.equal(await id("account-name").textContent(), "admin");
  await masked();
  await fit("overview", true);
  await view("preferences");
  await fill("upload-minutes", "11");
  await fill("pull-minutes", "17");
  await submit("preferences");
  await page.waitForFunction(() => document.getElementById("pull-summary").textContent.includes("17"));
  await fit("preferences");
  await view("admin");
  step = "one-time invitation";
  await fill("invite-username", username);
  await submit("invite");
  await shown("invitation-result");
  assert.ok(!(await id("invitation-token").inputValue()));
  await id("reveal-invitation").click();
  const invite = await id("invitation-token").inputValue();
  assert.ok(invite.length >= 32);
  await id("reveal-invitation").click();
  await id("users-list").getByText(username, { exact: true }).waitFor();
  await fit("members");
  await logout();

  step = "member activation";
  await page.locator('[data-auth="accept"]').click();
  await fill("accept-username", username);
  await fill("invite-token", invite);
  await fill("accept-password", member);
  await fill("accept-confirm", member);
  await submit("accept");
  await shown("view-overview");
  assert.equal(await id("account-name").textContent(), username);
  assert.ok(await id("admin-nav").isHidden());
  step = "discover original subscription import and independent member clocks";
  await page.getByRole("link", { name: /导入原机场订阅/ }).click();
  await page.getByRole("heading", { name: "导入原机场订阅", exact: true }).waitFor({ state: "visible" });
  assert.equal(await id("download-interval").textContent(), "60 分钟");
  await id("view-subscriptions").getByRole("link", { name: "周期偏好" }).click();
  await shown("view-preferences");
  assert.equal(await id("upload-minutes").inputValue(), "5");
  assert.equal(await id("pull-minutes").inputValue(), "60");
  await fill("upload-minutes", "7");
  await fill("pull-minutes", "29");
  await submit("preferences");
  await page.waitForFunction(() => document.getElementById("pull-summary").textContent === "29 分钟");
  await logout();
  await login(username, member);
  assert.equal(await id("upload-summary").textContent(), "7 分钟");
  assert.equal(await id("pull-summary").textContent(), "29 分钟");
  await view("subscriptions");
  assert.equal(await id("download-interval").textContent(), "29 分钟");
  await masked();
  await unlock(member);
  const memberRead = await id("read-key").inputValue();
  assert.ok(memberRead);
  await fill("provider-url", provider);
  await view("security");
  await masked();
  await fit("security");
  await logout();

  await login("admin", admin);
  assert.ok((await id("upload-summary").textContent()).includes("11"));
  assert.ok((await id("pull-summary").textContent()).includes("17"));
  await view("subscriptions");
  await masked();
  assert.equal(await id("download-interval").textContent(), "17 分钟");
  await fit("import", true);
  await unlock(admin);
  const read = await id("read-key").inputValue(), write = await id("write-key").inputValue();
  assert.ok(read && write && new Set([memberRead, read, write]).size === 3);
  await page.locator('[data-link-copy="shadow"]').click();
  assert.ok(await page.evaluate(() => navigator.clipboard.readText()) === origin.base + "/s/" + read + "/shadow.conf");
  await fit("subscriptions");

  step = "local provider import";
  const before = requests;
  await fill("provider-url", provider);
  await fill("provider-minutes", "23");
  for (const button of ["import-shadow-nodes", "import-shadow-rules"]) {
    await id(button).click();
    assert.ok((await id("import-notice").textContent()).includes("iPhone"));
  }
  const [download] = await Promise.all([page.waitForEvent("download"), id("download-config").click()]);
  const yaml = await readFile(await download.path(), "utf8");
  assert.ok(/\.ya?ml$/i.test(download.suggestedFilename()) && yaml.includes(provider));
  assert.ok(yaml.includes("name: 手选代理组") && yaml.includes("type: select") && yaml.includes("MATCH,手选代理组"));
  assert.ok(yaml.includes("proxies: [REJECT]") && yaml.includes("use: [original-subscription]"));
  assert.ok(yaml.includes("store-selected: false") && !yaml.includes("url-test"));
  assert.ok(/interval:\s*1380\b/.test(yaml) && /interval:\s*1020\b/.test(yaml));
  assert.ok(yaml.includes(read) && !yaml.includes(write) && !yaml.includes(memberRead) && !yaml.includes(admin));
  assert.equal(requests, before, "Config generation must stay in the browser");
  assert.ok(await page.evaluate(() => !localStorage.length && !sessionStorage.length));
  assert.ok(!page.url().includes(marker));
  await download.delete();
  await id("hide-keys").click();
  await masked();

  // Repeat the download from the locked state. Only the password can leave
  // the page, and only for the same-origin verification request.
  step = "locked original subscription import";
  await fill("provider-url", provider + "x".repeat(8193));
  await id("download-config").click();
  assert.ok((await id("import-notice").textContent()).includes("8192"));
  assert.ok(await id("key-dialog").isHidden());
  await fill("provider-url", "http://invalid.example/unsupported");
  await id("download-config").click();
  await shown("import-notice");
  assert.ok(await id("key-dialog").isHidden());
  await fill("provider-url", provider);
  await id("download-config").click();
  await fill("key-password", admin);
  const [second] = await Promise.all([page.waitForEvent("download"), id("key-submit").click()]);
  assert.ok(await readFile(await second.path(), "utf8") === yaml);
  await second.delete();
  await view("overview");
  await masked();

  step = "publication status and withdrawal";
  const published = signSnapshot(1, [route("site.example")]);
  assert.equal((await origin.put(published, { token: write })).status, 204);
  await id("refresh-account").click();
  await page.waitForFunction(() => document.getElementById("rule-version").textContent === "1");
  assert.equal(await id("rule-count").textContent(), "1");
  await view("security");
  assert.ok(await id("revoke-rules").isDisabled());
  await id("revoke-confirm").check();
  await id("revoke-rules").click();
  await page.waitForFunction(() => document.getElementById("rule-version").textContent === "2");
  assert.equal(await id("rule-count").textContent(), "0");
  assert.ok(await id("revoke-rules").isDisabled());
  step = "rotate read key";
  await id("rotate-keys").click();
  await id("rotation-confirm").check();
  await fill("key-password", admin);
  await id("key-submit").click();
  await shown("keys-panel");
  assert.ok((await id("read-key").inputValue()) !== read && (await id("write-key").inputValue()) === write);
  assert.equal((await origin.request("/s/" + read + "/direct.yaml")).status, 404);
  await fill("provider-url", provider);
  await logout();
  await page.reload();
  await shown("login-form");
  await masked();
  assert.equal(blocked, 0, "Unexpected external or private request");
  assert.equal(pageErrors, 0, "Uncaught page exception");
  console.log("PASS isolated Edge UI, account switch, preferences, private YAML download, cleared credentials, 1360px and 390px");
} catch (error) {
  // Browser diagnostics may quote the contents of a form field.
  const line = /browser\.mjs:(\d+:\d+)/.exec(error.stack)?.[1] || "unknown";
  throw new Error("Isolated browser test failed during " + step + " (" + error.name + ", line " + line + ")");
} finally {
  try { await browser?.close(); } finally {
    await origin.stop();
    assert.ok(path.dirname(temp) === path.resolve(tmpdir()) && path.basename(temp).startsWith("cva-browser-"));
    await rm(temp, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  }
}
