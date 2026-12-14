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
  const context = await browser.newContext({
    viewport: desktop, timezoneId: "UTC", acceptDownloads: true, serviceWorkers: "block", ignoreHTTPSErrors: true,
  });
  let blocked = 0, pageErrors = 0, requests = 0;
  let passwordChecks = 0, sessionChecks = 0, expireNextCheck = false;
  await context.route("**/*", async (route) => {
    const req = route.request();
    const data = [req.url(), req.postData(), ...Object.values(req.headers())];
    if (new URL(req.url()).origin !== origin.base || data.some((v) => v?.includes(marker))) {
      console.warn("Blocked unexpected browser request", { phase: step, type: req.resourceType(), hasMarker: data.some(v => v?.includes(marker)) });
      blocked++;
      return route.abort();
    }
    requests++;
    if (new URL(req.url()).pathname === "/api/keys" && req.method() === "POST") {
      const body = req.postDataJSON();
      if (Object.hasOwn(body, "password")) {
        passwordChecks++;
      } else {
        sessionChecks++;
        // Simulate a grant expiring while the tab is open. The separate
        // Worker integration test covers real SQL expiry and session binding.
        if (expireNextCheck) {
          expireNextCheck = false;
          return route.fulfill({
            status: 403, headers: { "Cache-Control": "no-store" },
            json: { code: "REAUTH_REQUIRED", error: "请再次验证当前密码" },
          });
        }
      }
    }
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
    for (const field of ["read-key", "write-key", "direct-link", "proxy-link", "shadow-link", "sync-link",
      "sync-shadow-link", "invitation-token", "provider-url", "feed-source", "feed-url", "shadow-url"]) {
      assert.ok(!(await id(field).inputValue()), "Private field retained its value");
    }
    assert.ok(await id("shadow-panel").isHidden() && !await id("shadow-open").getAttribute("href"));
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
    assert.ok(!(await id("sync-user-id").textContent()) && !(await id("synced-at").textContent()));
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
  async function advanced() {
    const details = id("advanced-import");
    if (!await details.evaluate(node => node.open)) await details.locator(":scope > summary").click();
    await shown("provider-url");
  }
  async function unlock() {
    step = "reuse recent login and expand private subscriptions";
    const before = passwordChecks, checks = sessionChecks;
    await id("unlock-keys").click();
    await shown("keys-panel");
    assert.ok(await id("key-dialog").isHidden());
    assert.ok(await id("advanced-import").evaluate(node => node.open));
    assert.equal(passwordChecks, before);
    assert.equal(sessionChecks, checks + 1);
  }
  async function holdPrivateResponse(button, endpoint) {
    // Capture a successful response from the real local account, then pause
    // delivery to the application. No key material leaves the browser.
    await page.evaluate(pathname => {
      const send = window.fetch;
      window.fetch = async (...args) => {
        const response = await send.apply(window, args);
        if (new URL(response.url).pathname !== pathname) return response;
        window.fetch = send;
        if (!response.ok) throw new Error("Missing session grant");
        const body = await response.json();
        response.json = async () => {
          await new Promise(resolve => { window.resumePrivateResponse = resolve; });
          return body;
        };
        return response;
      };
    }, endpoint);
    await id(button).click();
    await page.waitForFunction(() => typeof window.resumePrivateResponse === "function");
    assert.ok(await id(button).isDisabled());
  }
  async function resumePrivateResponse(button) {
    await page.evaluate(() => {
      window.resumePrivateResponse();
      delete window.resumePrivateResponse;
    });
    await page.waitForFunction(name => !document.getElementById(name).disabled, button);
    await masked();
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
  const adminUid = await id("sync-user-id").textContent();
  assert.match(adminUid, /^[A-F0-9]{12}$/);
  assert.equal(await id("synced-at").textContent(), "待首次同步");
  await masked();
  await fit("overview", true);
  await view("subscriptions");
  await shown("feed-form");
  assert.ok(!await id("advanced-import").evaluate(node => node.open));
  step = "private Shadowrocket rules without provider import or key disclosure";
  await id("shadow-start").click();
  await shown("shadow-panel");
  const adminModule = await id("shadow-url").inputValue();
  assert.ok(adminModule.startsWith(origin.base + "/r/") && adminModule.endsWith("/adaptive.module"));
  assert.ok(await id("key-dialog").isHidden() && await id("keys-panel").isHidden());
  await id("shadow-hide").click();
  await masked();
  step = "ignore a delayed module response after leaving subscriptions";
  await holdPrivateResponse("shadow-start", "/api/feed");
  await view("preferences");
  await resumePrivateResponse("shadow-start");
  await view("subscriptions");
  await shown("feed-form");
  await unlock();
  await view("preferences");
  await masked();
  await fill("upload-minutes", "11");
  await fill("pull-minutes", "17");
  await submit("preferences");
  await page.waitForFunction(() => document.getElementById("pull-summary").textContent.includes("17"));
  await fit("preferences");
  await view("subscriptions");
  await unlock();
  assert.equal(await id("download-interval").textContent(), "17 分钟");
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
  const memberUid = await id("users-list").locator("td.sync-uid").textContent();
  assert.match(memberUid, /^[A-F0-9]{12}$/);
  assert.notEqual(memberUid, adminUid);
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
  assert.equal(await id("sync-user-id").textContent(), memberUid);
  assert.ok(await id("admin-nav").isHidden());
  step = "discover original subscription import and independent member clocks";
  await id("view-overview").getByRole("link", { name: /我的订阅.*二维码/ }).click();
  await shown("view-subscriptions");
  assert.equal(await id("subscriptions-title").textContent(), "我的订阅");
  await shown("feed-form");
  assert.equal(await id("feed-form-title").textContent(), "导入机场订阅");
  assert.equal(await id("download-interval").textContent(), "60 分钟");
  await id("shadow-start").click();
  await shown("shadow-panel");
  const memberModule = await id("shadow-url").inputValue();
  assert.ok(memberModule.startsWith(origin.base + "/r/") && memberModule !== adminModule);
  await view("preferences");
  await masked();
  assert.equal(await id("upload-minutes").inputValue(), "5");
  assert.equal(await id("pull-minutes").inputValue(), "60");
  await fill("upload-minutes", "7");
  await fill("pull-minutes", "29");
  await submit("preferences");
  await page.waitForFunction(() => document.getElementById("pull-summary").textContent === "29 分钟");
  await logout();
  await login(username, member);
  assert.equal(await id("sync-user-id").textContent(), memberUid);
  assert.equal(await id("upload-summary").textContent(), "7 分钟");
  assert.equal(await id("pull-summary").textContent(), "29 分钟");
  await view("subscriptions");
  assert.equal(await id("download-interval").textContent(), "29 分钟");
  await masked();
  step = "copy independent Shadowrocket status subscription without retyping password";
  await advanced();
  await page.locator('[data-link-copy="syncShadow"]').click();
  await shown("keys-panel");
  assert.ok(await id("key-dialog").isHidden());
  assert.equal(passwordChecks, 0);
  const memberRead = await id("read-key").inputValue();
  assert.ok(memberRead);
  assert.ok(await page.evaluate(() => navigator.clipboard.readText()) === origin.base + "/s/" + memberRead + "/sync.txt");
  await fill("provider-url", provider);
  await view("security");
  await masked();
  await fit("security");
  step = "hold member keys until after admin login";
  await view("subscriptions");
  await holdPrivateResponse("unlock-keys", "/api/keys");
  await logout();

  await login("admin", admin);
  assert.equal(await id("sync-user-id").textContent(), adminUid);
  assert.ok((await id("upload-summary").textContent()).includes("11"));
  assert.ok((await id("pull-summary").textContent()).includes("17"));
  await view("subscriptions");
  step = "late member response cannot populate the newly logged-in admin account";
  await resumePrivateResponse("unlock-keys");
  assert.ok(await id("key-dialog").isHidden());
  assert.equal(await id("download-interval").textContent(), "17 分钟");
  await fit("import", true);
  await unlock();
  const read = await id("read-key").inputValue(), write = await id("write-key").inputValue();
  assert.ok(read && write && new Set([memberRead, read, write]).size === 3);
  for (const [key, field, file] of [
    ["shadow", "shadow-link", "shadow.conf"], ["sync", "sync-link", "sync.yaml"], ["syncShadow", "sync-shadow-link", "sync.txt"],
  ]) {
    await page.locator('[data-link-copy="' + key + '"]').click();
    const link = origin.base + "/s/" + read + "/" + file;
    assert.ok(await page.evaluate(() => navigator.clipboard.readText()) === link);
    assert.ok(await id(field).inputValue() === link);
  }
  await id("copy-example").click();
  const example = await page.evaluate(() => navigator.clipboard.readText());
  assert.ok(example.includes("/s/" + read + "/sync.yaml") && example.includes("同步状态（仅展示）"));
  assert.ok(!example.includes(write) && !example.includes(memberRead));
  await fit("subscriptions");

  step = "local provider import";
  const before = requests;
  await fill("provider-url", provider);
  await fill("provider-minutes", "23");
  for (const button of ["import-shadow-nodes", "import-shadow-rules", "import-shadow-sync"]) {
    await id(button).click();
    assert.ok((await id("import-notice").textContent()).includes("iPhone"));
  }
  const [download] = await Promise.all([page.waitForEvent("download"), id("download-config").click()]);
  const yaml = await readFile(await download.path(), "utf8");
  assert.ok(/\.ya?ml$/i.test(download.suggestedFilename()) && yaml.includes(provider));
  assert.ok(yaml.includes("name: 手选代理组") && yaml.includes("type: select") && yaml.includes("MATCH,手选代理组"));
  assert.ok(yaml.includes("proxies: [REJECT]") && yaml.includes("use: [original-subscription]"));
  assert.ok(yaml.includes("store-selected: false") && !yaml.includes("url-test"));
  assert.ok(yaml.includes("/s/" + read + "/sync.yaml") && yaml.includes("同步状态（仅展示）"));
  assert.ok(!yaml.split("\nrules:\n")[1].includes("同步状态"));
  assert.ok(/interval:\s*1380\b/.test(yaml) && /interval:\s*1020\b/.test(yaml));
  assert.ok(yaml.includes(read) && !yaml.includes(write) && !yaml.includes(memberRead) && !yaml.includes(admin));
  assert.equal(requests, before, "Config generation must stay in the browser");
  assert.ok(await page.evaluate(() => !localStorage.length && !sessionStorage.length));
  assert.ok(!page.url().includes(marker));
  await download.delete();
  await id("hide-keys").click();
  await masked();

  // Local validation precedes any request for keys. In particular, the
  // original provider URL must never leave this advanced, local export flow.
  step = "validation before requesting private links";
  await advanced();
  const checksBeforeInvalid = sessionChecks;
  await fill("provider-url", provider + "x".repeat(8193));
  await id("download-config").click();
  assert.ok((await id("import-notice").textContent()).includes("8192"));
  assert.ok(await id("key-dialog").isHidden());
  await fill("provider-url", "http://invalid.example/unsupported");
  await id("download-config").click();
  await shown("import-notice");
  assert.ok(await id("key-dialog").isHidden());
  assert.equal(sessionChecks, checksBeforeInvalid);
  step = "one explicit password check on expiry resumes the requested download";
  expireNextCheck = true;
  await fill("provider-url", provider);
  await id("download-config").click();
  await shown("key-dialog");
  assert.equal(expireNextCheck, false);
  assert.equal(passwordChecks, 0);
  await fill("key-password", admin);
  const [second] = await Promise.all([page.waitForEvent("download"), id("key-submit").click()]);
  assert.ok(await readFile(await second.path(), "utf8") === yaml);
  await second.delete();
  assert.equal(passwordChecks, 1);
  assert.ok(await id("key-dialog").isHidden());
  assert.ok(!(await id("key-password").inputValue()));
  step = "subsequent export uses the renewed session";
  await id("hide-keys").click();
  await masked();
  await advanced();
  await fill("provider-url", provider);
  const [third] = await Promise.all([page.waitForEvent("download"), id("download-config").click()]);
  assert.ok(await readFile(await third.path(), "utf8") === yaml);
  await third.delete();
  assert.equal(passwordChecks, 1);
  assert.ok(await id("key-dialog").isHidden());
  await view("overview");
  await masked();

  step = "publication status and withdrawal";
  const published = signSnapshot(1, [route("site.example")]);
  const publishedResponse = await origin.put(published, { token: write });
  assert.equal(publishedResponse.status, 204);
  assert.equal(publishedResponse.headers.get("x-cva-sync-user"), adminUid);
  const publishedModule = await origin.request(new URL(adminModule).pathname);
  assert.equal(publishedModule.status, 200);
  assert.ok(publishedModule.body.includes("site.example"));
  assert.ok(!(await origin.request(new URL(memberModule).pathname)).body.includes("site.example"));
  const beijing = response => new Date(Date.parse(response.headers.get("x-cva-synced-at")) + 28_800_000)
    .toISOString().slice(0, 19).replace("T", " ") + " UTC+8";
  await id("refresh-account").click();
  await page.waitForFunction(() => document.getElementById("rule-version").textContent === "1");
  assert.equal(await id("rule-count").textContent(), "1");
  assert.equal(await id("synced-at").textContent(), beijing(publishedResponse));
  const updated = await id("updated-time").textContent();
  const confirmed = await origin.request("/v1/rules/confirm", {
    method: "POST", token: write, body: JSON.stringify({ version: "1", digest: published.digest }),
  });
  assert.equal(confirmed.status, 204);
  await id("refresh-account").click();
  await page.waitForFunction(() => !document.getElementById("refresh-account").disabled);
  assert.equal(await id("synced-at").textContent(), beijing(confirmed));
  assert.equal(await id("updated-time").textContent(), updated);
  assert.equal(await id("rule-version").textContent(), "1");
  await fit("synced");
  await view("security");
  assert.ok(await id("revoke-rules").isDisabled());
  await id("revoke-confirm").check();
  await id("revoke-rules").click();
  await page.waitForFunction(() => document.getElementById("rule-version").textContent === "2");
  assert.equal(await id("rule-count").textContent(), "0");
  assert.equal(await id("publication-state").textContent(), "仅保护规则");
  assert.ok(!(await origin.request(new URL(adminModule).pathname)).body.includes("site.example"));
  assert.ok(await id("revoke-rules").isDisabled());
  step = "rotate read key";
  await id("rotate-keys").click();
  await shown("key-dialog");
  await id("rotation-confirm").check();
  await fill("key-password", admin);
  await id("key-submit").click();
  await shown("keys-panel");
  assert.ok((await id("read-key").inputValue()) !== read && (await id("write-key").inputValue()) === write);
  assert.equal((await origin.request("/s/" + read + "/direct.yaml")).status, 404);
  assert.equal((await origin.request(new URL(adminModule).pathname)).status, 404);
  assert.equal((await origin.request(new URL(memberModule).pathname)).status, 200);
  assert.equal(await id("sync-user-id").textContent(), adminUid);
  const newRead = await id("read-key").inputValue();
  for (const [field, file] of [["sync-link", "sync.yaml"], ["sync-shadow-link", "sync.txt"]]) {
    assert.equal((await origin.request("/s/" + read + "/" + file)).status, 404);
    assert.ok(await id(field).inputValue() === origin.base + "/s/" + newRead + "/" + file);
  }
  await fill("provider-url", provider);
  await logout();
  await page.reload();
  await shown("login-form");
  await masked();
  assert.equal(blocked, 0, "Unexpected external or private request");
  assert.equal(pageErrors, 0, "Uncaught page exception");
  console.log("PASS isolated Edge UI, member UIDs, Beijing sync time, login reuse, one expiry prompt, delayed account switch, preferences, private YAML, rotation, cleared credentials, 1360px and 390px");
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
