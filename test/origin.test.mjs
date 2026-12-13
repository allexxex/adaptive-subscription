import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import test from "node:test";

const MAX_BYTES = 8 * 1024 * 1024;
const SCOPE = "01".repeat(32);
const OTHER_SCOPE = "02".repeat(32);

function hash(value) {
  return createHash("sha256").update(value).digest("hex");
}

function signSnapshot(version, rules, scope = SCOPE) {
  const value = {
    scope,
    version,
    rules: rules.map(({ host, port, path: route }) => ({ host, port, path: route })),
    count: rules.length,
    digest: "",
  };
  value.digest = hash(JSON.stringify(value));
  return value;
}

function signUint64JSON(version, rules, scope = SCOPE) {
  const value = signSnapshot(0, rules, scope);
  value.digest = "";
  const unsigned = JSON.stringify(value).replace('"version":0', `"version":${version.toString()}`);
  return unsigned.replace('"digest":""', `"digest":"${hash(unsigned)}"`);
}

function route(host, selected = "DIRECT", port = 443) {
  return { host, port, path: selected };
}

async function availablePort() {
  const server = createServer();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const port = server.address().port;
  await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  return port;
}

async function waitForExit(child, timeout) {
  if (child.exitCode !== null || child.signalCode !== null) return true;
  let listener;
  const exited = new Promise((resolve) => {
    listener = () => resolve(true);
    child.once("exit", listener);
  });
  let timer;
  const expired = new Promise((resolve) => { timer = setTimeout(() => resolve(false), timeout); });
  try {
    return await Promise.race([exited, expired]);
  } finally {
    clearTimeout(timer);
    child.removeListener("exit", listener);
  }
}

class LocalOrigin {
  constructor(root, workdir, writeToken, readToken) {
    this.root = root;
    this.workdir = workdir;
    this.writeToken = writeToken;
    this.readToken = readToken;
    this.child = null;
  }

  async initialize() {
    const config = JSON.parse(await readFile(path.join(this.root, "wrangler.jsonc"), "utf8"));
    config.main = path.resolve(this.root, config.main);
    delete config.vars;
    delete config.env;
    delete config.routes;
    delete config.route;
    delete config.account_id;
    config.workers_dev = false;
    config.send_metrics = false;
    await writeFile(path.join(this.workdir, "wrangler.jsonc"), JSON.stringify(config), { mode: 0o600 });
    // These randomly generated credentials exist only in this isolated run.
    await writeFile(path.join(this.workdir, ".dev.vars"),
      `RULE_WRITE_TOKEN=${this.writeToken}\nRULE_READ_TOKEN=${this.readToken}\n`, { mode: 0o600 });
    await mkdir(path.join(this.workdir, "home"), { mode: 0o700 });
    this.port = await availablePort();
    this.base = `http://127.0.0.1:${this.port}`;
  }

  async start() {
    assert.equal(this.child, null, "The previous local worker must be stopped first");
    let inspectorPort = await availablePort();
    while (inspectorPort === this.port) inspectorPort = await availablePort();
    const env = { ...process.env };
    for (const key of Object.keys(env)) {
      if (/^(CLOUDFLARE_|CF_|WRANGLER_|RULE_|HTTP_PROXY$|HTTPS_PROXY$|ALL_PROXY$)/i.test(key)) delete env[key];
    }
    Object.assign(env, {
      CI: "true",
      WRANGLER_SEND_METRICS: "false",
      NO_COLOR: "1",
      BROWSER: "none",
      HOME: path.join(this.workdir, "home"),
      USERPROFILE: path.join(this.workdir, "home"),
      APPDATA: path.join(this.workdir, "home"),
      LOCALAPPDATA: path.join(this.workdir, "home"),
      XDG_CONFIG_HOME: path.join(this.workdir, "home"),
    });
    const child = spawn(process.execPath, [
      path.join(this.root, "node_modules", "wrangler", "bin", "wrangler.js"),
      "dev", "--local", "--config", path.join(this.workdir, "wrangler.jsonc"),
      "--ip", "127.0.0.1", "--port", String(this.port),
      "--inspector-port", String(inspectorPort),
      "--persist-to", path.join(this.workdir, "state"),
      "--log-level", "error",
    ], {
      cwd: this.workdir,
      env,
      windowsHide: true,
      detached: process.platform !== "win32",
      // Wrangler may display bindings. Do not forward logs containing credentials.
      stdio: "ignore",
    });
    this.child = child;
    let spawnFailed = false;
    child.once("error", () => { spawnFailed = true; });
    const deadline = Date.now() + 45_000;
    while (Date.now() < deadline) {
      if (spawnFailed || child.exitCode !== null || child.signalCode !== null) {
        throw new Error("The isolated local Wrangler process exited before readiness");
      }
      try {
        const response = await fetch(`${this.base}/v1/rules`, {
          headers: { authorization: `Bearer ${this.writeToken}` },
          signal: AbortSignal.timeout(1000),
        });
        await response.arrayBuffer();
        if ([200, 404].includes(response.status) && response.headers.get("x-read-hash") === hash(this.readToken)) return;
      } catch {
        // The local listener is not ready yet.
      }
      await delay(100);
    }
    throw new Error("The isolated local Wrangler process did not become ready within 45 seconds");
  }

  async stop() {
    const child = this.child;
    if (!child) return;
    if (process.platform === "win32") {
      if (child.exitCode === null && child.signalCode === null && child.pid) {
        const killer = spawn("taskkill.exe", ["/PID", String(child.pid), "/T", "/F"], {
          windowsHide: true, stdio: "ignore",
        });
        killer.on("error", () => {});
        await waitForExit(killer, 5000);
      }
    } else if (child.pid) {
      try { process.kill(-child.pid, "SIGTERM"); } catch (error) { if (error.code !== "ESRCH") throw error; }
      if (!await waitForExit(child, 3000)) {
        try { process.kill(-child.pid, "SIGKILL"); } catch (error) { if (error.code !== "ESRCH") throw error; }
      }
    }
    assert.ok(await waitForExit(child, 5000), "The isolated Wrangler process did not terminate");
    this.child = null;
  }

  async request(resource, { method = "GET", body, token, headers = {} } = {}) {
    const values = { ...headers };
    if (token !== undefined) values.authorization = `Bearer ${token}`;
    if (body !== undefined) values["content-type"] = "application/json";
    try {
      const response = await fetch(`${this.base}${resource}`, {
        method, headers: values, body, signal: AbortSignal.timeout(15_000), redirect: "manual",
      });
      return { status: response.status, headers: response.headers, body: await response.text() };
    } catch {
      // Fetch errors can include the subscription URL, which contains a secret.
      throw new Error("A request to the isolated local worker failed");
    }
  }

  put(snapshot, options = {}) {
    return this.request("/v1/rules", {
      method: "PUT", token: this.writeToken,
      body: typeof snapshot === "string" ? snapshot : JSON.stringify(snapshot), ...options,
    });
  }

  async current() {
    const response = await this.request("/v1/rules", { token: this.writeToken });
    assert.equal(response.status, 200, "The authenticated snapshot read must succeed");
    assert.ok(response.headers.get("x-read-hash") === hash(this.readToken), "Snapshot reads must identify the configured read capability");
    try { return JSON.parse(response.body); } catch { throw new Error("The snapshot endpoint returned invalid JSON"); }
  }

  artifact(name, options) {
    return this.request(`/s/${this.readToken}/${name}`, options);
  }
}

test("a real local Worker preserves complete, ordered rule subscriptions", { timeout: 180_000 }, async (t) => {
  const workdir = await mkdtemp(path.join(tmpdir(), "cva-rule-origin-test-"));
  const origin = new LocalOrigin(process.cwd(), workdir, randomBytes(32).toString("hex"), randomBytes(32).toString("hex"));
  t.after(async () => {
    await origin.stop();
    assert.ok(path.dirname(path.resolve(workdir)) === path.resolve(tmpdir()) && path.basename(workdir).startsWith("cva-rule-origin-test-"), "Cleanup must remain inside the generated temporary directory");
    await rm(workdir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  });
  await origin.initialize();
  await origin.start();

  if (process.env.CVA_TEST_CORE) {
    const { exercisePublisher } = await import("./desktop.mjs");
    await t.test("Go desktop publishes and revokes through SQLite", async () => {
      await exercisePublisher(origin, availablePort, waitForExit);
    });
  }

  await t.test("separate credentials and an explicit first empty snapshot above version one", async () => {
    const empty = signSnapshot(7, []);
    for (const token of [undefined, origin.readToken, "incorrect-token"]) {
      const read = await origin.request("/v1/rules", { token });
      assert.equal(read.status, 401);
      assert.equal(read.headers.get("x-read-hash"), null);
    }
    const missing = await origin.request("/v1/rules", { token: origin.writeToken });
    assert.equal(missing.status, process.env.CVA_TEST_CORE ? 200 : 404);
    assert.ok(missing.headers.get("x-read-hash") === hash(origin.readToken), "Initial 404 must support credential pairing");
    assert.equal((await origin.put(empty, { token: origin.readToken })).status, 401);
    assert.equal((await origin.request(`/s/${origin.writeToken}/direct.yaml`)).status, 404);
    assert.equal((await origin.artifact("direct.yaml")).status, process.env.CVA_TEST_CORE ? 200 : 404);
    assert.equal((await origin.put("")).status, 400);
    const published = await origin.put(empty);
    assert.equal(published.status, 204);
    assert.ok(published.headers.get("x-read-hash") === hash(origin.readToken), "Successful PUT must support credential pairing");
    assert.deepEqual(await origin.current(), empty);
    assert.equal((await origin.put(empty)).status, 204);
    const direct = await origin.artifact("direct.yaml");
    assert.equal(direct.status, 200);
    assert.match(direct.body, /payload:\s*\[\]/);
    const shadow = await origin.artifact("shadow.conf");
    assert.equal(shadow.status, 200);
    assert.ok(shadow.body.includes("FINAL,PROXY"), "An explicit empty snapshot retains the safe default");
  });

  let winner;
  await t.test("concurrent same-version PUTs use an atomic compare-and-swap", async () => {
    const candidates = Array.from({ length: 8 }, (_, i) => signSnapshot(8, [route(`candidate-${i}.example`)]));
    const responses = await Promise.all(candidates.map((value) => origin.put(value)));
    const successes = responses.flatMap((response, i) => response.status === 204 ? [i] : []);
    assert.equal(successes.length, 1, "Exactly one different snapshot may claim a version");
    assert.equal(responses.filter((response) => response.status === 409).length, candidates.length - 1);
    winner = candidates[successes[0]];
    assert.deepEqual(await origin.current(), winner);
    assert.equal((await origin.put(winner)).status, 204);
    assert.equal((await origin.put(signSnapshot(1, []))).status, 409);
    assert.equal((await origin.put(signSnapshot(7, []))).status, 409);
    assert.equal((await origin.put(signSnapshot(8, [], OTHER_SCOPE))).status, 409);
    assert.deepEqual(await origin.current(), winner);
  });

  await t.test("malformed, incomplete, excessive and invalid updates leave the successful snapshot intact", async () => {
    const valid = JSON.stringify(signSnapshot(9, [route("new.example", "PROXY")]));
    const malformed = new Map([
      ["empty", ""],
      ["truncated", valid.slice(0, -5)],
      ["two JSON documents", valid + valid],
      ["missing count", valid.replace(',"count":1', "")],
      ["unknown field", valid.replace('"version":9', '"version":9,"unknown":true')],
      ["duplicate top-level field", valid.replace('"version":9', '"version":8,"version":9')],
      ["duplicate rule field", valid.replace('"port":443', '"port":80,"port":443')],
      ["unknown rule field", valid.replace('"port":443', '"port":443,"extra":0')],
      ["case alias", valid.replace('"host":', '"Host":')],
      ["incorrect count", valid.replace('"count":1', '"count":0')],
      ["incorrect digest", valid.replace('"digest":"', '"digest":"0')],
      ["null rules", JSON.stringify({ ...signSnapshot(9, []), rules: null })],
      ["invalid route", JSON.stringify(signSnapshot(9, [route("new.example", "OTHER-NODE")]))],
      ["protected domain bypass", JSON.stringify(signSnapshot(9, [route("chatgpt.com")]))],
      ["invalid port", JSON.stringify(signSnapshot(9, [route("new.example", "DIRECT", 0)]))],
      ["noncanonical domain", JSON.stringify(signSnapshot(9, [route("NEW.example")]))],
      ["duplicate target", JSON.stringify(signSnapshot(9, [route("new.example"), route("new.example")]))],
      ["unordered rules", JSON.stringify(signSnapshot(9, [route("z.example"), route("a.example")]))],
    ]);
    for (const [label, body] of malformed) {
      assert.equal((await origin.put(body)).status, 400, label);
      assert.deepEqual(await origin.current(), winner, `${label} must not alter the current snapshot`);
    }
    const oversized = await origin.put(" ".repeat(MAX_BYTES + 1));
    assert.equal(oversized.status, 413);
    const tooMany = Array.from({ length: 20_001 }, (_, i) => route(`r${String(i).padStart(5, "0")}.example`));
    assert.equal((await origin.put(signSnapshot(9, tooMany))).status, 400);
    assert.equal((await origin.put(valid, { headers: { "content-encoding": "gzip" } })).status, 415);
    assert.deepEqual(await origin.current(), winner);
  });

  let artifacts;
  let third;
  await t.test("GET, HEAD and conditional reads expose complete client artifacts", async () => {
    third = signSnapshot(9, [route("direct.example"), route("proxy.example", "PROXY", 8443)]);
    assert.equal((await origin.put(third)).status, 204);
    artifacts = new Map();
    for (const name of ["direct.yaml", "proxy.yaml", "shadow.conf"]) {
      const get = await origin.artifact(name);
      assert.equal(get.status, 200);
      assert.ok(get.body.length > 0, "Published artifacts cannot be empty responses");
      const etag = get.headers.get("etag");
      assert.ok(/^"[a-f0-9]{64}"$/.test(etag), "Artifacts must have a strong content ETag");
      assert.ok(!get.body.includes(origin.writeToken), "Artifacts must never disclose the write credential");
      const head = await origin.artifact(name, { method: "HEAD" });
      assert.equal(head.status, 200);
      assert.equal(head.body, "");
      assert.equal(head.headers.get("etag"), etag);
      const cached = await origin.artifact(name, { headers: { "if-none-match": `"unrelated", W/${etag}` } });
      assert.equal(cached.status, 304);
      assert.equal(cached.body, "");
      assert.equal(cached.headers.get("etag"), etag);
      assert.equal((await origin.artifact(name, { headers: { "if-none-match": "*" } })).status, 304);
      artifacts.set(name, { body: get.body, etag });
    }
    assert.ok(artifacts.get("direct.yaml").body.includes("direct.example"));
    assert.ok(!artifacts.get("direct.yaml").body.includes("proxy.example"));
    assert.ok(artifacts.get("proxy.yaml").body.includes("proxy.example"));
    const shadow = await origin.artifact("shadow.conf", {
      headers: { "x-forwarded-host": "untrusted.invalid", "x-forwarded-proto": "https" },
    });
    const expectedUpdate = `${origin.base}/s/${origin.readToken}/shadow.conf`;
    assert.ok(shadow.body.includes(`update-url = ${expectedUpdate}`), "Shadowrocket updates must refer to this origin");
    assert.ok(!shadow.body.includes("untrusted.invalid"), "Forwarded headers must not redirect subscriptions");
    assert.equal((await origin.artifact("unknown.yaml")).status, 404);
    assert.equal((await origin.artifact("direct.yaml", { method: "PUT", body: "{}" })).status, 405);
    assert.equal((await origin.request("/v1/rules", { method: "POST", token: origin.writeToken })).status, 405);
  });

  await t.test("a new Wrangler process restores the same persisted snapshots and artifacts", async () => {
    const previousPid = origin.child.pid;
    await origin.stop();
    await origin.start();
    assert.notEqual(origin.child.pid, previousPid, "Persistence must be tested across different processes");
    assert.deepEqual(await origin.current(), third);
    for (const [name, prior] of artifacts) {
      const current = await origin.artifact(name);
      assert.equal(current.status, 200);
      assert.ok(current.body === prior.body, "Restart must preserve the complete artifact bytes");
      assert.equal(current.headers.get("etag"), prior.etag);
    }
    assert.equal((await origin.put(third)).status, 204);
    assert.equal((await origin.put(winner)).status, 409);
  });

  await t.test("an explicit withdrawal atomically removes learned rules and survives another restart", async () => {
    const withdrawal = signSnapshot(10, [], OTHER_SCOPE);
    assert.equal((await origin.put(withdrawal)).status, 204);
    assert.deepEqual(await origin.current(), withdrawal);
    for (const name of ["direct.yaml", "proxy.yaml", "shadow.conf"]) {
      const response = await origin.artifact(name);
      assert.equal(response.status, 200);
      assert.ok(!response.body.includes("direct.example") && !response.body.includes("proxy.example"), "Withdrawn rules must disappear from every artifact");
    }
    assert.equal((await origin.put(third)).status, 409);
    await origin.stop();
    await origin.start();
    assert.deepEqual(await origin.current(), withdrawal);
    const direct = await origin.artifact("direct.yaml");
    assert.equal(direct.status, 200);
    assert.match(direct.body, /payload:\s*\[\]/);
  });

  await t.test("a jump to uint64 maximum remains exact, ordered and persistent", async () => {
    const maximum = 18446744073709551615n;
    const final = signUint64JSON(maximum, [route("uint64.example", "PROXY")], OTHER_SCOPE);
    assert.equal((await origin.put(final)).status, 204, "Any strictly greater uint64 version must be accepted");
    let current = await origin.request("/v1/rules", { token: origin.writeToken });
    assert.equal(current.status, 200);
    assert.ok(current.body === final, "The maximum uint64 version and its digest must survive without number rounding");
    assert.equal((await origin.put(final)).status, 204, "Identical maximum-version content is idempotent");
    assert.equal((await origin.put(signUint64JSON(maximum, [], OTHER_SCOPE))).status, 409);
    assert.equal((await origin.put(signUint64JSON(maximum - 1n, [], OTHER_SCOPE))).status, 409);
    assert.equal((await origin.put(signUint64JSON(maximum + 1n, [], OTHER_SCOPE))).status, 400);
    assert.equal((await origin.put(third)).status, 409);
    current = await origin.request("/v1/rules", { token: origin.writeToken });
    assert.ok(current.body === final, "Conflicts and overflow cannot replace the last successful snapshot");
    await origin.stop();
    await origin.start();
    current = await origin.request("/v1/rules", { token: origin.writeToken });
    assert.equal(current.status, 200);
    assert.ok(current.body === final, "Restart must preserve the exact maximum uint64 snapshot");
    assert.equal((await origin.put(final)).status, 204);
  });
});
