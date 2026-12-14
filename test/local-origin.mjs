import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";

const SCOPE = "01".repeat(32);

export function hash(value) {
  return createHash("sha256").update(value).digest("hex");
}

export function signSnapshot(version, rules, scope = SCOPE) {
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

export function signUint64JSON(version, rules, scope = SCOPE) {
  const value = signSnapshot(0, rules, scope);
  value.digest = "";
  const unsigned = JSON.stringify(value).replace('"version":0', `"version":${version.toString()}`);
  return unsigned.replace('"digest":""', `"digest":"${hash(unsigned)}"`);
}

export function route(host, selected = "DIRECT", port = 443) {
  return { host, port, path: selected };
}

export async function availablePort() {
  const server = createServer();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const port = server.address().port;
  await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  return port;
}

export async function waitForExit(child, timeout) {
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

export class LocalOrigin {
  constructor(root, workdir, writeToken, readToken) {
    this.root = root;
    this.workdir = workdir;
    this.writeToken = writeToken;
    this.readToken = readToken;
    this.masterKey = randomBytes(32).toString("hex");
    this.bootstrapToken = randomBytes(32).toString("hex");
    this.protocol = "http";
    this.child = null;
  }

  async configure({ legacy = false, providerFixture = false } = {}) {
    assert.equal(this.child, null, "Configuration may only change while the local worker is stopped");
    const config = JSON.parse(await readFile(path.join(this.root, "wrangler.jsonc"), "utf8"));
    assert.ok(!(legacy && providerFixture));
    if (providerFixture) config.main = "test/fixtures/provider-worker.mjs";
    config.main = path.resolve(this.root, legacy ? "test/fixtures/v1.mjs" : config.main);
    if (legacy) {
      config.durable_objects = { bindings: [{ name: "RULE_ORIGIN", class_name: "RuleOrigin" }] };
      config.migrations = [{ tag: "v1", new_sqlite_classes: ["RuleOrigin"] }];
    }
    delete config.vars;
    delete config.env;
    delete config.routes;
    delete config.route;
    delete config.account_id;
    config.workers_dev = false;
    config.send_metrics = false;
    await writeFile(path.join(this.workdir, "wrangler.jsonc"), JSON.stringify(config), { mode: 0o600 });
  }

  async secrets({ bootstrap = true, accounts = true } = {}) {
    assert.equal(this.child, null, "Secrets may only change while the local worker is stopped");
    // These randomly generated credentials exist only in this isolated run.
    let values = `RULE_WRITE_TOKEN=${this.writeToken}\nRULE_READ_TOKEN=${this.readToken}\n`;
    if (accounts) values += `RULE_MASTER_KEY=${this.masterKey}\n`;
    if (accounts && bootstrap) values += `RULE_BOOTSTRAP_TOKEN=${this.bootstrapToken}\n`;
    await writeFile(path.join(this.workdir, ".dev.vars"), values, { mode: 0o600 });
  }

  async initialize({ legacy = false, providerFixture = false } = {}) {
    await this.configure({ legacy, providerFixture });
    await this.secrets({ accounts: !legacy });
    await mkdir(path.join(this.workdir, "home"), { mode: 0o700 });
    this.port = await availablePort();
  }

  async start() {
    assert.equal(this.child, null, "The previous local worker must be stopped first");
    this.base = `${this.protocol}://127.0.0.1:${this.port}`;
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
      "--local-protocol", this.protocol,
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
        const response = await this.request("/v1/rules", { token: this.writeToken, timeout: 1000 });
        if ([200, 404].includes(response.status) && response.headers.get("x-read-hash") === hash(this.readToken)) return;
        const session = await this.request("/api/session", { timeout: 1000 });
        if (session.status === 200 && typeof JSON.parse(session.body).authenticated === "boolean") return;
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

  async request(resource, { method = "GET", body, token, headers = {}, timeout = 30_000, chunked = false } = {}) {
    // Header names are case-insensitive. Do not merge Content-Type and
    // content-type into a comma-separated, invalid MIME type in fetch.
    const values = Object.fromEntries(new Headers(headers));
    if (token !== undefined) values.authorization = `Bearer ${token}`;
    if (body !== undefined && !Object.hasOwn(values, "content-type")) values["content-type"] = "application/json";
    try {
      // A server may return 413 before a large PUT is fully sent. Node 24
      // fetch can lose that response to ECONNRESET on a pooled connection.
      // Use a fresh socket and require the complete HTTP status and body.
      if (this.protocol === "https" || chunked || body?.length >= 1024 * 1024) {
        const send = this.protocol === "https" ? httpsRequest : httpRequest;
        return await new Promise((resolve, reject) => {
          const request = send(`${this.base}${resource}`, {
            // Wrangler's self-signed certificate is used only on HTTPS loopback.
            method, headers: values, agent: false, rejectUnauthorized: false, signal: AbortSignal.timeout(timeout),
          }, (response) => {
            const chunks = [];
            response.on("data", (chunk) => chunks.push(chunk));
            response.once("error", reject);
            response.once("end", () => {
              const headers = new Headers();
              for (let i = 0; i < response.rawHeaders.length; i += 2) headers.append(response.rawHeaders[i], response.rawHeaders[i + 1]);
              resolve({ status: response.statusCode, headers, body: Buffer.concat(chunks).toString("utf8") });
            });
          });
          request.once("error", reject);
          if (chunked) {
            request.write(body.slice(0, -1));
            request.end(body.slice(-1));
          } else request.end(body);
        });
      }
      const response = await fetch(`${this.base}${resource}`, {
        method, headers: values, body, signal: AbortSignal.timeout(timeout), redirect: "manual",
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
