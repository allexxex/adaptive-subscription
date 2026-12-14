import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdtemp, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { hash, LocalOrigin } from "./local-origin.mjs";

const master = () => randomBytes(32).toString("hex");

async function isolated(t) {
  const dir = await mkdtemp(path.join(tmpdir(), "cva-recent-auth-"));
  const worker = new LocalOrigin(process.cwd(), dir, "", "");
  t.after(async () => {
    await worker.stop();
    assert.equal(path.dirname(dir), path.resolve(tmpdir()));
    assert.ok(path.basename(dir).startsWith("cva-recent-auth-"));
    await rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  });
  await worker.initialize();
  await worker.start();
  return worker;
}

async function api(worker, action, data, session, expected = 200) {
  const headers = { origin: worker.base };
  if (session) {
    headers.cookie = session.cookie;
    if (session.csrf) headers["x-csrf-token"] = session.csrf;
  }
  const response = await worker.request("/api/" + action, {
    method: data === undefined ? "GET" : "POST", body: JSON.stringify(data), headers,
  });
  assert.equal(response.status, expected, "unexpected status for " + action);
  assert.match(response.headers.get("cache-control"), /no-store/);
  const result = JSON.parse(response.body);
  if (expected !== 200) {
    assert.ok(!result.readToken && !result.writeToken && !result.csrf && !result.moduleUrl && !result.configUrl);
    assert.equal(response.headers.get("set-cookie"), null);
  }
  return { result, cookie: response.headers.get("set-cookie")?.split(";")[0] };
}

async function openSession(worker, action, data) {
  const { cookie } = await api(worker, action, data);
  assert.ok(cookie);
  const { result: profile } = await api(worker, "me", undefined, { cookie });
  const remaining = Date.parse(profile.reauthUntil) - Date.now();
  assert.ok(remaining > 29 * 60_000 && remaining <= 30 * 60_000);
  return { cookie, csrf: profile.csrf, until: profile.reauthUntil };
}

// Change only the two synthetic grants in this test's stopped, isolated worker.
// This exercises real expiry and pre-upgrade sessions without a production test
// endpoint, an adjustable clock in the Worker or a thirty-minute sleep.
async function expireGrants(worker, first, second) {
  await worker.stop();
  const digest = session => hash(session.cookie.split("=")[1]);
  const entries = await readdir(path.join(worker.workdir, "state"), { withFileTypes: true, recursive: true });
  let found = 0;
  for (const entry of entries) {
    if (!entry.isFile() || !entry.name.endsWith(".sqlite")) continue;
    const db = new DatabaseSync(path.join(entry.parentPath, entry.name));
    try {
      if (!db.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='recent_auth'").get()) continue;
      assert.equal(db.prepare("UPDATE recent_auth SET expires=0 WHERE digest=?").run(digest(first)).changes, 1);
      assert.equal(db.prepare("DELETE FROM recent_auth WHERE digest=?").run(digest(second)).changes, 1);
      found++;
    } finally { db.close(); }
  }
  assert.equal(found, 1);
  await worker.start();
}

test("recent password checks belong to one session; ordinary saves and exports never slide the deadline",
  { timeout: 150_000 }, async (t) => {
    const worker = await isolated(t);
    const password = master();
    const first = await openSession(worker, "bootstrap", { password, bootstrapToken: worker.bootstrapToken });
    const second = await openSession(worker, "login", { username: "admin", password });
    const me = async session => (await api(worker, "me", undefined, session)).result;
    const keys = async session => (await api(worker, "keys", {}, session)).result;
    const locked = async session => {
      assert.equal((await me(session)).reauthUntil, "");
      const save = { op: "save", source: "https://example.invalid/nodes", minutes: 60 };
      for (const [name, data] of [["keys", {}], ["feed", { op: "info" }], ["feed", { op: "shadow" }], ["feed", save]]) {
        const { result } = await api(worker, name, data, session, 403);
        assert.equal(result.code, "REAUTH_REQUIRED");
      }
    };
    const baseline = await keys(first);
    assert.ok(baseline.readToken && baseline.writeToken);
    await api(worker, "feed", { op: "info" }, second);
    await api(worker, "keys", {}, { cookie: first.cookie, csrf: second.csrf }, 403);
    await api(worker, "feed", { op: "info" }, { cookie: first.cookie }, 403);
    await api(worker, "keys", { remember: true }, second, 400);
    for (const pullMinutes of [17, 23]) {
      await api(worker, "settings", { pullMinutes, uploadMinutes: 5 }, second);
      const data = await keys(second);
      assert.ok(data.readToken === baseline.readToken && data.example.includes("interval: " + pullMinutes * 60));
      assert.equal((await me(second)).reauthUntil, second.until);
    }
    await api(worker, "rotate", { kind: "both" }, first, 400);
    await api(worker, "password", { newPassword: master() }, first, 400);
    for (const op of ["delete", "renew"]) {
      assert.equal((await api(worker, "feed", { op }, first, 403)).result.code, "REAUTH_REQUIRED");
    }
    await expireGrants(worker, first, second);
    await locked(first);
    await locked(second);
    await api(worker, "settings", { pullMinutes: 60, uploadMinutes: 5 }, first);
    await api(worker, "feed", { op: "info", password }, first);
    assert.ok((await keys(first)).writeToken === baseline.writeToken);
    await locked(second);
    await api(worker, "keys", { password }, second);
    await api(worker, "feed", { op: "info" }, second);
    await api(worker, "keys", { password: master() }, second, 403);
    await locked(second);
    await api(worker, "keys", { password }, second);
    const { result: rotated } = await api(worker, "rotate", { password, kind: "both" }, first);
    assert.ok(rotated.writeToken !== baseline.writeToken && rotated.readToken !== baseline.readToken);
    assert.ok((await keys(first)).readToken === rotated.readToken);
    await locked(second);
    await api(worker, "logout", {}, first);
    await api(worker, "keys", {}, first, 401);
    await api(worker, "keys", { password }, second);
    await api(worker, "password", { password, newPassword: master() }, second);
    await api(worker, "feed", { op: "info" }, second, 401);
  });
