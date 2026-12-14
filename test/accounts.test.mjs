import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { syncProviderLines, syncGroupLines } from "../src/web/subscription.js";
import { availablePort, hash, LocalOrigin, route, signSnapshot, signUint64JSON, waitForExit } from "./local-origin.mjs";

const secret = () => randomBytes(32).toString("hex");
const identity = (username) => ({ username, password: secret() });
const timeout = 240_000;
const syncId = (id) => hash("cva-sync-user-v1:" + id).slice(0, 12).toUpperCase();
const statusFiles = ["sync.yaml", "sync.txt"];

function confirm(client, version, digest) {
  return client.request("/v1/rules/confirm", {
    method: "POST", token: client.writeToken, body: JSON.stringify({ version, digest }),
  });
}

async function privateStatus(client, id, expected) {
  for (const file of statusFiles) {
    const response = await client.artifact(file);
    assert.equal(response.status, 200);
    const decoded = file === "sync.txt"
      ? decodeURIComponent(Buffer.from(response.body, "base64").toString().split("#")[1])
      : response.body;
    assert.ok(decoded.includes("仅展示 · UID " + syncId(id) + " · " + expected));
    for (const value of [id, client.readToken, client.writeToken]) assert.ok(!decoded.includes(value));
  }
}

async function local(t, { legacy = false, https = false } = {}) {
  const dir = await mkdtemp(path.join(tmpdir(), "cva-accounts-test-"));
  const origin = new LocalOrigin(process.cwd(), dir, legacy ? secret() : "", legacy ? secret() : "");
  t.after(async () => {
    await origin.stop();
    assert.equal(path.dirname(path.resolve(dir)), path.resolve(tmpdir()));
    assert.ok(path.basename(dir).startsWith("cva-accounts-test-"));
    await rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  });
  if (https) origin.protocol = "https";
  await origin.initialize({ legacy });
  await origin.start();
  return origin;
}

// Use explicit cookie jars for concurrent sessions. No fetch follows a returned URL.
function api(origin, action, data, session, extra = {}) {
  const headers = {};
  if (session) headers.cookie = session.cookie;
  if (data !== undefined) {
    headers.origin = origin.base;
    if (session?.csrf) headers["x-csrf-token"] = session.csrf;
  }
  return origin.request("/api/" + action, {
    method: data === undefined ? "GET" : "POST",
    body: JSON.stringify(data),
    headers: { ...headers, ...extra },
  });
}

async function json(pending, expected = 200) {
  const res = await pending;
  assert.equal(res.status, expected);
  assert.match(res.headers.get("content-type") || "", /^application\/json\b/i);
  assert.match(res.headers.get("cache-control") || "", /no-store/);
  assert.equal(res.headers.get("access-control-allow-origin"), null);
  let data;
  try { data = JSON.parse(res.body); } catch { assert.fail("Expected JSON from account API"); }
  if (expected !== 200) {
    assert.equal(res.headers.get("set-cookie"), null);
    assert.deepEqual(Object.keys(data), ["error"]);
    assert.ok(typeof data.error === "string" && data.error.length > 0);
  }
  return data;
}

const get = (o, action, session) => json(api(o, action, undefined, session));
const post = (o, action, body, session) => json(api(o, action, body, session));
const me = (o, session) => get(o, "me", session);

async function signedIn(origin, response) {
  assert.deepEqual(await json(response), { ok: true });
  const value = response.headers.get("set-cookie");
  assert.ok(value && /; HttpOnly\b/i.test(value) && /; SameSite=Strict\b/i.test(value));
  assert.ok(/; Path=\/(;|$)/i.test(value) && !/; Domain=/i.test(value) && /; Max-Age=[1-9]\d*/i.test(value));
  if (origin.protocol === "https") assert.ok(/^__Host-/.test(value) && /; Secure\b/i.test(value));
  const cookie = value.split(";")[0];
  const profile = await me(origin, { cookie });
  assert.ok(profile.csrf && profile.id && !("readToken" in profile) && !("writeToken" in profile));
  assert.equal(profile.syncUserId, syncId(profile.id));
  assert.equal(typeof profile.syncedAt, "string");
  return { cookie, csrf: profile.csrf, id: profile.id };
}

async function bootstrap(origin, password) {
  return signedIn(origin, await api(origin, "bootstrap", { bootstrapToken: origin.bootstrapToken, password }));
}

async function login(origin, credentials) {
  return signedIn(origin, await api(origin, "login", credentials));
}

async function race(origin, action, data, conflict) {
  const responses = await Promise.all([api(origin, action, data), api(origin, action, data)]);
  assert.deepEqual(responses.map((r) => r.status).sort(), [200, conflict]);
  await json(responses.find((r) => r.status === conflict), conflict);
  return signedIn(origin, responses.find((r) => r.status === 200));
}

async function keys(origin, session, password, kind) {
  const result = kind
    ? await post(origin, "rotate", { password, kind }, session)
    : await post(origin, "keys", { password }, session);
  assert.ok(result.writeToken && result.readToken && result.writeToken !== result.readToken);
  for (const [item, file] of [["direct", "direct.yaml"], ["proxy", "proxy.yaml"], ["shadow", "shadow.conf"],
    ["sync", "sync.yaml"], ["syncShadow", "sync.txt"]]) {
    assert.ok(result[item] === origin.base + "/s/" + result.readToken + "/" + file);
  }
  assert.ok(result.example.includes(result.proxy) && result.example.includes(result.direct));
  assert.ok(result.example.includes("手选代理组") && !result.example.includes(result.writeToken));
  const { pullMinutes } = await me(origin, session);
  assert.ok(result.example.includes(syncProviderLines(result.sync, pullMinutes).join("\n")));
  assert.ok(result.example.includes(syncGroupLines().join("\n")));
  const rules = result.example.split("\nrules:\n")[1];
  assert.ok(rules?.includes("MATCH,手选代理组") && !/cva-sync-status|同步状态/.test(rules));
  assert.ok(!result.example.includes(result.syncShadow));
  // Reuse the protocol fixture with a member's credentials without mutating the admin.
  return Object.assign(Object.create(origin), result);
}

async function expectVersion(client, version) {
  const res = await client.request("/v1/rules", { token: client.writeToken });
  assert.equal(res.status, version === "0" ? 404 : 200);
  assert.ok(res.headers.get("x-read-hash") === hash(client.readToken));
  if (version !== "0") assert.ok(res.body.includes('"version":' + version + ','));
  return res;
}

async function denied(client) {
  for (const res of [await client.request("/v1/rules", { token: client.writeToken }), await client.put(signSnapshot(99, [])),
    await confirm(client, "10", signSnapshot(10, [route("a.example")]).digest)]) {
    assert.equal(res.status, 401);
    assert.equal(res.headers.get("x-read-hash"), null);
    assert.equal(res.headers.get("x-cva-sync-user"), null);
    assert.equal(res.headers.get("x-cva-synced-at"), null);
  }
  for (const name of ["shadow.conf", ...statusFiles]) {
    assert.equal((await client.artifact(name, { headers: { "if-none-match": "*" } })).status, 404);
  }
}

test("migration keeps legacy SQLite rules and credentials until their separate rotations", { timeout }, async (t) => {
  const o = await local(t, { legacy: true });
  const version = 9007199254740993n;
  const original = signUint64JSON(version, [route("legacy.example")]);
  assert.equal((await o.put(original)).status, 204);
  const old = await o.artifact("shadow.conf");
  assert.equal(old.status, 200);
  await o.stop();
  await o.configure();
  await o.secrets({ accounts: false });
  await o.start();
  await json(api(o, "session"), 503);
  const legacy = await expectVersion(o, String(version));
  assert.ok(legacy.body === original);
  assert.equal(legacy.headers.get("x-cva-synced-at"), null);
  await privateStatus(o, "0".repeat(32), "同步时间未知 · v" + version);
  await o.stop();
  await o.secrets();
  await o.start();
  assert.deepEqual(await get(o, "session"), { authenticated: false, bootstrap: true });
  assert.ok((await o.artifact("shadow.conf")).body === old.body);
  const admin = identity("admin");
  const session = await race(o, "bootstrap", { bootstrapToken: o.bootstrapToken, password: admin.password }, 409);
  const profile = await me(o, session);
  assert.equal(profile.version, String(version));
  assert.equal(profile.count, 1);
  assert.equal(profile.scope, JSON.parse(original).scope);
  assert.equal(profile.syncUserId, legacy.headers.get("x-cva-sync-user"));
  assert.equal(profile.syncedAt, "");
  assert.ok(profile.legacyRead && profile.legacyWrite);
  const first = await keys(o, session, admin.password);
  assert.ok(first.readToken === o.readToken && first.writeToken === o.writeToken);
  assert.equal((await o.put(original)).status, 204);
  assert.equal((await me(o, session)).syncedAt, "", "An idempotent retry must not invent a legacy sync time");
  await privateStatus(first, session.id, "同步时间未知 · v" + version);
  const confirmed = await confirm(first, String(version), JSON.parse(original).digest);
  assert.equal(confirmed.status, 204);
  const stamp = confirmed.headers.get("x-cva-synced-at");
  assert.ok(Number.isFinite(Date.parse(stamp)));
  assert.equal(confirmed.headers.get("x-cva-sync-user"), profile.syncUserId);
  const after = await me(o, session);
  assert.equal(after.syncedAt, stamp);
  assert.equal(after.updated, profile.updated);
  assert.ok((await o.artifact("shadow.conf")).body === old.body);
  await privateStatus(first, session.id, "同步成功");
  const rotated = await keys(o, session, admin.password, "read");
  assert.ok(rotated.readToken !== first.readToken && rotated.writeToken === first.writeToken);
  for (const name of ["shadow.conf", ...statusFiles]) {
    assert.equal((await first.artifact(name, { headers: { "if-none-match": "*" } })).status, 404);
  }
  await privateStatus(rotated, session.id, "同步成功");
  assert.ok((await expectVersion(rotated, String(version))).body === original);
  const fresh = await rotated.artifact("shadow.conf", { headers: { "if-none-match": old.headers.get("etag") } });
  assert.equal(fresh.status, 200);
  assert.ok(fresh.body.includes(rotated.shadow) && !fresh.body.includes(first.readToken));
  const final = await keys(o, session, admin.password, "write");
  assert.ok(final.readToken === rotated.readToken && final.writeToken !== rotated.writeToken);
  await denied(first);
  await o.stop();
  await o.secrets({ bootstrap: false });
  await o.start();
  await denied(first);
  assert.deepEqual(await get(o, "session"), { authenticated: false, bootstrap: false });
  const again = await login(o, admin);
  const current = await me(o, again);
  assert.ok(!current.legacyRead && !current.legacyWrite);
  assert.equal(current.syncedAt, stamp);
  assert.equal(current.syncUserId, profile.syncUserId);
  await privateStatus(final, again.id, "同步成功");
  assert.ok((await expectVersion(final, String(version))).body === original);
  await json(api(o, "revoke", { version: String(version - 1n) }, again), 409);
  const revoke = () => api(o, "revoke", { version: String(version) }, again);
  const results = await Promise.all([revoke(), revoke()]);
  assert.deepEqual(results.map((x) => x.status).sort(), [200, 409]);
  const revoked = await me(o, again);
  assert.ok(revoked.revoked && revoked.count === 0);
  assert.equal(revoked.version, String(version + 1n));
  assert.equal((await final.put(original)).status, 409);
  const protectedOnly = await final.artifact("shadow.conf");
  assert.ok(protectedOnly.body.includes("DOMAIN-SUFFIX,chatgpt.com,PROXY") && protectedOnly.body.endsWith("FINAL,PROXY\n"));
  assert.ok(!protectedOnly.body.includes("legacy.example"));
  assert.equal((await final.put(signUint64JSON(version + 2n, [route("after.example")]))).status, 204);
  assert.equal((await me(o, again)).revoked, false);
});

test("HTTPS browser actions require same origin, a live session and its CSRF token", { timeout }, async (t) => {
  const o = await local(t, { https: true });
  await t.test("same-origin frontend assets are unmodified and never cached", async () => {
    for (const file of ["index.html", "app.css", "app.js", "subscription.js"]) {
      const res = await o.request(file === "index.html" ? "/" : "/" + file);
      assert.equal(res.status, 200);
      assert.match(res.headers.get("cache-control"), /no-store/);
      assert.equal(res.headers.get("referrer-policy"), "no-referrer");
      assert.equal(res.headers.get("cross-origin-resource-policy"), "same-origin");
      const policy = res.headers.get("content-security-policy");
      for (const directive of ["default-src 'none'", "connect-src 'self'", "script-src 'self'", "form-action 'none'"]) {
        assert.ok(policy.split("; ").includes(directive));
      }
      assert.equal(hash(res.body), hash(await readFile("src/web/" + file)));
    }
  });
  const admin = { username: "admin", password: " " + secret() + " " };
  const setup = { password: admin.password, bootstrapToken: o.bootstrapToken };
  await json(api(o, "me"), 401);
  await json(api(o, "bootstrap", setup, null, { "Content-Type": "text/plain" }), 415);
  await json(api(o, "bootstrap", setup, null, { origin: "https://unrelated.invalid" }), 403);
  await json(o.request("/api/bootstrap", { method: "POST", body: JSON.stringify(setup) }), 403);
  await json(api(o, "bootstrap", { ...setup, bootstrapToken: secret() }), 403);
  for (const password of ["short", " ".repeat(14), "x".repeat(129), "界".repeat(86)]) {
    await json(api(o, "bootstrap", { ...setup, password }), 400);
  }
  const session = await signedIn(o, await api(o, "bootstrap", setup, null, { "Content-Type": "application/json" }));
  assert.deepEqual(await get(o, "session", session), { authenticated: true, bootstrap: false });
  await json(api(o, "bootstrap", setup), 409);
  const profile = await me(o, session);
  assert.equal(profile.role, "admin");
  assert.ok(!profile.legacyRead && !profile.legacyWrite && profile.version === "0" && !profile.revoked);
  await json(api(o, "me", undefined, { cookie: session.cookie + "; " + session.cookie }), 401);
  await json(api(o, "me", undefined, session, { "Sec-Fetch-Site": "cross-site" }), 403);
  await json(api(o, "login", { ...admin, password: admin.password.trim() }), 401);
  const second = await login(o, admin);
  assert.ok(second.cookie !== session.cookie && second.csrf !== session.csrf);
  const settings = { uploadMinutes: 10080, pullMinutes: 43200 };
  await json(api(o, "settings", settings, { cookie: session.cookie }), 403);
  await json(api(o, "settings", settings, { ...session, csrf: second.csrf }), 403);
  await json(api(o, "settings", settings, session, { origin: "https://unrelated.invalid" }), 403);
  await json(api(o, "settings", settings, session, { "Sec-Fetch-Site": "cross-site" }), 403);
  for (const invalid of [{ uploadMinutes: 0 }, { uploadMinutes: 10081 }, { pullMinutes: 43201 }, { pullMinutes: 1.5 }, { pullMinutes: "1" }]) {
    await json(api(o, "settings", { ...settings, ...invalid }, session), 400);
  }
  assert.equal((await me(o, session)).uploadMinutes, profile.uploadMinutes);
  assert.deepEqual(await post(o, "settings", settings, session), { ok: true });
  assert.equal((await me(o, second)).pullMinutes, 43200);
  const signedOut = await api(o, "logout", {}, session);
  await json(signedOut);
  assert.ok(/Max-Age=0\b/i.test(signedOut.headers.get("set-cookie")));
  await json(api(o, "me", undefined, session), 401);
  assert.equal((await get(o, "session", session)).authenticated, false);
  const third = await login(o, admin);
  const replacement = secret();
  await json(api(o, "password", { password: secret(), newPassword: replacement }, third), 403);
  await json(api(o, "password", { password: admin.password, newPassword: replacement }, second));
  for (const expired of [second, third]) await json(api(o, "me", undefined, expired), 401);
  await json(api(o, "login", admin), 401);
  const renewed = await login(o, { ...admin, password: replacement });
  assert.equal((await me(o, renewed)).uploadMinutes, settings.uploadMinutes);
});

test("invitations isolate two members' publications and never grant administrator access", { timeout }, async (t) => {
  const o = await local(t);
  const adminPassword = secret();
  const admin = await bootstrap(o, adminPassword);
  const alice = identity("member_one"), bob = identity("member-two");
  const invite = ({ username }) => post(o, "invite", { username }, admin);
  const accept = (user, invitation) => ({ ...user, inviteToken: invitation.inviteToken });
  const list = async () => (await get(o, "users", admin)).users;
  assert.deepEqual(await list(), []);
  for (const username of ["admin", "A", "12name", "a".repeat(33)]) {
    await json(api(o, "invite", { username }, admin), 400);
  }
  const old = await invite(alice);
  const offer = await invite(alice);
  assert.ok(old.inviteToken && old.inviteToken !== offer.inviteToken);
  assert.ok(Math.abs(Date.parse(offer.expires) - Date.now() - 86_400_000) < 120_000);
  assert.deepEqual((await list()).map((m) => m.state), ["invited"]);
  await json(api(o, "accept", accept(alice, old)), 401);
  const bobOffer = await invite(bob);
  await json(api(o, "accept", accept(bob, offer)), 401);
  const a = await race(o, "accept", accept(alice, offer), 401);
  const b = await signedIn(o, await api(o, "accept", accept(bob, bobOffer)));
  await json(api(o, "invite", { username: alice.username }, admin), 409);
  assert.equal((await me(o, a)).role, "user");
  assert.ok(new Set([admin.id, a.id, b.id]).size === 3);
  await json(api(o, "users", undefined, a), 403);
  await json(api(o, "invite", { username: "new_user" }, a), 403);
  await json(api(o, "access", { id: b.id, disabled: true }, a), 403);
  await json(api(o, "access", { id: admin.id, disabled: true }, admin), 400);
  await json(api(o, "keys", { password: adminPassword, id: a.id }, admin), 400);
  await json(api(o, "keys", { password: bob.password }, a), 403);
  await post(o, "settings", { uploadMinutes: 1, pullMinutes: 17 }, a);
  const aliceClient = await keys(o, a, alice.password);
  const bobClient = await keys(o, b, bob.password);
  const adminClient = await keys(o, admin, adminPassword);
  assert.ok(aliceClient.example.includes("interval: 1020\n"));
  assert.equal((await me(o, b)).pullMinutes, 60);
  assert.equal(new Set([aliceClient, bobClient, adminClient].flatMap((client) => [client.readToken, client.writeToken])).size, 6);
  assert.equal(new Set([admin.id, a.id, b.id].map(syncId)).size, 3);
  for (const [client, session] of [[aliceClient, a], [bobClient, b], [adminClient, admin]]) {
    const missing = await expectVersion(client, "0");
    assert.equal(missing.headers.get("x-cva-sync-user"), syncId(session.id));
    assert.equal(missing.headers.get("x-cva-synced-at"), null);
    assert.equal((await me(o, session)).syncedAt, "");
    await privateStatus(client, session.id, "待首次同步");
    for (const file of statusFiles) {
      assert.equal((await client.request("/s/" + client.writeToken + "/" + file)).status, 404);
      assert.equal((await client.request("/s/" + syncId(session.id) + "/" + file)).status, 404);
    }
  }
  if (process.env.CVA_TEST_CORE) {
    const { exercisePublisher } = await import("./desktop.mjs");
    await t.test("Go publisher accepts a member's generated token pair", async () => {
      await exercisePublisher(aliceClient, availablePort, waitForExit);
      await expectVersion(bobClient, "0");
      await expectVersion(adminClient, "0");
    });
  }
  const first = signSnapshot(10, [route("a.example")]);
  const other = signSnapshot(10, [route("b.example", "PROXY")]);
  const writes = await Promise.all([aliceClient.put(first), bobClient.put(other)]);
  assert.deepEqual(writes.map((r) => r.status), [204, 204]);
  for (const [index, session] of [a, b].entries()) {
    const profile = await me(o, session);
    assert.equal(writes[index].headers.get("x-cva-sync-user"), syncId(session.id));
    assert.equal(writes[index].headers.get("x-cva-synced-at"), profile.syncedAt);
    assert.ok(Number.isFinite(Date.parse(profile.syncedAt)));
  }
  assert.deepEqual(await aliceClient.current(), first);
  assert.deepEqual(await bobClient.current(), other);
  await expectVersion(adminClient, "0");
  await privateStatus(adminClient, admin.id, "待首次同步");
  await privateStatus(aliceClient, a.id, "同步成功");
  await privateStatus(bobClient, b.id, "同步成功");
  const alicePublication = await me(o, a);
  const bobPublication = await me(o, b);
  assert.equal((await confirm(aliceClient, "10", other.digest)).status, 409);
  assert.equal((await confirm(adminClient, "10", first.digest)).status, 409);
  assert.equal((await me(o, a)).syncedAt, alicePublication.syncedAt);
  const accepted = await confirm(aliceClient, "10", first.digest);
  assert.equal(accepted.status, 204);
  assert.equal(accepted.headers.get("x-cva-sync-user"), syncId(a.id));
  const confirmed = await me(o, a);
  assert.equal(confirmed.syncedAt, accepted.headers.get("x-cva-synced-at"));
  assert.equal(confirmed.updated, alicePublication.updated);
  assert.equal((await me(o, b)).syncedAt, bobPublication.syncedAt);
  assert.equal((await me(o, admin)).syncedAt, "");
  for (const [client, own, otherName] of [[aliceClient, "a.example", "b.example"], [bobClient, "b.example", "a.example"]]) {
    const file = await client.artifact("shadow.conf");
    assert.ok(file.body.includes(client.shadow) && file.body.includes(own) && !file.body.includes(otherName));
    assert.ok(!file.body.includes(client.writeToken) && file.body.endsWith("FINAL,PROXY\n"));
    assert.equal((await client.put(first, { token: client.readToken })).status, 401);
    assert.equal((await client.request("/s/" + client.writeToken + "/shadow.conf")).status, 404);
  }
  const members = await list();
  assert.equal(members.length, 2);
  for (const item of members) {
    assert.deepEqual(Object.keys(item).sort(), ["created", "id", "state", "syncUserId", "username"]);
    assert.equal(item.syncUserId, syncId(item.id));
    assert.equal(item.state, "active");
    assert.ok(Number.isFinite(Date.parse(item.created)));
  }
  const replacement = await keys(o, a, alice.password, "both");
  await denied(aliceClient);
  await privateStatus(replacement, a.id, "同步成功");
  assert.deepEqual(await replacement.current(), first);
  const setDisabled = (disabled) => post(o, "access", { id: a.id, disabled }, admin);
  await setDisabled(true);
  assert.equal((await list()).find((u) => u.id === a.id).state, "disabled");
  await json(api(o, "me", undefined, a), 401);
  await json(api(o, "login", alice), 401);
  await denied(replacement);
  assert.deepEqual(await bobClient.current(), other);
  await setDisabled(false);
  await json(api(o, "me", undefined, a), 401);
  const live = await login(o, alice);
  assert.equal(live.id, a.id);
  assert.equal((await me(o, live)).syncedAt, confirmed.syncedAt);
  await privateStatus(replacement, a.id, "同步成功");
  assert.deepEqual(await replacement.current(), first);
  await post(o, "revoke", { version: "10" }, live);
  assert.deepEqual((await replacement.current()).rules, []);
  assert.ok((await replacement.artifact("sync.yaml")).body.includes("v11 · 仅保护规则"));
  assert.deepEqual(await bobClient.current(), other);
  await o.stop();
  await o.secrets({ bootstrap: false });
  await o.start();
  assert.equal((await login(o, bob)).id, b.id);
  assert.deepEqual(await bobClient.current(), other);
  assert.equal((await me(o, await login(o, alice))).revoked, true);
  assert.equal((await list()).length, 2);

  // Use a single, deliberately incorrect fixture value for the account lock.
  const wrong = { ...alice, password: secret() };
  for (let i = 0; i < 6; i++) await json(api(o, "login", wrong), 401);
  const locked = await api(o, "login", alice);
  await json(locked, 429);
  assert.ok(Number(locked.headers.get("retry-after")) > 0);
  assert.equal((await login(o, bob)).id, b.id);
});
