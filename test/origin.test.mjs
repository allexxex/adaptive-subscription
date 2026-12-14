import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { availablePort, hash, LocalOrigin, route, signSnapshot, signUint64JSON, waitForExit } from "./local-origin.mjs";

const MAX_BYTES = 8 * 1024 * 1024;
const OTHER_SCOPE = "02".repeat(32);
const STATUS_FILES = ["sync.yaml", "sync.txt"];
const USER = hash("cva-sync-user-v1:" + "0".repeat(32)).slice(0, 12).toUpperCase();
const writerGet = (o) => o.request("/v1/rules", { token: o.writeToken });

function confirm(o, data, options = {}) {
  return o.request("/v1/rules/confirm", {
    method: "POST", token: o.writeToken,
    body: typeof data === "string" ? data : JSON.stringify(data), ...options,
  });
}

function checkWriterHeaders(o, response, published = true) {
  assert.equal(response.headers.get("x-read-hash"), hash(o.readToken));
  assert.equal(response.headers.get("x-cva-sync-user"), USER);
  const at = response.headers.get("x-cva-synced-at");
  if (published) {
    assert.match(at, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,3})?Z$/);
    assert.ok(Number.isFinite(Date.parse(at)));
  } else assert.equal(at, null);
  return at;
}

function displayTime(stamp) {
  return new Date(Date.parse(stamp) + 8 * 3600_000).toISOString().slice(0, 19).replace("T", " ") + " UTC+8";
}

async function checkStatus(o, detail, previous = {}) {
  const label = "仅展示 · UID " + USER + " · " + detail;
  const credentials = Buffer.from("aes-128-gcm:display-only").toString("base64url");
  const uri = "ss://" + credentials + "@sync.invalid:1#" + encodeURIComponent(label);
  const expected = {
    "sync.yaml": "proxies:\n  - name: " + JSON.stringify(label) + "\n    type: reject\n",
    "sync.txt": Buffer.from(uri).toString("base64"),
  };
  const etags = {};
  for (const name of STATUS_FILES) {
    const options = previous[name] ? { headers: { "if-none-match": previous[name] } } : {};
    const res = await o.artifact(name, options);
    assert.equal(res.status, 200);
    assert.ok(res.body === expected[name], name + " must contain exactly one display-only node");
    assert.match(res.headers.get("cache-control"), /no-store/);
    assert.equal(res.headers.get("etag"), '"' + hash(res.body) + '"');
    etags[name] = res.headers.get("etag");
  }
  return etags;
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

  await t.test("read-only display nodes are available before any publication, with no fabricated timestamp", async () => {
    const missing = await writerGet(origin);
    assert.equal(missing.status, 404);
    checkWriterHeaders(origin, missing, false);
    const pending = await checkStatus(origin, "待首次同步");
    const request = { version: "1", digest: signSnapshot(1, []).digest };
    assert.equal((await confirm(origin, request)).status, 409);
    for (const token of [undefined, origin.readToken, "incorrect-token", USER]) {
      const res = await confirm(origin, request, { token });
      assert.equal(res.status, 401);
      for (const header of ["x-read-hash", "x-cva-sync-user", "x-cva-synced-at"]) assert.equal(res.headers.get(header), null);
    }
    for (const name of STATUS_FILES) {
      assert.equal((await origin.artifact(name, { method: "PUT", body: "{}" })).status, 405);
      assert.equal((await origin.request("/s/" + origin.writeToken + "/" + name)).status, 404);
      assert.equal((await origin.artifact(name, { headers: { "if-none-match": pending[name] } })).status, 304);
    }
    checkWriterHeaders(origin, await writerGet(origin), false);
  });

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
    const stamp = checkWriterHeaders(origin, published);
    await checkStatus(origin, "同步成功 " + displayTime(stamp) + " · v7 · 仅保护规则");
    assert.deepEqual(await origin.current(), empty);
    const retry = await origin.put(empty);
    assert.equal(retry.status, 204);
    assert.equal(checkWriterHeaders(origin, retry), stamp);
    const direct = await origin.artifact("direct.yaml");
    assert.equal(direct.status, 200);
    assert.match(direct.body, /payload:\s*\[\]/);
    const shadow = await origin.artifact("shadow.conf");
    assert.equal(shadow.status, 200);
    assert.ok(shadow.body.includes("FINAL,PROXY"), "An explicit empty snapshot retains the safe default");
  });

  let winner;
  await t.test("concurrent same-version PUTs use an atomic compare-and-swap", async () => {
    const candidates = Array.from({ length: 2 }, (_, i) => signSnapshot(8, [route(`candidate-${i}.example`)]));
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
    for (const chunked of [false, true]) {
      const oversized = await origin.put(" ".repeat(MAX_BYTES + 1), { chunked });
      assert.equal(oversized.status, 413);
      assert.equal(oversized.headers.get("x-read-hash"), hash(origin.readToken));
      assert.deepEqual(await origin.current(), winner);
    }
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
    for (const name of ["direct.yaml", "proxy.yaml", "shadow.conf", ...STATUS_FILES]) {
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

  let confirmedAt;
  await t.test("only an exact confirmation advances the clock, leaving snapshot bytes and rule ETags unchanged", async () => {
    const pair = { version: "9", digest: third.digest };
    const snapshot = await writerGet(origin);
    const initial = checkWriterHeaders(origin, snapshot);
    const etags = await checkStatus(origin, "同步成功 " + displayTime(initial) + " · v9");
    // Labels have one-second precision. Even an implementation truncating
    // UTC stamps to whole seconds must emit a new label after this boundary.
    await delay(Math.max(0, Date.parse(initial) + 1100 - Date.now()));
    for (const invalid of [
      "", "null", "[]", "{", {}, { version: "9" }, { ...pair, version: 9 },
      { ...pair, version: "9.0" }, { ...pair, version: "09" }, { ...pair, digest: "f".repeat(63) },
      { ...pair, digest: "F".repeat(64) }, { ...pair, syncedAt: "2099-01-01T00:00:00Z" },
      '{"version":"8",' + JSON.stringify(pair).slice(1),
      '{"digest":"' + winner.digest + '",' + JSON.stringify(pair).slice(1),
    ]) assert.equal((await confirm(origin, invalid)).status, 400);
    assert.equal((await confirm(origin, pair, { headers: { "content-type": "text/plain" } })).status, 415);
    assert.equal((await confirm(origin, JSON.stringify(pair).padEnd(1025))).status, 413);
    assert.equal((await origin.request("/v1/rules/confirm", { token: origin.writeToken })).status, 405);
    assert.equal((await confirm(origin, pair, { method: "PUT" })).status, 405);
    for (const mismatch of [{ ...pair, version: "8" }, { ...pair, version: "10" }, { ...pair, digest: winner.digest }]) {
      assert.equal((await confirm(origin, mismatch)).status, 409);
    }
    assert.equal((await origin.put(winner)).status, 409);
    assert.equal(checkWriterHeaders(origin, await origin.put(third)), initial);
    assert.equal(checkWriterHeaders(origin, await writerGet(origin)), initial);
    assert.deepEqual(await checkStatus(origin, "同步成功 " + displayTime(initial) + " · v9"), etags);

    const result = await confirm(origin, pair, { headers: { "content-type": "application/json; charset=utf-8" } });
    assert.equal(result.status, 204);
    assert.equal(result.body, "");
    confirmedAt = checkWriterHeaders(origin, result);
    assert.ok(Date.parse(confirmedAt) > Date.parse(initial));
    const read = await writerGet(origin);
    assert.equal(checkWriterHeaders(origin, read), confirmedAt);
    assert.equal(read.body, snapshot.body);
    assert.equal(read.headers.get("etag"), snapshot.headers.get("etag"));
    assert.equal(checkWriterHeaders(origin, await origin.put(third)), confirmedAt);
    await checkStatus(origin, "同步成功 " + displayTime(confirmedAt) + " · v9", etags);
    for (const [name, prior] of artifacts) {
      const current = await origin.artifact(name);
      if (STATUS_FILES.includes(name)) {
        assert.notEqual(current.headers.get("etag"), prior.etag);
        artifacts.set(name, { body: current.body, etag: current.headers.get("etag") });
      } else {
        assert.ok(current.body === prior.body);
        assert.equal(current.headers.get("etag"), prior.etag);
      }
    }
  });

  await t.test("a new Wrangler process restores the same persisted snapshots and artifacts", async () => {
    const previousPid = origin.child.pid;
    await origin.stop();
    await origin.start();
    assert.notEqual(origin.child.pid, previousPid, "Persistence must be tested across different processes");
    assert.deepEqual(await origin.current(), third);
    assert.equal(checkWriterHeaders(origin, await writerGet(origin)), confirmedAt);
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
    const prior = { version: String(third.version), digest: third.digest };
    const [publication, concurrent] = await Promise.all([origin.put(withdrawal), confirm(origin, prior)]);
    assert.equal(publication.status, 204);
    // The old confirmation may commit first, but cannot overwrite a newer publication.
    assert.ok([204, 409].includes(concurrent.status));
    assert.equal((await confirm(origin, prior)).status, 409);
    const stamp = checkWriterHeaders(origin, publication);
    assert.equal(checkWriterHeaders(origin, await writerGet(origin)), stamp);
    await checkStatus(origin, "同步成功 " + displayTime(stamp) + " · v10 · 仅保护规则");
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
    const digest = JSON.parse(final).digest;
    assert.equal((await confirm(origin, { version: String(maximum - 1n), digest })).status, 409);
    const confirmed = await confirm(origin, { version: String(maximum), digest });
    assert.equal(confirmed.status, 204);
    const stamp = checkWriterHeaders(origin, confirmed);
    await checkStatus(origin, "同步成功 " + displayTime(stamp) + " · v" + maximum);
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
