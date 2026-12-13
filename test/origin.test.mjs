import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { availablePort, hash, LocalOrigin, route, signSnapshot, signUint64JSON, waitForExit } from "./local-origin.mjs";

const MAX_BYTES = 8 * 1024 * 1024;
const OTHER_SCOPE = "02".repeat(32);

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
