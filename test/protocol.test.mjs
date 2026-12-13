import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { canonical, MAX_RULES, MAX_SNAPSHOT_BYTES, render, sha256, validateSnapshot } from '../src/protocol.mjs'

const directory = path.dirname(fileURLToPath(import.meta.url))
const { stdout } = await promisify(execFile)(process.env.CVA_GO || 'go', [
  '-C', path.resolve(directory, '../../core'), 'run', path.join(directory, 'golden.go'),
], { timeout: 120000, maxBuffer: 32 * 1024 * 1024, windowsHide: true,
  env: { ...process.env, GOMAXPROCS: '2', GOMEMLIMIT: '512MiB', GOPROXY: 'off', GOSUMDB: 'off' } })
const golden = JSON.parse(stdout)
const fixture = golden.fixtures.find(item => item.name === 'mixed')
const scope = 'a'.repeat(64)
const basicRule = { host: 'example.test', port: 443, path: 'DIRECT' }

async function signed(rules = [basicRule], version = 1n) {
  const snapshot = { scope, version, rules, count: rules.length, digest: '' }
  snapshot.digest = await sha256(canonical(snapshot))
  return canonical(snapshot)
}
async function rejects(text, expression = /Invalid snapshot/) {
  await assert.rejects(validateSnapshot(text), expression)
}

test('SHA-256 uses the standard known vector', async () => {
  assert.equal(await sha256('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
})

test('snapshots and all three artifacts exactly match the real Go site', async t => {
  for (const item of golden.fixtures) {
    await t.test(item.name, async () => {
      const started = performance.now()
      const snapshot = await validateSnapshot(item.text)
      assert.equal(typeof snapshot.version, 'bigint')
      assert.equal(canonical(snapshot), item.text)
      assert.deepEqual(Object.keys(snapshot), ['scope', 'version', 'rules', 'count', 'digest'])
      for (const rule of snapshot.rules) assert.deepEqual(Object.keys(rule), ['host', 'port', 'path'])
      const files = render(snapshot, item.base, item.readToken)
      assert.deepEqual(Object.keys(files).sort(), ['direct.yaml', 'proxy.yaml', 'shadow.conf'])
      for (const name of Object.keys(files)) {
        assert.equal(await sha256(files[name]), item.hashes[name], name + ' differs from Go output')
        if (item.files?.[name]) assert.equal(files[name], item.files[name])
      }
      if (item.name === 'maximum-rules') {
        assert.equal(snapshot.count, MAX_RULES)
        t.diagnostic(`20,000-rule local validation/render/hash wall time: ${(performance.now() - started).toFixed(1)} ms; not a Workers CPU measurement`)
      }
    })
  }
})

test('uint64 versions never round through JavaScript Number', async () => {
  const largest = await validateSnapshot(golden.fixtures.find(item => item.name === 'uint64').text)
  assert.equal(largest.version, 18446744073709551615n)
  const unsafe = await validateSnapshot(golden.fixtures.find(item => item.name === 'unsafe-number').text)
  assert.equal(unsafe.version, 9007199254740993n)
  await rejects(canonical(unsafe).replace('9007199254740993', '18446744073709551616'))
  assert.throws(() => canonical({ ...unsafe, version: Number(unsafe.version) }))
})

test('reordered fields, JSON whitespace and escaped field names restore Go order', async () => {
  const snapshot = await validateSnapshot(fixture.text)
  const text = '{\n"digest":' + JSON.stringify(snapshot.digest) + ',"count":' + snapshot.count +
    ',"rules":' + JSON.stringify(snapshot.rules.map(rule => ({ path: rule.path, port: rule.port, host: rule.host }))) +
    ',"ver\\u0073ion":' + snapshot.version + ',"sco\\u0070e":' + JSON.stringify(snapshot.scope) + '\n}'
  const restored = await validateSnapshot(text)
  assert.equal(canonical(restored), fixture.text)
  const zero = await signed([])
  assert.equal(canonical(await validateSnapshot(zero.replace('"count":0', '"count":-0'))), zero)
})

test('duplicate JSON keys are rejected even when values are identical or escaped', async () => {
  const valid = await signed()
  for (const text of [
    valid.replace('{', '{"scope":' + JSON.stringify(scope) + ','),
    valid.replace('{', '{"sco\\u0070e":' + JSON.stringify(scope) + ','),
    valid.replace('"version":1', '"version":1,"version":1'),
    valid.replace('"host":"example.test"', '"host":"example.test","host":"example.test"'),
    valid.replace('"port":443', '"p\\u006frt":443,"port":443'),
    valid.replace('"rules":[', '"rules":[],"rules":['),
  ]) await rejects(text)
})

test('only the exact Go field whitelist and integer spellings are accepted', async () => {
  const valid = await signed()
  for (const text of [
    valid.replace('"version":1', '"version":1.0'),
    valid.replace('"version":1', '"version":1e0'),
    valid.replace('"port":443', '"port":4.43e2'),
    valid.replace('"port":443', '"port":443.0'),
    valid.replace('"count":1', '"count":1e0'),
    valid.replace('"version":1', '"version":"1"'),
    valid.replace('"rules":[', '"extra":false,"rules":['),
    valid.replace('"scope":', '"Scope":'),
    valid.replace('"host":', '"Host":'),
    valid.replace('"host":"example.test"', '"host":"example.test","password":"private-value"'),
    valid.replace('"rules":[', '"__proto__":{},"rules":['),
    valid.replace('"rules":[{"host":"example.test","port":443,"path":"DIRECT"}]', '"rules":null'),
    valid.replace('"port":443', '"port":null'),
    valid.replace('"count":1', '"count":0'),
    valid + '{}', '[{}]', 'null', '{', '', '\ufeff' + valid,
  ]) await rejects(text)
  assert.equal(Object.prototype.polluted, undefined)
})

test('Go domain validation corpus agrees, including IDNA and IPv4 corner cases', async t => {
  for (const item of golden.hosts) {
    await t.test(item.host, async () => {
      const text = await signed([{ host: item.host, port: 443, path: 'DIRECT' }])
      if (item.accepted) await validateSnapshot(text)
      else await rejects(text)
    })
  }
})

test('protection, sorting, exact ports and limits fail closed', async () => {
  for (const suffix of golden.protected) {
    await rejects(await signed([{ host: suffix, port: 443, path: 'DIRECT' }]))
    await rejects(await signed([{ host: 'sub.' + suffix, port: 443, path: 'DIRECT' }]))
    await validateSnapshot(await signed([{ host: suffix, port: 443, path: 'PROXY' }]))
  }
  await validateSnapshot(await signed([{ host: 'notchatgpt.com', port: 65535, path: 'DIRECT' }]))
  await validateSnapshot(await signed([{ ...basicRule, port: 1 }]))
  for (const port of [0, 65536, -1, 1.5]) await rejects(await signed([{ ...basicRule, port }]))
  await rejects(await signed([{ ...basicRule, path: 'node-password' }]))
  await rejects(await signed([basicRule, basicRule]))
  await rejects(await signed([{ ...basicRule, port: 444 }, basicRule]))
  await rejects(await signed([{ ...basicRule, host: 'z.example.test' }, basicRule]))
  await rejects(await signed(Array.from({ length: MAX_RULES + 1 }, (_, index) => ({ ...basicRule, host: `h${String(index).padStart(5, '0')}.test` }))))
  await rejects(' '.repeat(MAX_SNAPSHOT_BYTES + 1))
  await rejects((await signed()).replace('"digest":"', '"digest":"0'))
  const secret = 'private-value,secret'
  await assert.rejects(validateSnapshot(await signed([{ ...basicRule, host: secret }])), error => !error.message.includes(secret))
})

test('rendering never emits nodes, unsafe origins or fabricated empty-domain rules', async () => {
  const snapshot = await validateSnapshot(await signed([]))
  const files = render(snapshot, 'https://bridge.example.test', 'r'.repeat(32))
  assert.equal(files['direct.yaml'], 'payload: []\n')
  assert(!files['proxy.yaml'].includes('example.test'))
  const shadow = files['shadow.conf']
  assert.deepEqual(shadow.match(/^\[.*\]$/gm), ['[General]', '[Rule]'])
  assert(shadow.endsWith('FINAL,PROXY\n'))
  assert(!shadow.includes(snapshot.scope) && !shadow.includes(snapshot.digest))
  for (const base of ['file:///tmp/test', 'http://remote.example.test', 'https://u:p@example.test',
    'https://example.test/path?query=1', 'https://example.test/path?', 'https://example.test/#x',
    'https://example.test/a/../b', 'https://example.test/%2e%2e/a', 'https://example.test/%0d%0ainjected']) {
    assert.throws(() => render(snapshot, base, 'r'.repeat(32)), /Invalid subscription origin/)
  }
  for (const token of ['', 'short', 'r'.repeat(257), 'r'.repeat(31) + '\n']) assert.throws(() => render(snapshot, 'https://bridge.example.test', token))
})
