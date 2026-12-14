import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { parseConfirmation } from '../src/protocol.mjs'
import { ADMIN, hash, tokenFor } from '../src/security.mjs'
import { Snapshots } from '../src/snapshots.mjs'
import { renderSync, syncLabel, syncUserId } from '../src/sync.mjs'
import { route, signSnapshot } from './local-origin.mjs'

const origin = 'https://rules.example'
const start = Date.parse('2026-12-31T15:59:59.245Z')
const first = signSnapshot(3, [route('sample.example')])
const confirmation = JSON.stringify({ version: '3', digest: first.digest })

test('display label has a stable, domain-separated ID, Beijing date rollover and fixed dummy endpoint', () => {
  const id = '0'.repeat(32)
  assert.equal(syncUserId(id), '8C24B4E561F7')
  const status = { version: '18446744073709551615', syncedAt: '2026-12-31T16:00:01.999Z', count: 0 }
  const expected = '仅展示 · UID 8C24B4E561F7 · 同步成功 2027-01-01 00:00:01 UTC+8 · v18446744073709551615 · 仅保护规则'
  assert.equal(syncLabel(id, status), expected)
  assert.equal(renderSync('sync.yaml', id, status), 'proxies:\n  - name: "' + expected + '"\n    type: reject\n')
  const uri = Buffer.from(renderSync('sync.txt', id, status), 'base64').toString()
  const ss = new URL(uri)
  assert.equal(ss.protocol, 'ss:')
  assert.equal(ss.host, 'sync.invalid:1')
  assert.equal(Buffer.from(ss.username, 'base64url').toString(), 'aes-128-gcm:display-only')
  assert.equal(decodeURIComponent(ss.hash.slice(1)), expected)
  assert.equal(ss.search, '')
  assert.equal(ss.pathname, '')
  assert.equal(syncLabel(id, { version: '0', count: 0 }), '仅展示 · UID 8C24B4E561F7 · 待首次同步')
  assert.match(syncLabel(id, { ...status, syncedAt: '' }), /同步时间未知/)
})

test('confirm accepts exactly version and digest with lossless unsigned decimal strings', () => {
  const digest = 'a'.repeat(64)
  const version = '18446744073709551615'
  assert.deepEqual(parseConfirmation('  ' + JSON.stringify({ digest, version }, null, 2)), { digest, version })
  const body = JSON.stringify({ digest, version })
  for (const duplicate of ['"digest":"x"', '"dige\\u0073t":"x"', '"version":"1"', '"v\\u0065rsion":"1"']) {
    assert.throws(() => parseConfirmation('{' + duplicate + ',' + body.slice(1)))
  }
  for (const invalid of [0, 3, null, '01', '0', '1.0', '1e3', '-1', '18446744073709551616']) {
    assert.throws(() => parseConfirmation(JSON.stringify({ version: invalid, digest })))
  }
})

// Pause a confirmation after authentication at the actual streamed body read.
// No scheduling sleeps, runner timing or network races are used here.
function accountFixture(t) {
  const db = new DatabaseSync(':memory:')
  t.after(() => db.close())
  t.mock.timers.enable({ apis: ['Date'], now: start })
  const env = { RULE_MASTER_KEY: '11'.repeat(32) }
  const account = { id: ADMIN, state: 'active', epoch: 1, write: '22'.repeat(32), read: '33'.repeat(32) }
  const owner = {
    env, account: () => ({ ...account }),
    sql: {
      exec(query, ...args) {
        const rows = db.prepare(query).all(...args)
        return { toArray: () => rows }
      },
    },
    transaction(fn) {
      db.exec('BEGIN IMMEDIATE')
      try {
        const value = fn()
        db.exec('COMMIT')
        return value
      } catch (error) {
        db.exec('ROLLBACK')
        throw error
      }
    },
  }
  const store = new Snapshots(owner)
  const proof = hash(tokenFor(env, account, 'write'))
  const put = snapshot => store.serve(new Request(origin + '/v1/rules', {
    method: 'PUT', body: JSON.stringify(snapshot),
  }), ADMIN, 'snapshot', proof, origin)
  function pause() {
    let controller
    const body = new ReadableStream({ start(stream) { controller = stream } })
    const pending = store.serve(new Request(origin + '/v1/rules/confirm', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body, duplex: 'half',
    }), ADMIN, 'confirm', proof, origin)
    return () => {
      controller.enqueue(new TextEncoder().encode(confirmation))
      controller.close()
      return pending
    }
  }
  return { account, store, put, pause, owner, db }
}

for (const [operation, change, status] of [
  ['write rotation', a => { a.write = '44'.repeat(32); a.epoch++ }, 401],
  ['read rotation', a => { a.read = '55'.repeat(32); a.epoch++ }, 409],
  ['disable', a => { a.state = 'disabled'; a.epoch++ }, 401],
  ['disable and restore', a => { a.state = 'disabled'; a.epoch++; a.state = 'active'; a.epoch++ }, 409],
  ['password change', a => { a.epoch++ }, 409],
]) {
  test('confirmation cannot cross ' + operation, async t => {
    const { account, store, put, pause, owner } = accountFixture(t)
    assert.equal((await put(first)).status, 204)
    const before = store.status()
    const finish = pause()
    t.mock.timers.tick(2000)
    change(account)
    const result = await finish()
    assert.equal(result.status, status)
    assert.equal(result.headers.get('x-read-hash'), status === 401 ? null : hash(tokenFor(owner.env, account, 'read')))
    assert.deepEqual(store.status(), before)
  })
}

test('confirmation never overwrites a newer publication, and old confirmation state cannot follow a new version', async t => {
  const { store, put, pause, owner, db } = accountFixture(t)
  assert.equal((await put(first)).status, 204)
  const initial = store.status()
  assert.equal(initial.updated, new Date(start).toISOString())
  assert.equal(initial.syncedAt, initial.updated)
  const bytes = store.file('snapshot')
  const finish = pause()
  t.mock.timers.tick(1200)
  assert.equal((await pause()()).status, 204)
  const confirmed = store.status()
  assert.equal(confirmed.updated, initial.updated)
  assert.equal(confirmed.syncedAt, new Date(start + 1200).toISOString())
  t.mock.timers.tick(1500)
  assert.equal((await put(first)).headers.get('x-cva-synced-at'), confirmed.syncedAt)
  assert.equal(store.file('snapshot'), bytes)
  assert.deepEqual(new Snapshots(owner).status(), confirmed)
  assert.equal((await put(signSnapshot(4, []))).status, 204)
  const newer = store.status()
  assert.equal(newer.syncedAt, new Date(start + 2700).toISOString())
  t.mock.timers.tick(3000)
  assert.equal((await finish()).status, 409)
  assert.deepEqual(store.status(), newer)
  // Simulate reopening v0.2 data which only recorded publication.updated.
  db.exec('DROP TABLE confirmation')
  assert.deepEqual(new Snapshots(owner).status(), newer)
})
