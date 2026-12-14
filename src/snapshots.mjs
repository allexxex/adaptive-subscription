import { canonical, MAX_SNAPSHOT_BYTES, parseConfirmation, render, validateSnapshot } from './protocol.mjs'
import { ADMIN, bodyText, equal, hash, tokenFor, unavailable } from './security.mjs'
import { renderSync, syncUserId } from './sync.mjs'

const CHUNK = 256 * 1024
const MAX_CONFIRM_BYTES = 1024
const SLOT = 'https://subscription.invalid/s/' + '_'.repeat(32) + '/shadow.conf'
const MAX_VERSION = 18446744073709551615n

function result(status, headers = {}) {
  return new Response(null, { status, headers })
}

export class Snapshots {
  constructor(owner) {
    this.owner = owner
    this.sql = owner.sql
    this.env = owner.env
    this.sql.exec('CREATE TABLE IF NOT EXISTS head (id INTEGER PRIMARY KEY CHECK(id=1), version TEXT NOT NULL, digest TEXT NOT NULL)')
    this.sql.exec('CREATE TABLE IF NOT EXISTS files (name TEXT NOT NULL, part INTEGER NOT NULL, content TEXT NOT NULL, PRIMARY KEY(name, part))')
    this.sql.exec('CREATE TABLE IF NOT EXISTS publication (id INTEGER PRIMARY KEY CHECK(id=1), scope TEXT, count INTEGER, updated TEXT)')
    // Keep v1/v2 tables and signed files untouched. A confirmation only
    // describes the exact head for which the publisher sent its proof.
    this.sql.exec('CREATE TABLE IF NOT EXISTS confirmation (id INTEGER PRIMARY KEY CHECK(id=1), version TEXT NOT NULL, digest TEXT NOT NULL, synced_at TEXT NOT NULL)')
  }

  head() {
    return this.sql.exec('SELECT version,digest FROM head WHERE id=1').toArray()[0]
  }

  syncedAt() {
    // v0.2 already recorded a trusted publication time. The original v1
    // store lacks this value, so it stays unknown until a real sync.
    const [row] = this.sql.exec("SELECT COALESCE(c.synced_at,p.updated,'') AS stamp FROM head h " +
      'LEFT JOIN publication p ON p.id=h.id LEFT JOIN confirmation c ON c.id=h.id ' +
      'AND c.version=h.version AND c.digest=h.digest WHERE h.id=1').toArray()
    return row?.stamp || ''
  }

  syncHeaders(id, headers) {
    const time = this.syncedAt()
    headers['X-CVA-Sync-User'] = syncUserId(id)
    if (time) headers['X-CVA-Synced-At'] = time
    return headers
  }

  file(name) {
    const rows = this.sql.exec('SELECT content FROM files WHERE name=? ORDER BY part', name).toArray()
    return rows.length ? rows.map(row => row.content).join('') : null
  }

  status() {
    const head = this.head()
    if (!head) return { version: '0', count: 0, scope: '', updated: '', syncedAt: '', revoked: false }
    let [row] = this.sql.exec('SELECT scope,count,updated FROM publication WHERE id=1').toArray()
    if (!row) {
      // v1 has no publication metadata. It stores canonical JSON, so derive
      // only count and scope once. Keep the exact original bytes and version.
      const { scope, count, digest } = JSON.parse(this.file('snapshot'))
      if (head.digest !== digest || !Number.isInteger(count)) throw new Error('Invalid legacy snapshot')
      this.sql.exec('INSERT INTO publication VALUES(1,?,?,?)', scope, count, '')
      row = { scope, count, updated: '' }
    }
    return { ...row, version: head.version, syncedAt: this.syncedAt(), revoked: row.count === 0 }
  }

  // The caller holds the account transaction including authorization checks.
  commit(next, files) {
    const old = this.head()
    if (old) {
      const version = BigInt(old.version)
      if (next.version === version && next.digest === old.digest) return 204
      if (next.version <= version) return 409
    }
    this.sql.exec('DELETE FROM files')
    for (const [name, data] of Object.entries(files)) {
      for (let i = 0; i < data.length; i += CHUNK) {
        this.sql.exec('INSERT INTO files VALUES (?,?,?)', name, i / CHUNK, data.slice(i, i + CHUNK))
      }
    }
    this.sql.exec('INSERT OR REPLACE INTO head VALUES (1,?,?)', next.version.toString(), next.digest)
    this.sql.exec('INSERT OR REPLACE INTO publication VALUES(1,?,?,?)', next.scope, next.count, new Date().toISOString())
    return 204
  }

  prepare(snapshot) {
    const files = render(snapshot, 'https://subscription.invalid', '_'.repeat(32))
    if (!files['shadow.conf'].includes(SLOT)) throw new Error('Invalid template')
    files.snapshot = canonical(snapshot)
    return files
  }

  confirm({ version, digest }) {
    const head = this.head()
    if (!head || head.version !== version || !equal(head.digest, digest)) return 409
    this.sql.exec('INSERT OR REPLACE INTO confirmation VALUES(1,?,?,?)', version, digest, new Date().toISOString())
    return 204
  }

  revoke(expected) {
    const current = this.status()
    if (expected !== current.version || !current.scope || BigInt(expected) >= MAX_VERSION) return false
    const next = { scope: current.scope, version: BigInt(expected) + 1n, rules: [], count: 0, digest: '' }
    next.digest = hash(canonical(next))
    return this.commit(next, this.prepare(next)) === 204
  }

  authorize(id, kind, proof) {
    const account = this.owner.account()
    if (account ? account.id !== id || account.state !== 'active' : id !== ADMIN) return null
    const key = tokenFor(this.env, account, kind)
    if (!key || !equal(hash(key), proof)) return null
    return { read: tokenFor(this.env, account, 'read'), epoch: account?.epoch || 0 }
  }

  async serve(request, id, name, proof, origin) {
    const confirming = name === 'confirm'
    const writer = name === 'snapshot' || confirming
    const kind = writer ? 'write' : 'read'
    const auth = this.authorize(id, kind, proof)
    const deny = () => result(writer ? 401 : 404)
    if (!auth) return deny()
    const headers = writer ? { 'X-Read-Hash': hash(auth.read) } : {}
    if (!auth.read) return unavailable()
    if (confirming && request.method !== 'POST') return result(405, { ...headers, Allow: 'POST' })
    if (confirming || (writer && request.method === 'PUT')) {
      const encoding = request.headers.get('Content-Encoding')
      if (encoding && encoding !== 'identity') return result(415, headers)
      if (confirming && request.headers.get('Content-Type')?.split(';')[0].trim().toLowerCase() !== 'application/json') {
        return result(415, headers)
      }
      const maxBytes = confirming ? MAX_CONFIRM_BYTES : MAX_SNAPSHOT_BYTES
      const declared = Number(request.headers.get('Content-Length'))
      if (declared > maxBytes) {
        // An early response can reset the Worker → object stream and hide
        // the 413 from the uploader. For small overruns, drain without
        // buffering. Never drain an arbitrarily large request.
        const limit = maxBytes + CHUNK
        if (declared <= limit && request.body) {
          let consumed = 0
          try {
            for await (const chunk of request.body) {
              consumed += chunk.byteLength
              if (consumed > limit) break
            }
          } catch { /* The request is oversized even if the upload stopped. */ }
        }
        return result(413, headers)
      }
      let next, files
      try {
        const text = await bodyText(request, maxBytes)
        if (text === null) return result(413, headers)
        if (confirming) next = parseConfirmation(text)
        else {
          next = await validateSnapshot(text)
          files = this.prepare(next)
        }
      } catch {
        return result(400, headers)
      }
      try {
        // Network reads and digest checks can yield. Recheck both generation
        // and account state as part of the same transaction as version CAS.
        return this.owner.transaction(() => {
          const latest = this.authorize(id, kind, proof)
          if (!latest) return deny()
          if (auth.epoch !== latest.epoch || !equal(auth.read, latest.read)) return result(409, { 'X-Read-Hash': hash(latest.read) })
          const status = confirming ? this.confirm(next) : this.commit(next, files)
          return result(status, status === 204 ? this.syncHeaders(id, headers) : headers)
        })
      } catch {
        return result(503, headers)
      }
    }
    if (request.method !== 'GET' && (writer || request.method !== 'HEAD')) {
      return result(405, { ...headers, Allow: writer ? 'GET, PUT' : 'GET, HEAD' })
    }
    // Synchronous read and ETag calculation after authorization prevent a
    // stale conditional request from confirming data after key rotation.
    if (writer) this.syncHeaders(id, headers)
    const display = name === 'sync.yaml' || name === 'sync.txt'
    let data = display ? renderSync(name, id, this.status()) : this.file(name)
    if (data === null) return result(404, headers)
    if (name === 'shadow.conf') data = data.replace(SLOT, origin + '/s/' + auth.read + '/shadow.conf')
    const etag = '"' + hash(data) + '"'
    headers.ETag = etag
    const conditional = request.headers.get('If-None-Match') || ''
    if (conditional.split(',').some(v => v.trim() === '*' || v.trim().replace(/^W\//, '') === etag)) {
      return result(304, headers)
    }
    const type = writer ? 'application/json' : (name === 'shadow.conf' || name === 'sync.txt') ? 'text/plain' : 'application/yaml'
    headers['Content-Type'] = type + '; charset=utf-8'
    return new Response(request.method === 'HEAD' ? null : data, { headers })
  }
}
