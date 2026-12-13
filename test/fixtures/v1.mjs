// Frozen legacy schema fixture for migration tests; based on commit c63bfbb.
import { DurableObject } from 'cloudflare:workers'
import { canonical, MAX_SNAPSHOT_BYTES, render, sha256, validateSnapshot } from '../../src/protocol.mjs'

const ORIGIN_ID = 'adaptive-rules-v1'
const CHUNK_SIZE = 256 * 1024
const PRIVATE_SLOT = 'https://subscription.invalid/s/' + '_'.repeat(32) + '/shadow.conf'
const tokenFormat = /^[a-zA-Z0-9_-]{32,256}$/
const encoder = new TextEncoder()

function sameSecret(actual, expected) {
  if (actual.length !== expected.length || !tokenFormat.test(actual)) return false
  return crypto.subtle.timingSafeEqual(encoder.encode(actual), encoder.encode(expected))
}

function result(status, headers = {}) {
  return new Response(null, { status, headers })
}

async function readPayload(request) {
  if (!request.body) return ''
  const reader = request.body.getReader()
  const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
  let bytes = 0
  const parts = []
  while (true) {
    const { done, value } = await reader.read()
    if (done) break
    bytes += value.byteLength
    if (bytes > MAX_SNAPSHOT_BYTES) {
      await reader.cancel()
      return null
    }
    parts.push(decoder.decode(value, { stream: true }))
  }
  parts.push(decoder.decode())
  return parts.join('')
}

// Only this binding can reach the object. Both credentials stay outside
// request URLs forwarded to the object and outside its SQLite storage.
export class RuleOrigin extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env)
    this.sql = ctx.storage.sql
    this.sql.exec('CREATE TABLE IF NOT EXISTS head (id INTEGER PRIMARY KEY CHECK(id = 1), version TEXT NOT NULL, digest TEXT NOT NULL)')
    this.sql.exec('CREATE TABLE IF NOT EXISTS files (name TEXT NOT NULL, part INTEGER NOT NULL, content TEXT NOT NULL, PRIMARY KEY(name, part))')
  }

  async put(request) {
    let next
    let files
    try {
      const text = await readPayload(request)
      if (text === null) return result(413)
      next = await validateSnapshot(text)
      files = render(next, 'https://subscription.invalid', '_'.repeat(32))
      if (!files['shadow.conf'].includes(PRIVATE_SLOT)) return result(500)
      files.snapshot = canonical(next)
    } catch {
      return result(400)
    }

    // Validation can yield. Compare within the same synchronous SQL transaction
    // that changes every artifact. SQLite signed integers cannot store uint64.
    const status = this.ctx.storage.transactionSync(() => {
      const [old] = this.sql.exec('SELECT version,digest FROM head WHERE id=1').toArray()
      if (old) {
        const version = BigInt(old.version)
        if (next.version === version && next.digest === old.digest) return 204
        if (next.version <= version) return 409
      }
      this.sql.exec('DELETE FROM files')
      for (const [name, data] of Object.entries(files)) {
        // The renderer and canonical snapshot are ASCII. Split below the
        // SQLite per-row limit even at the maximum accepted payload size.
        for (let start = 0; start < data.length; start += CHUNK_SIZE) {
          this.sql.exec('INSERT INTO files VALUES (?, ?, ?)', name, start / CHUNK_SIZE, data.slice(start, start + CHUNK_SIZE))
        }
      }
      this.sql.exec('INSERT OR REPLACE INTO head VALUES (1, ?, ?)', next.version.toString(), next.digest)
      return 204
    })
    return result(status)
  }

  async fetch(request) {
    if (request.method === 'PUT') return this.put(request)
    const name = new URL(request.url).pathname.slice(1)
    const rows = this.sql.exec('SELECT content FROM files WHERE name=? ORDER BY part', name).toArray()
    if (!rows.length) return result(404)
    let data = rows.map(row => row.content).join('')
    if (name === 'shadow.conf') {
      // Insert the current credential at read time, including after rotation.
      data = data.replace(PRIVATE_SLOT, request.headers.get('X-Rule-Origin') + '/s/' + this.env.RULE_READ_TOKEN + '/shadow.conf')
    }
    const etag = '"' + await sha256(data) + '"'
    const headers = { ETag: etag }
    const conditional = request.headers.get('If-None-Match') || ''
    if (conditional.split(',').some(value => value.trim() === '*' || value.trim().replace(/^W\//, '') === etag)) {
      return result(304, headers)
    }
    const type = name === 'snapshot' ? 'application/json' : name === 'shadow.conf' ? 'text/plain' : 'application/yaml'
    headers['Content-Type'] = type + '; charset=utf-8'
    return new Response(request.method === 'HEAD' ? null : data, { headers })
  }
}

async function route(request, env, headers) {
  const { RULE_WRITE_TOKEN: write, RULE_READ_TOKEN: read } = env
  if (typeof write !== 'string' || typeof read !== 'string' || !tokenFormat.test(read) ||
    !tokenFormat.test(write) || sameSecret(read, write)) return result(503)
  const url = new URL(request.url)
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && ['127.0.0.1', '[::1]'].includes(url.hostname))) return result(400)
  const method = request.method
  let name
  if (url.pathname === '/v1/rules') {
    const auth = request.headers.get('Authorization') || ''
    if (!auth.startsWith('Bearer ') || !sameSecret(auth.slice(7), write)) return result(401)
    headers['X-Read-Hash'] = await sha256(read)
    if (method !== 'GET' && method !== 'PUT') return result(405, { Allow: 'GET, PUT' })
    if (method === 'PUT') {
      const encoding = request.headers.get('Content-Encoding')
      if (encoding && encoding !== 'identity') return result(415)
      if (Number(request.headers.get('Content-Length')) > MAX_SNAPSHOT_BYTES) return result(413)
    }
    name = 'snapshot'
  } else {
    const match = /^\/s\/([A-Za-z0-9_-]{32,256})\/(direct\.yaml|proxy\.yaml|shadow\.conf)$/.exec(url.pathname)
    if (!match || !sameSecret(match[1], read)) return result(404)
    if (method !== 'GET' && method !== 'HEAD') return result(405, { Allow: 'GET, HEAD' })
    name = match[2]
  }
  const object = env.RULE_ORIGIN.get(env.RULE_ORIGIN.idFromName(ORIGIN_ID))
  return object.fetch('https://internal.invalid/' + name, {
    method,
    headers: { 'X-Rule-Origin': url.origin, 'If-None-Match': request.headers.get('If-None-Match') || '' },
    body: method === 'PUT' ? request.body : undefined,
  })
}

export default {
  async fetch(request, env) {
    const headers = {
      'Cache-Control': 'private, no-store, no-cache, must-revalidate',
      'Referrer-Policy': 'no-referrer',
      'X-Content-Type-Options': 'nosniff',
      'X-Robots-Tag': 'noindex, nofollow',
    }
    let response
    try {
      response = await route(request, env, headers)
    } catch {
      // Fail closed. Do not log rule bodies, capabilities or upstream errors.
      response = result(503)
    }
    const out = new Response(response.body, response)
    for (const [key, value] of Object.entries(headers)) out.headers.set(key, value)
    return out
  },
}
