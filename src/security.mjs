import { createHash, createHmac, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto'
import { Buffer } from 'node:buffer'

export const ADMIN = '0'.repeat(32)
export const DAY = 86400000
export const SESSION_SECONDS = 12 * 3600
export const usernamePattern = /^[a-z][a-z0-9_-]{2,31}$/
const capability = /^[a-zA-Z0-9_-]{32,256}$/
const hexKey = /^[0-9a-f]{64}$/
export const random = () => randomBytes(32).toString('hex')
export const hash = value => createHash('sha256').update(value).digest('hex')
export function equal(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || !a || !b) return false
  const aa = Buffer.from(a)
  const bb = Buffer.from(b)
  return aa.length === bb.length && timingSafeEqual(aa, bb)
}
export function hasMaster(env) {
  const key = env.RULE_MASTER_KEY
  return typeof key === 'string' && hexKey.test(key) && key !== env.RULE_WRITE_TOKEN && key !== env.RULE_READ_TOKEN
}
export function bootstrapReady(env) {
  const t = env.RULE_BOOTSTRAP_TOKEN
  return hasMaster(env) && typeof t === 'string' && hexKey.test(t) &&
    t !== env.RULE_MASTER_KEY && t !== env.RULE_WRITE_TOKEN && t !== env.RULE_READ_TOKEN
}
export function legacyPair(env) {
  const { RULE_READ_TOKEN: r, RULE_WRITE_TOKEN: w } = env
  return typeof r === 'string' && typeof w === 'string' && r !== w && capability.test(r) && capability.test(w)
}
export function sign(env, purpose, value) {
  if (!hasMaster(env)) throw new Error('Missing master key')
  return createHmac('sha256', Buffer.from(env.RULE_MASTER_KEY, 'hex')).update(purpose + ':' + value).digest('hex')
}

// Validate routing prefixes before opening a new durable object. A caller
// still needs a live session or a valid account-specific read/write token.
export function memberId(env) {
  const nonce = random().slice(0, 20)
  return nonce + sign(env, 'account', nonce).slice(0, 12)
}
export function validId(env, id) {
  return id === ADMIN || (hasMaster(env) && typeof id === 'string' && /^[a-f0-9]{32}$/.test(id) &&
    equal(id.slice(20), sign(env, 'account', id.slice(0, 20)).slice(0, 12)))
}
export function tokenOwner(env, token, kind) {
  if (!capability.test(token)) return null
  if (legacyPair(env) && equal(token, kind === 'read' ? env.RULE_READ_TOKEN : env.RULE_WRITE_TOKEN)) return ADMIN
  const parts = /^([rw])_([0-9a-f]{32})_([0-9a-f]{64})$/.exec(token)
  return parts && parts[1] === kind[0] && validId(env, parts[2]) ? parts[2] : null
}
export function tokenFor(env, account, kind) {
  if (!account || account[kind] === 'legacy') {
    if (!legacyPair(env) || account && account.id !== ADMIN) return ''
    return kind === 'read' ? env.RULE_READ_TOKEN : env.RULE_WRITE_TOKEN
  }
  return kind[0] + '_' + account.id + '_' + sign(env, kind, account.id + ':' + account[kind])
}
export function sessionOf(request, env) {
  const name = cookieName(new URL(request.url).protocol === 'https:')
  const values = (request.headers.get('Cookie') || '').split(';').map(s => s.trim()).filter(s => s.startsWith(name + '='))
  if (values.length !== 1) return null
  const raw = values[0].slice(name.length + 1)
  const parts = /^([0-9a-f]{32})_([0-9a-f]{64})$/.exec(raw)
  return parts && validId(env, parts[1]) ? { id: parts[1], digest: hash(raw) } : null
}
function cookieName(secure) { return secure ? '__Host-adaptive' : 'adaptive_local' }
export function sessionCookie(origin, token = '') {
  const secure = origin.startsWith('https://')
  return cookieName(secure) + '=' + token + '; Path=/; HttpOnly; SameSite=Strict; Max-Age=' +
    (token ? SESSION_SECONDS : 0) + (secure ? '; Secure' : '')
}
export function validPassword(value) {
  if (typeof value !== 'string' || Buffer.byteLength(value) > 256 || !value.trim()) return false
  const n = [...value].length
  return n >= 14 && n <= 128 && !/[\ud800-\udfff]/u.test(value)
}

// Run inside the serialized per-account object after throttling. Synchronous
// scrypt means account changes cannot interleave between the KDF and commit.
export function passwordRecord(password, salt = random()) {
  const digest = scryptSync(password, Buffer.from(salt, 'hex'), 32, {
    N: 16384, r: 8, p: 5, maxmem: 32 * 1024 * 1024,
  })
  return { salt, digest: digest.toString('hex') }
}
export function passwordMatches(password, verifier) {
  return validPassword(password) && equal(passwordRecord(password, verifier.salt).digest, verifier.digest)
}
export function accountObject(env, id) {
  const name = id === ADMIN ? 'adaptive-rules-v1' : 'adaptive-account-' + id
  return env.RULE_ORIGIN.get(env.RULE_ORIGIN.idFromName(name))
}
export function directory(env) {
  return env.ACCOUNT_DIRECTORY.get(env.ACCOUNT_DIRECTORY.idFromName('directory-v1'))
}
export function error(status, message, headers = {}) {
  return Response.json({ error: message }, { status, headers })
}
export function limited(seconds) {
  return error(429, '尝试次数过多，请稍后重试', { 'Retry-After': String(Math.max(1, Math.ceil(seconds))) })
}
export function fields(obj, ...names) {
  return obj && typeof obj === 'object' && !Array.isArray(obj) &&
    Object.keys(obj).length === names.length && names.every(name => Object.hasOwn(obj, name))
}
export function badInput() { return error(400, '请核对输入内容') }
export function unauthorized() { return error(401, '请重新登录') }
export function unavailable() { return error(503, '服务暂不可用，请检查站点配置') }
export function forbidden() { return error(403, '操作未获授权，请刷新页面后重试') }
export function ok() { return Response.json({ ok: true }) }
export async function bodyText(request, max) {
  if (!request.body) return ''
  const reader = request.body.getReader()
  const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
  let bytes = 0
  const parts = []
  while (true) {
    const { done, value } = await reader.read()
    if (done) break
    bytes += value.byteLength
    if (bytes > max) {
      await reader.cancel()
      return null
    }
    parts.push(decoder.decode(value, { stream: true }))
  }
  parts.push(decoder.decode())
  return parts.join('')
}
