import { DurableObject } from 'cloudflare:workers'
import {
  ADMIN, DAY, SESSION_SECONDS, accountObject, badInput, bootstrapReady, directory, equal, error, fields,
  forbidden, hash, legacyPair, limited, ok, passwordMatches, passwordRecord, random, sessionCookie, sign,
  tokenFor, unauthorized, unavailable, usernamePattern, validId, validPassword,
} from './security.mjs'
import { Snapshots } from './snapshots.mjs'
import { syncUserId } from './sync.mjs'
import { feedAction, serveFeed } from './feeds.mjs'

const SESSION_LIMIT = 8
const RECENT_AUTH_MS = 30 * 60 * 1000
const MAX_ERRORS = 6
const LOCK_MS = 10 * 60 * 1000
const rejected = () => error(401, '账号或验证信息不正确')
const passwordError = () => error(403, '当前密码不正确')
const reauthRequired = () => Response.json({ error: '请再次验证当前密码', code: 'REAUTH_REQUIRED' }, { status: 403 })
const minuteRange = (n, limit) => Number.isInteger(n) && n > 0 && n <= limit

function keyResponse(env, a, origin) {
  const readToken = tokenFor(env, a, 'read')
  const writeToken = tokenFor(env, a, 'write')
  if (!readToken || !writeToken) return unavailable()
  const root = origin + '/s/' + readToken + '/'
  const direct = root + 'direct.yaml'
  const proxy = root + 'proxy.yaml'
  const shadow = root + 'shadow.conf'
  const sync = root + 'sync.yaml'
  const syncShadow = root + 'sync.txt'
  const example = [
    '# 合并到同名配置项，将「手选代理组」替换为已有出口，手动规则放前面。',
    '# 现有组须显式指定机场来源。不要用 include-all 或 include-all-providers 纳入展示节点。',
    'proxy-providers:', '  cva-sync-status:', '    type: http', '    url: ' + JSON.stringify(sync),
    '    interval: ' + a.pull * 60, '    proxy: DIRECT', '    health-check:', '      enable: false',
    'proxy-groups:', '  - name: 同步状态（仅展示）', '    type: select', '    use: [cva-sync-status]',
    'rule-providers:',
  ]
  for (const [key, url] of [['proxy', proxy], ['direct', direct]]) {
    example.push('  cva-subbridge-' + key + ':', '    type: http', '    behavior: classical', '    format: yaml',
      '    url: ' + JSON.stringify(url), '    interval: ' + a.pull * 60)
    if (origin.startsWith('http://')) example.push('    proxy: DIRECT')
  }
  example.push('rules:', '  - RULE-SET,cva-subbridge-proxy,手选代理组,no-resolve',
    '  - RULE-SET,cva-subbridge-direct,DIRECT,no-resolve', '  - MATCH,手选代理组', '')
  return Response.json({ readToken, writeToken, direct, proxy, shadow, sync, syncShadow, example: example.join('\n') })
}

export class RuleOrigin extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env)
    this.sql = ctx.storage.sql
    this.sql.exec('CREATE TABLE IF NOT EXISTS profile (id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL)')
    this.sql.exec('CREATE TABLE IF NOT EXISTS sessions (digest TEXT PRIMARY KEY, expires INTEGER NOT NULL)')
    // A separate table keeps old sessions valid across upgrades, without
    // granting access to secrets until that session proves its password.
    this.sql.exec('CREATE TABLE IF NOT EXISTS recent_auth (digest TEXT PRIMARY KEY, expires INTEGER NOT NULL)')
    this.snapshots = new Snapshots(this)
  }

  transaction(fn) { return this.ctx.storage.transactionSync(fn) }

  account() {
    const [row] = this.sql.exec('SELECT body FROM profile WHERE id=1').toArray()
    if (!row) return null
    const data = JSON.parse(row.body)
    if (!equal(sign(this.env, 'identity', data.id), data.check)) throw new Error('Incorrect master key')
    return data
  }

  save(a) {
    this.sql.exec('INSERT OR REPLACE INTO profile VALUES(1,?)', JSON.stringify(a))
  }

  create(id, username) {
    const useLegacy = id === ADMIN && legacyPair(this.env)
    return {
      id, username, state: 'invited', created: new Date().toISOString(), check: sign(this.env, 'identity', id),
      read: useLegacy ? 'legacy' : random(), write: useLegacy ? 'legacy' : random(),
      upload: 5, pull: 60, failures: 0, until: 0, epoch: 1,
    }
  }

  // These methods are invoked only across the private Durable Object binding.
  // Account reports intentionally omit tokens, preferences and routing history.
  report() {
    const a = this.account()
    return a ? { id: a.id, syncUserId: syncUserId(a.id), username: a.username, state: a.state, created: a.created } : null
  }

  offer(id, username) {
    if (id === ADMIN || !validId(this.env, id) || username === 'admin') return forbidden()
    return this.transaction(() => {
      const a = this.account() || this.create(id, username)
      if (a.id !== id || a.username !== username || a.state !== 'invited') return error(409, '该账号已启用或停用')
      const inviteToken = random()
      a.invite = hash(inviteToken)
      a.expiry = Date.now() + DAY
      a.failures = a.until = 0
      this.save(a)
      return Response.json({ username, inviteToken, expires: new Date(a.expiry).toISOString() })
    })
  }

  access(id, disabled) {
    return this.transaction(() => {
      const a = this.account()
      if (!a || id === ADMIN || a.id !== id) return error(404, '账号不存在')
      if (disabled === (a.state === 'disabled')) return ok()
      a.state = disabled ? 'disabled' : a.verifier ? 'active' : 'invited'
      a.epoch++
      delete a.invite
      delete a.expiry
      this.sql.exec('DELETE FROM recent_auth')
      this.sql.exec('DELETE FROM sessions')
      this.save(a)
      return ok()
    })
  }

  issue(a, origin) {
    const raw = a.id + '_' + random()
    const now = Date.now()
    this.sql.exec('DELETE FROM sessions WHERE expires<=?', now)
    this.sql.exec('DELETE FROM sessions WHERE digest IN (SELECT digest FROM sessions ORDER BY expires DESC LIMIT -1 OFFSET ?)', SESSION_LIMIT - 1)
    this.sql.exec('DELETE FROM recent_auth WHERE digest NOT IN (SELECT digest FROM sessions)')
    const digest = hash(raw)
    this.sql.exec('INSERT INTO sessions VALUES(?,?)', digest, now + SESSION_SECONDS * 1000)
    this.rememberPasswordCheck(digest)
    a.failures = a.until = 0
    this.save(a)
    return Response.json({ ok: true }, { headers: { 'Set-Cookie': sessionCookie(origin, raw) } })
  }

  sessionValid(a, meta) {
    return !!(a && a.id === meta.id && a.state === 'active' && meta.session &&
      this.sql.exec('SELECT 1 FROM sessions WHERE digest=? AND expires>?', meta.session, Date.now()).toArray().length)
  }

  csrf(meta) { return sign(this.env, 'csrf', meta.session) }

  // Only a successful password check can renew this deadline. Reusing it,
  // saving preferences or polling for status never extends either lifetime.
  rememberPasswordCheck(digest) {
    this.sql.exec('INSERT OR REPLACE INTO recent_auth SELECT digest, min(expires, ?) FROM sessions WHERE digest=?',
      Date.now() + RECENT_AUTH_MS, digest)
  }

  recentUntil(digest) {
    const [row] = this.sql.exec('SELECT expires FROM recent_auth WHERE digest=? AND expires>?', digest, Date.now()).toArray()
    return row ? new Date(row.expires).toISOString() : ''
  }

  fail(a, response) {
    if (a.until <= Date.now()) { a.failures = 0; a.until = Date.now() + LOCK_MS }
    if (++a.failures === MAX_ERRORS) a.until = Date.now() + LOCK_MS
    this.save(a)
    return response
  }

  blocked(a) {
    return a && a.failures >= MAX_ERRORS && a.until > Date.now() ? limited((a.until - Date.now()) / 1000) : null
  }

  signIn(action, meta, b) {
    let a = this.account()
    if (action === 'bootstrap') {
      if (a || meta.id !== ADMIN) return error(409, '站点已初始化')
      if (!bootstrapReady(this.env) || !equal(b.bootstrapToken, this.env.RULE_BOOTSTRAP_TOKEN)) return forbidden()
      if (!fields(b, 'bootstrapToken', 'password') || !validPassword(b.password)) return badInput()
      if ((this.env.RULE_READ_TOKEN || this.env.RULE_WRITE_TOKEN) && !legacyPair(this.env)) return unavailable()
      // Refuse to accidentally orphan a migrated namespace without its keys.
      if (this.snapshots.head() && !legacyPair(this.env)) return unavailable()
      a = this.create(ADMIN, 'admin')
      a.verifier = passwordRecord(b.password)
      a.state = 'active'
      return this.issue(a, meta.origin)
    }
    const invite = action === 'accept'
    if (!fields(b, 'username', 'password', ...(invite ? ['inviteToken'] : []))) return badInput()
    if (!a || a.username !== b.username || a.id !== meta.id || a.state !== (invite ? 'invited' : 'active')) {
      // Unknown users get the same external response and a comparable KDF cost.
      if (!invite && validPassword(b.password)) passwordRecord(b.password)
      return rejected()
    }
    const blocked = this.blocked(a)
    if (blocked) return blocked
    if (invite) {
      if (!validPassword(b.password)) return badInput()
      if (!a.invite || a.expiry <= Date.now() || typeof b.inviteToken !== 'string' ||
          !equal(a.invite, hash(b.inviteToken))) return this.fail(a, rejected())
      delete a.invite
      delete a.expiry
      a.state = 'active'
      a.verifier = passwordRecord(b.password)
    } else if (!passwordMatches(b.password, a.verifier)) {
      return this.fail(a, rejected())
    }
    return this.issue(a, meta.origin)
  }

  privateAction(action, meta, b) {
    const a = this.account()
    if (action === 'session') {
      return Response.json({ authenticated: this.sessionValid(a, meta), bootstrap: !a && meta.id === ADMIN && bootstrapReady(this.env) })
    }
    if (!this.sessionValid(a, meta)) return unauthorized()
    const csrf = this.csrf(meta)
    if (action === 'me') {
      return Response.json({ username: a.username, id: a.id, role: a.id === ADMIN ? 'admin' : 'user',
        csrf, reauthUntil: this.recentUntil(meta.session), syncUserId: syncUserId(a.id),
        uploadMinutes: a.upload, pullMinutes: a.pull, ...this.snapshots.status(),
        legacyRead: a.read === 'legacy', legacyWrite: a.write === 'legacy' })
    }
    if (action !== 'users' && !equal(meta.csrf, csrf)) return forbidden()
    if (['invite', 'access', 'users'].includes(action)) return a.id === ADMIN ? null : forbidden()
    if (action === 'logout') {
      this.sql.exec('DELETE FROM recent_auth WHERE digest=?', meta.session)
      this.sql.exec('DELETE FROM sessions WHERE digest=?', meta.session)
      return Response.json({ ok: true }, { headers: { 'Set-Cookie': sessionCookie(meta.origin) } })
    }
    if (action === 'settings') {
      if (!fields(b, 'uploadMinutes', 'pullMinutes') || !minuteRange(b.uploadMinutes, 10080) || !minuteRange(b.pullMinutes, 43200)) return badInput()
      a.upload = b.uploadMinutes
      a.pull = b.pullMinutes
      this.save(a)
      return ok()
    }
    if (action === 'revoke') {
      if (!fields(b, 'version') || typeof b.version !== 'string' || !/^[1-9][0-9]{0,19}$/.test(b.version)) return badInput()
      return this.snapshots.revoke(b.version) ? ok() : error(409, '版本已变化或无法继续递增，请刷新后重试')
    }
    if (!['keys', 'feed', 'rotate', 'password'].includes(action)) return badInput()
    if (action === 'keys' && !fields(b) && !fields(b, 'password') ||
        action === 'rotate' && (!fields(b, 'password', 'kind') || !['read', 'write', 'both'].includes(b.kind)) ||
        action === 'password' && (!fields(b, 'password', 'newPassword') || !validPassword(b.newPassword) || b.newPassword === b.password)) return badInput()
    const blocked = this.blocked(a)
    if (blocked) return blocked
    if (!Object.hasOwn(b, 'password')) {
      const highRisk = action === 'feed' && ['delete', 'renew'].includes(b.op)
      if (highRisk || !this.recentUntil(meta.session)) return reauthRequired()
      if (action === 'feed') return feedAction(this, a, meta, b)
      return keyResponse(this.env, a, meta.origin)
    }
    if (!passwordMatches(b.password, a.verifier)) {
      this.sql.exec('DELETE FROM recent_auth WHERE digest=?', meta.session)
      return this.fail(a, passwordError())
    }
    delete b.password
    const replacement = action === 'password' ? passwordRecord(b.newPassword) : null
    const live = this.account()
    if (!this.sessionValid(live, meta) || live.epoch !== a.epoch || live.verifier.digest !== a.verifier.digest) return unauthorized()
    live.failures = live.until = 0
    if (action === 'password') {
      live.verifier = replacement
      live.epoch++
      this.sql.exec('DELETE FROM recent_auth')
      this.sql.exec('DELETE FROM sessions')
      this.save(live)
      return Response.json({ ok: true }, { headers: { 'Set-Cookie': sessionCookie(meta.origin) } })
    }
    if (action === 'rotate') {
      // Other sessions must verify again before they can see the new keys.
      this.sql.exec('DELETE FROM recent_auth')
      for (const kind of ['read', 'write']) {
        if (b.kind === 'both' || b.kind === kind) live[kind] = random()
      }
      live.epoch++
    }
    this.rememberPasswordCheck(meta.session)
    this.save(live)
    if (action === 'feed') return feedAction(this, live, meta, b)
    return keyResponse(this.env, live, meta.origin)
  }

  async adminAction(action, b, meta) {
    if (action === 'invite') {
      if (!fields(b, 'username') || typeof b.username !== 'string' ||
          !usernamePattern.test(b.username) || b.username === 'admin') return badInput()
      const id = await directory(this.env).find(b.username, true)
      // A logout or password change during the directory lookup must not
      // issue a fresh invitation. An already dispatched offer can complete.
      if (!this.sessionValid(this.account(), meta)) return unauthorized()
      return accountObject(this.env, id).offer(id, b.username)
    }
    if (action === 'access') {
      if (!fields(b, 'id', 'disabled') || typeof b.disabled !== 'boolean' || b.id === ADMIN || !validId(this.env, b.id)) return badInput()
      return accountObject(this.env, b.id).access(b.id, b.disabled)
    }
    if (action !== 'users' || b.after && !usernamePattern.test(b.after)) return badInput()
    const { rows, next } = await directory(this.env).list(b.after)
    const users = []
    for (let i = 0; i < rows.length; i += 2) {
      const pair = await Promise.all(rows.slice(i, i + 2).map(row => accountObject(this.env, row.id).report()))
      users.push(...pair.filter(Boolean))
    }
    return Response.json({ users, next })
  }

  web(action, meta, b) {
    // No awaited KDF, storage read or authorization gap inside these SQL
    // transactions. Admin calls across objects follow a successful admin check.
    const answer = this.transaction(() => ['bootstrap', 'accept', 'login'].includes(action)
      ? this.signIn(action, meta, b) : this.privateAction(action, meta, b))
    if (answer !== null) return answer
    return this.adminAction(action, b, meta)
  }

  fetch(request) {
    if (new URL(request.url).pathname === '/feed') return serveFeed(this, request)
    const h = request.headers
    return this.snapshots.serve(request, h.get('X-Account'), new URL(request.url).pathname.slice(1),
      h.get('X-Proof'), h.get('X-Rule-Origin'))
  }
}
