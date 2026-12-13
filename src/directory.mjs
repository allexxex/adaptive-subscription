import { DurableObject } from 'cloudflare:workers'
import { ADMIN, memberId, sign, usernamePattern, validId } from './security.mjs'

// The directory contains no credentials, session state or rule data. Only the
// admin object may request a reservation, after its session and CSRF check.
export class AccountDirectory extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env)
    this.sql = ctx.storage.sql
    this.sql.exec('CREATE TABLE IF NOT EXISTS members (username TEXT PRIMARY KEY, id TEXT NOT NULL UNIQUE)')
    this.sql.exec('CREATE TABLE IF NOT EXISTS attempts (bucket TEXT PRIMARY KEY, until INTEGER, count INTEGER)')
    this.sql.exec('CREATE INDEX IF NOT EXISTS expires ON attempts(until)')
  }

  // Short-lived rate counters use a keyed, time-bounded address identifier.
  throttle(ip, group, maximum) {
    const now = Date.now()
    const bucket = sign(this.env, 'limits', [Math.floor(now / 86400000), group, ip].join(':'))
    this.sql.exec('DELETE FROM attempts WHERE until <= ?', now)
    const [row] = this.sql.exec('SELECT until,count FROM attempts WHERE bucket=?', bucket).toArray()
    if (row && row.count >= maximum) return Math.ceil((row.until - now) / 1000)
    this.sql.exec('INSERT INTO attempts VALUES(?,?,1) ON CONFLICT(bucket) DO UPDATE SET count=count+1', bucket, now + 60000)
    return 0
  }

  find(username, reserve = false) {
    if (!usernamePattern.test(username)) return null
    if (username === 'admin') return ADMIN
    const [row] = this.sql.exec('SELECT id FROM members WHERE username=?', username).toArray()
    if (row) {
      if (!validId(this.env, row.id)) throw new Error('Directory key mismatch')
      return row.id
    }
    if (!reserve) return null
    const id = memberId(this.env)
    this.sql.exec('INSERT INTO members VALUES (?,?)', username, id)
    return id
  }

  list(after) {
    const rows = this.sql.exec('SELECT username,id FROM members WHERE username>? ORDER BY username LIMIT 21', after).toArray()
    return { rows: rows.slice(0, 20), next: rows.length > 20 ? rows[19].username : '' }
  }
}
