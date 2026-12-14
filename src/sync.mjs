import { Buffer } from 'node:buffer'
import { hash } from './security.mjs'

// Public display identifier only. Never use this short hash for authorization,
// object lookup, or uniqueness across independently operated sites.
export function syncUserId(accountId) {
  return hash('cva-sync-user-v1:' + accountId).slice(0, 12).toUpperCase()
}

function beijing(utc) {
  const time = Date.parse(utc)
  if (!Number.isFinite(time)) return ''
  return new Date(time + 8 * 3600_000).toISOString().slice(0, 19).replace('T', ' ') + ' UTC+8'
}

export function syncLabel(id, { version, syncedAt, count }) {
  const prefix = '仅展示 · UID ' + syncUserId(id) + ' · '
  if (version === '0') return prefix + '待首次同步'
  const time = beijing(syncedAt)
  const state = time ? '同步成功 ' + time : '同步时间未知'
  return prefix + state + ' · v' + version + (count === 0 ? ' · 仅保护规则' : '')
}

// The two provider formats contain no real node or subscription secret.
// In particular the SIP002 payload must never use the account read token.
const dummy = Buffer.from('aes-128-gcm:display-only').toString('base64url')
export function renderSync(name, id, status) {
  const label = syncLabel(id, status)
  if (name === 'sync.yaml') {
    return 'proxies:\n  - name: ' + JSON.stringify(label) + '\n    type: reject\n'
  }
  if (name === 'sync.txt') {
    return Buffer.from('ss://' + dummy + '@sync.invalid:1#' + encodeURIComponent(label)).toString('base64')
  }
  throw new Error('Unknown display format')
}
