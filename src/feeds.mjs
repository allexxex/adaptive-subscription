import { Buffer } from 'node:buffer'
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto'
import { badInput, bodyText, equal, error, fields, ok, random, sign, tokenFor, validId } from './security.mjs'
import { buildShadowrocketSubscription, buildSingBoxConfig, validateProvider } from './formats.mjs'
import { buildClash } from './clash.mjs'
import { syncLabel, renderSync } from './sync.mjs'

const parts = /^\/f\/([0-9a-f]{32})_([0-9a-f]{64})(?:\/(clash\.yaml|shadow\.txt|shadow\.conf|sing-box\.json|proxy\.yaml|direct\.yaml|sync\.yaml))?$/
const shadowParts = /^\/r\/([0-9a-f]{32})_([0-9a-f]{64})\/(adaptive\.module|shadow\.conf)$/
const missing = () => new Response(null, { status: 404 })

function sourceKey(env, id) {
  return Buffer.from(sign(env, 'feed-source', id), 'hex')
}
function seal(env, id, text) {
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', sourceKey(env, id), iv)
  return Buffer.concat([iv, cipher.update(text, 'utf8'), cipher.final(), cipher.getAuthTag()]).toString('base64')
}
function unseal(env, id, stored) {
  const data = Buffer.from(stored, 'base64')
  const cipher = createDecipheriv('aes-256-gcm', sourceKey(env, id), data.subarray(0, 12))
  cipher.setAuthTag(data.subarray(-16))
  return Buffer.concat([cipher.update(data.subarray(12, -16)), cipher.final()]).toString('utf8')
}
function proof(env, a) {
  return sign(env, 'feed-link', a.id + ':' + a.feed.nonce + ':' + tokenFor(env, a, 'read'))
}
function shadowProof(env, a) {
  const read = tokenFor(env, a, 'read')
  return read && sign(env, 'shadow-rules', a.id + ':' + read)
}
function published(owner, a, origin) {
  if (!a.feed) return Response.json({ published: false })
  const { counts, minutes, updated } = a.feed
  const url = origin + '/f/' + a.id + '_' + proof(owner.env, a)
  return Response.json({ published: true, url, counts, minutes, updated })
}
export function feedAction(owner, a, meta, b) {
  if (fields(b, 'op')) {
    if (b.op === 'shadow') {
      const key = shadowProof(owner.env, a)
      if (!key) return error(503, '读取密钥不可用，请先更换读取密钥。')
      const base = meta.origin + '/r/' + a.id + '_' + key
      return Response.json({ moduleUrl: base + '/adaptive.module', configUrl: base + '/shadow.conf' })
    }
    if (b.op === 'info') return published(owner, a, meta.origin)
    if (b.op === 'delete') {
      a.feedRevision = random()
      delete a.feed
      owner.save(a)
      return ok()
    }
    if (b.op === 'renew' && a.feed) {
      a.feed.nonce = random()
      owner.save(a)
      return published(owner, a, meta.origin)
    }
  }
  if (b.op !== 'save' || !fields(b, 'op', 'source', 'minutes') ||
    !Number.isInteger(b.minutes) || b.minutes < 1 || b.minutes > 43200) return badInput()
  const guard = revision(owner, a)
  if (!meta.counts) return Response.json({ guard })
  if (!equal(guard, meta.guard)) return error(409, '订阅或账号已变化，请刷新后重试')
  a.feed = { source: seal(owner.env, a.id, b.source), minutes: b.minutes,
    counts: meta.counts, updated: new Date().toISOString(), nonce: a.feed?.nonce || random() }
  owner.save(a)
  return published(owner, a, meta.origin)
}

export function clientFile(ua) {
  if (/sing[-_ ]?box|^(SFI|SFA|SFM)(?:\/|\s|$)/i.test(ua)) return 'sing-box.json'
  if (/shadowrocket|v2ray|v2box|hiddify|nekobox/i.test(ua)) return 'shadow.txt'
  return 'clash.yaml'
}

export function feedRoute(request, env, url, accountObject) {
  const rulesOnly = url.pathname.startsWith('/r/')
  const m = (rulesOnly ? shadowParts : parts).exec(url.pathname)
  if (!m || !validId(env, m[1])) return missing()
  if (!['GET','HEAD'].includes(request.method)) return new Response(null, { status: 405, headers: { Allow: 'GET, HEAD' } })
  return accountObject(env, m[1]).fetch('https://internal.invalid/feed', { method: request.method,
    headers: { 'X-Account': m[1], 'X-Proof': m[2], 'X-Rule-Origin': url.origin,
      'X-Rule-Only': rulesOnly ? '1' : '0', 'X-File': m[3] || clientFile(request.headers.get('User-Agent') || '') } })
}

function revision(owner, a) {
  return sign(owner.env, 'feed-revision', [a.id, a.epoch, a.feed?.source, a.feed?.nonce, a.feedRevision].join(':'))
}

// The production fetch runs through Workers' public Internet fetch, never
// through an end user's LAN. Restrict this entry point to named HTTPS sites.
export function validSource(text, origin) {
  if (typeof text !== 'string' || text.length > 8192 ||
    !/^https:\/\/[a-z0-9.-]+(?::[1-9][0-9]{0,4})?(?:[/?]|$)/i.test(text) ||
    /[\s\u0000-\u001f\u007f-\u009f\\#<>"\ud800-\udfff]/u.test(text) ||
    /%(?![\da-f]{2})|%(?:0a|0d|00)/i.test(text)) return false
  try {
    if (text.split('?', 1)[0].split('/').some(s => /^(?:\.|%2e){1,2}$/i.test(s))) return false
    const u = new URL(text)
    const host = u.hostname
    const labels = host.split('.')
    return ['', '2053', '2083', '2087', '2096', '8443'].includes(u.port) && !u.username && !u.password && host.length <= 253 && labels.length > 1 &&
      labels.every(s => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s)) &&
      /^[a-z]{2,63}$/.test(labels.at(-1)) &&
      !/(^|\.)(localhost|local|lan|internal|invalid|arpa|home|onion|localdomain|nip\.io|sslip\.io)$/.test(host) &&
      host !== new URL(origin).hostname && !/^\/[fr]\/[0-9a-f]{32}_/.test(u.pathname)
  } catch { return false }
}

async function download(url) {
  const limit = 1024 * 1024
  const controller = new AbortController()
  const timeout = setTimeout(() => controller.abort(), 10000)
  try {
    const response = await fetch(url, {
      headers: { 'User-Agent': 'clash.meta/1.19 AdaptiveSubscription', Accept: 'application/yaml, text/plain, */*' },
      redirect: 'manual', credentials: 'omit', cache: 'no-store', signal: controller.signal,
    })
    if (response.status !== 200 || Number(response.headers.get('Content-Length')) > limit) {
      await response.body?.cancel()
      return null
    }
    return await bodyText(response, limit)
  } catch { return null } finally { clearTimeout(timeout) }
}

export async function inspectSource(url, origin) {
  if (!validSource(url, origin)) return error(400, '请使用公网域名的 HTTPS 原订阅直链（443、2053、2083、2087、2096 或 8443 端口），不能填本站地址。')
  const text = await download(url)
  if (!text) return error(502, '未能读取机场订阅，请检查有效期、直链和文件大小（上限 1 MiB）。原订阅未更改。')
  try { return validateProvider(text) }
  catch { return error(422, '未识别到兼容节点，请使用 Clash YAML、节点链接列表或其 Base64 编码。原订阅未更改。') }
}

const failed = () => error(502, '原订阅暂不可用或此格式没有兼容节点，请保留已有配置并稍后重试。')
const slot = 'https://subscription.invalid/s/' + '_'.repeat(32) + '/shadow.conf'

// Extract only the rules produced by our snapshot renderer. A module must not
// change the receiving configuration's fallback policy or update address.
function shadowModule(config) {
  const start = '\n[Rule]\n'
  const end = 'FINAL,PROXY\n'
  const pos = config.indexOf(start)
  if (pos < 0 || !config.endsWith(end)) return null
  const rules = config.slice(pos + start.length, -end.length)
  if (!rules.trim() || rules.trimEnd().split('\n').some(line =>
    !line.startsWith('DOMAIN-SUFFIX,') && !line.startsWith('AND,((PROTOCOL,TCP),'))) return null
  return '#!name=自适应分流规则\n\n[Rule]\n' + rules
}

export async function serveFeed(owner, request) {
  let a = owner.account()
  const h = request.headers
  const origin = h.get('X-Rule-Origin')
  const name = h.get('X-File')
  const rulesOnly = h.get('X-Rule-Only') === '1'
  if (a?.state !== 'active' || h.get('X-Account') !== a.id) return missing()
  if (rulesOnly) {
    if (!['adaptive.module', 'shadow.conf'].includes(name) || !equal(h.get('X-Proof'), shadowProof(owner.env, a))) return missing()
  } else if (!a.feed || !equal(h.get('X-Proof'), proof(owner.env, a))) return missing()
  const full = ['clash.yaml', 'sing-box.json', 'shadow.txt'].includes(name)
  let source
  if (full && request.method !== 'HEAD') {
    const before = revision(owner, a)
    const url = unseal(owner.env, a.id, a.feed.source)
    if (!validSource(url, origin)) return failed()
    source = await download(url)
    a = owner.account()
    if (!a?.feed || a.state !== 'active' || !equal(before, revision(owner, a)) ||
        !equal(h.get('X-Proof'), proof(owner.env, a))) return missing()
    if (!source) return failed()
  }
  const minutes = full ? a.feed.minutes : a.pull
  const type = name.endsWith('.yaml') ? 'application/yaml' : name.endsWith('.json') ? 'application/json' : 'text/plain'
  const headers = { 'Content-Type': type + '; charset=utf-8', Vary: 'User-Agent',
    'Profile-Update-Interval': String(Math.max(1, Math.ceil(minutes / 60))),
    'Content-Disposition': 'attachment; filename="' + (rulesOnly ? '' : 'adaptive-') + name + '"' }
  if (request.method === 'HEAD') return new Response(null, { headers })
  const status = owner.snapshots.status()
  const empty = status.version === '0' && owner.snapshots.prepare({
    scope: '00'.repeat(32), version: 1n, rules: [], count: 0, digest: '00'.repeat(32),
  })
  const read = key => empty ? empty[key] : owner.snapshots.file(key)
  let body
  try {
    switch (name) {
      case 'sync.yaml': body = renderSync(name, a.id, status); break
      case 'direct.yaml': case 'proxy.yaml': body = read(name); break
      case 'adaptive.module': body = shadowModule(read('shadow.conf')); break
      case 'shadow.conf':
        body = read(name).replace(slot, origin + (rulesOnly ? '/r/' : '/f/') + a.id + '_' + h.get('X-Proof') + '/shadow.conf')
        break
      case 'shadow.txt':
        body = buildShadowrocketSubscription(source, renderSync('sync.txt', a.id, status))
        break
      case 'sing-box.json':
        body = buildSingBoxConfig(source, JSON.parse(read('snapshot')).rules, syncLabel(a.id, status))
        break
      case 'clash.yaml':
        body = buildClash(source, syncLabel(a.id, status), read('proxy.yaml'), read('direct.yaml'))
        break
      default: return missing()
    }
    if (!body) return failed()
  } catch { return failed() }
  return new Response(body, { headers })
}
