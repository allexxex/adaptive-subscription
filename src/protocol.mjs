const encoder = new TextEncoder()
export const MAX_SNAPSHOT_BYTES = 8 * 1024 * 1024
export const MAX_RULES = 20000
const MAX_VERSION = (1n << 64n) - 1n
const protectedDomains = ['chatgpt.com', 'oaistatic.com', 'oaiusercontent.com', 'openai.com']
const hexDigest = /^[0-9a-f]{64}$/
const labelPattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/

function invalid(reason) { throw new Error('Invalid snapshot: ' + reason) }
function objectFields(value, fields) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === fields.length && fields.every(key => Object.hasOwn(value, key))
}
function protectedHost(host) {
  return protectedDomains.some(suffix => host === suffix || host.endsWith('.' + suffix))
}
// RFC 3492 decoding forces URL's IDNA validation to inspect Unicode rather
// than taking its already-ASCII shortcut for an untrusted xn-- label.
function decodeLabel(label) {
  const input = label.slice(4)
  const output = []
  let offset = 0, n = 128, i = 0, bias = 72
  const delimiter = input.lastIndexOf('-')
  if (delimiter >= 0) {
    for (const character of input.slice(0, delimiter)) output.push(character.charCodeAt(0))
    offset = delimiter + 1
  }
  while (offset < input.length) {
    const old = i
    let weight = 1
    for (let k = 36; ; k += 36) {
      if (offset >= input.length) throw new Error('punycode')
      const code = input.charCodeAt(offset++)
      const digit = code >= 97 && code <= 122 ? code - 97 : code >= 48 && code <= 57 ? code - 22 : 36
      if (digit >= 36 || !Number.isSafeInteger(i + digit * weight)) throw new Error('punycode')
      i += digit * weight
      const threshold = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias
      if (digit < threshold) break
      weight *= 36 - threshold
      if (!Number.isSafeInteger(weight)) throw new Error('punycode')
    }
    const length = output.length + 1
    let delta = old === 0 ? Math.floor((i - old) / 700) : Math.floor((i - old) / 2)
    delta += Math.floor(delta / length)
    let k = 0
    while (delta > 455) { delta = Math.floor(delta / 35); k += 36 }
    bias = k + Math.floor(36 * delta / (delta + 38))
    n += Math.floor(i / length)
    if (n > 0x10ffff || n >= 0xd800 && n <= 0xdfff) throw new Error('punycode')
    i %= length
    output.splice(i++, 0, n)
  }
  return String.fromCodePoint(...output)
}
function validHost(host) {
  if (typeof host !== 'string' || host.length > 253 || !host.includes('.')) return false
  const labels = host.split('.')
  if (!labels.every(label => labelPattern.test(label))) return false
  // netip.ParseAddr accepts canonical IPv4, but not shortened/leading-zero forms.
  if (labels.length === 4 && labels.every(label => /^(0|[1-9][0-9]{0,2})$/.test(label) && Number(label) <= 255)) return false
  if (labels.some(label => label.slice(2, 4) === '--' && !label.startsWith('xn--'))) return false
  if (labels.some(label => label.startsWith('xn--'))) {
    try {
      const decoded = labels.map(label => label.startsWith('xn--') ? decodeLabel(label) : label)
      if (decoded.some(label => label.slice(2, 4) === '--')) return false
      if (new URL('https://' + decoded.join('.')).hostname !== host) return false
    } catch { return false }
  }
  return true
}
function normalize(value) {
  if (!objectFields(value, ['scope', 'version', 'rules', 'count', 'digest'])) invalid('fields')
  if (typeof value.scope !== 'string' || !hexDigest.test(value.scope)) invalid('scope')
  if (typeof value.version !== 'bigint' || value.version < 1n || value.version > MAX_VERSION) invalid('version')
  if (!Array.isArray(value.rules) || value.rules.length > MAX_RULES ||
      !Number.isInteger(value.count) || value.count !== value.rules.length) invalid('count')
  if (typeof value.digest !== 'string' || !hexDigest.test(value.digest)) invalid('digest')
  const rules = new Array(value.rules.length)
  let previous
  for (let index = 0; index < value.rules.length; index++) {
    const item = value.rules[index]
    if (!objectFields(item, ['host', 'port', 'path'])) invalid('rule fields')
    if (!validHost(item.host)) invalid('rule host')
    if (!Number.isInteger(item.port) || item.port < 1 || item.port > 65535) invalid('rule port')
    if (item.path !== 'PROXY' && item.path !== 'DIRECT') invalid('rule path')
    if (item.path === 'DIRECT' && protectedHost(item.host)) invalid('protected domain')
    if (previous && (previous.host > item.host || previous.host === item.host && previous.port >= item.port)) invalid('rule order or duplicate')
    rules[index] = { host: item.host, port: item.port, path: item.path }
    previous = item
  }
  return { scope: value.scope, version: value.version, rules, count: value.count, digest: value.digest }
}

// BigInt is deliberate: Go's uint64 versions must never round through Number.
// Snapshot strings contain only ASCII whitelist values, so JSON.stringify has
// exactly the same escaping as encoding/json for these fields.
export function canonical(snapshot) {
  if (typeof snapshot.version !== 'bigint' || snapshot.version < 1n || snapshot.version > MAX_VERSION) invalid('version')
  const rules = snapshot.rules.map(rule => ({ host: rule.host, port: rule.port, path: rule.path }))
  return '{"scope":' + JSON.stringify(snapshot.scope) + ',"version":' + snapshot.version.toString() +
    ',"rules":' + JSON.stringify(rules) + ',"count":' + JSON.stringify(snapshot.count) + ',"digest":' + JSON.stringify(snapshot.digest) + '}'
}

// JSON.parse already checks syntax. This fallback rejects duplicate decoded
// keys and number spellings Go cannot unmarshal into integer fields.
function scanJSON(text, requireNumericVersion = true) {
  let offset = 0
  let version
  const space = () => { while (/[\t\n\r ]/.test(text[offset] || 'x')) offset++ }
  const string = key => {
    const start = offset++
    for (;;) {
      const code = text.charCodeAt(offset++)
      if (code === 34) break
      if (code === 92) offset++
      if (offset > text.length) invalid('JSON string')
    }
    return key ? JSON.parse(text.slice(start, offset)) : undefined
  }
  const value = (depth, field) => {
    if (depth > 8) invalid('JSON depth')
    space()
    if (text[offset] === '{') {
      offset++; space()
      const keys = new Set()
      if (text[offset] === '}') { offset++; return }
      for (;;) {
        space()
        if (text[offset] !== '"') invalid('JSON object')
        const key = string(true)
        if (keys.has(key)) invalid('duplicate JSON field')
        keys.add(key); space()
        if (text[offset++] !== ':') invalid('JSON object')
        value(depth + 1, key); space()
        const next = text[offset++]
        if (next === '}') return
        if (next !== ',') invalid('JSON object')
      }
    }
    if (text[offset] === '[') {
      offset++; space()
      if (text[offset] === ']') { offset++; return }
      for (;;) {
        value(depth + 1); space()
        const next = text[offset++]
        if (next === ']') return
        if (next !== ',') invalid('JSON array')
      }
    }
    if (text[offset] === '"') { string(false); return }
    const start = offset
    while (offset < text.length && !/[\t\n\r ,}\]]/.test(text[offset])) offset++
    const literal = text.slice(start, offset)
    if (field === 'version' || field === 'port') {
      if (!/^(0|[1-9][0-9]*)$/.test(literal)) invalid('unsigned integer')
      if (depth === 1 && field === 'version') version = BigInt(literal)
    } else if (field === 'count' && !/^-?(0|[1-9][0-9]*)$/.test(literal)) invalid('integer')
  }
  value(0); space()
  if (offset !== text.length || (requireNumericVersion && version === undefined)) invalid('JSON boundary')
  return version
}

// Confirmation uses a string so every uint64 value survives JS round trips.
// Reuse the snapshot scanner to reject duplicate keys, including escaped ones.
export function parseConfirmation(text) {
  const value = JSON.parse(text)
  if (!objectFields(value, ['version', 'digest']) ||
      typeof value.version !== 'string' || !/^[1-9][0-9]{0,19}$/.test(value.version) || BigInt(value.version) > MAX_VERSION ||
      typeof value.digest !== 'string' || !hexDigest.test(value.digest)) invalid('confirmation')
  scanJSON(text, false)
  return value
}

export async function sha256(text) {
  if (typeof text !== 'string') throw new TypeError('Digest input must be text')
  const bytes = new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(text)))
  return Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('')
}

export async function validateSnapshot(text) {
  if (typeof text !== 'string' || text.length > MAX_SNAPSHOT_BYTES || encoder.encode(text).byteLength > MAX_SNAPSHOT_BYTES) invalid('body size')
  let input
  try { input = JSON.parse(text) } catch { invalid('JSON syntax') }
  if (!input || typeof input !== 'object' || Array.isArray(input)) invalid('object')
  const prefix = /^\{"scope":"[0-9a-f]{64}","version":([1-9][0-9]{0,19}),"rules":/.exec(text)
  input.version = prefix ? BigInt(prefix[1]) : scanJSON(text)
  let snapshot = normalize(input)
  // Equality proves canonical input has neither hidden fields nor duplicate
  // keys. Normal Go uploads therefore avoid a second JSON traversal.
  if (!prefix || canonical(snapshot) !== text) {
    input.version = scanJSON(text)
    snapshot = normalize(input)
  }
  if (await sha256(canonical({ ...snapshot, digest: '' })) !== snapshot.digest) invalid('digest mismatch')
  return snapshot
}

function subscriptionRoot(publicBase, readToken) {
  if (typeof publicBase !== 'string' || typeof readToken !== 'string' || !/^[A-Za-z0-9_-]{32,256}$/.test(readToken)) throw new Error('Invalid subscription origin')
  const parts = /^(https?):\/\/([^/?#]+)([^?#]*)$/.exec(publicBase)
  if (!parts) throw new Error('Invalid subscription origin')
  let base
  try { base = new URL(publicBase) } catch { throw new Error('Invalid subscription origin') }
  if ((base.protocol !== 'https:' && !(base.protocol === 'http:' && (base.hostname === '127.0.0.1' || base.hostname === '[::1]'))) ||
      base.username || base.password || base.search || base.hash || /[\u0000-\u0020\u007f\\]/.test(publicBase)) throw new Error('Invalid subscription origin')
  let pathname
  try { pathname = decodeURIComponent(parts[3]) } catch { throw new Error('Invalid subscription origin') }
  if (/[\u0000-\u001f\u007f\\]/.test(pathname) || pathname.split('/').some(part => part === '.' || part === '..')) throw new Error('Invalid subscription origin')
  // Go clears RawPath before URL.String. Preserve its UTF-8 path escaping,
  // including decoded slashes, rather than copying an encoded path verbatim.
  const escaped = Array.from(encoder.encode(pathname.replace(/\/+$/, '')), byte => {
    const character = String.fromCharCode(byte)
    return /[A-Za-z0-9._~$&+,/:;=@-]/.test(character) ? character : '%' + byte.toString(16).toUpperCase().padStart(2, '0')
  }).join('')
  return parts[1] + '://' + parts[2] + escaped + '/s/' + readToken + '/'
}

export function render(snapshot, publicBase, readToken) {
  const verified = normalize(snapshot)
  const root = subscriptionRoot(publicBase, readToken)
  const direct = [], proxy = protectedDomains.map(host => 'DOMAIN-SUFFIX,' + host)
  const shadowProxy = proxy.map(line => line + ',PROXY'), shadowDirect = []
  for (const rule of verified.rules) {
    if (protectedHost(rule.host)) continue
    const target = '(DOMAIN,' + rule.host + '),(DST-PORT,' + rule.port + ')'
    const mihomo = 'AND,((NETWORK,TCP),' + target + ')'
    const shadow = 'AND,((PROTOCOL,TCP),' + target + '),' + rule.path
    if (rule.path === 'PROXY') { proxy.push(mihomo); shadowProxy.push(shadow) }
    else { direct.push(mihomo); shadowDirect.push(shadow) }
  }
  const yaml = lines => lines.length ? 'payload:\n' + lines.map(line => '    - ' + line + '\n').join('') : 'payload: []\n'
  return {
    'direct.yaml': yaml(direct),
    'proxy.yaml': yaml(proxy),
    'shadow.conf': '# Routing rules only; keep your own selected node in Shadowrocket.\n[General]\nupdate-url = ' + root +
      'shadow.conf\n\n[Rule]\n' + [...shadowProxy, ...shadowDirect, 'FINAL,PROXY'].join('\n') + '\n',
  }
}
