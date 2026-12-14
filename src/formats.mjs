import { Buffer } from 'node:buffer'
import { parseDocument } from 'yaml'

// No provider-controlled config, DNS, routes, scripts, file names, headers or
// endpoints beyond the selected proxy fields are copied to the client.
const LIMIT_BYTES = 1024 * 1024
const LIMIT_NODES = 1000
const SUPPORTED = new Set(['ss', 'vmess', 'vless', 'trojan', 'hysteria2'])
const METHODS = /^(?:aes-(?:128|192|256)-(?:gcm|cfb|ctr)|x?chacha20-ietf-poly1305|chacha20-ietf|xchacha20|rc4-md5|2022-blake3-(?:aes-(?:128|256)-gcm|chacha20-poly1305))$/
const selector = '手选代理组'
const direct = 'direct'
const protectedNames = ['chatgpt.com', 'openai.com', 'oaistatic.com', 'oaiusercontent.com']
const badSource = '无法识别机场内容。请使用含 proxies 的 YAML、节点链接列表或其 Base64 编码。'
const unsupported = '未找到可安全转换的节点。请检查机场订阅格式及节点协议、传输和 TLS 设置。'

function check(ok) {
  if (!ok) throw new Error('不支持此节点。')
}
function field(input, max = 4096) {
  check(typeof input === 'string' && input.length && input.length <= max)
  check(!/[\u0000-\u001f\u007f-\u009f\ud800-\udfff\ufffd]/u.test(input))
  return input
}
function number(value, minimum = 1, maximum = 65535) {
  check(['string', 'number'].includes(typeof value) && /^\d{1,8}$/.test(value))
  const n = Number(value)
  check(n >= minimum && n <= maximum)
  return n
}
function flag(value) {
  if (value === undefined || value === '') return false
  check(['boolean', 'number', 'string'].includes(typeof value))
  check(/^(?:true|false|1|0)$/i.test(String(value)))
  return /^(?:true|1)$/i.test(String(value))
}
function decode(value) {
  check(typeof value === 'string' && /^[A-Za-z0-9_+/-]+={0,2}$/.test(value))
  const bytes = Buffer.from(value, 'base64')
  check(bytes.toString('base64url') === value.replace(/=+$/, '').replaceAll('+', '-').replaceAll('/', '_'))
  return new TextDecoder('utf-8', { fatal: true }).decode(bytes)
}
function host(value) {
  const name = field(value, 255).replace(/^\[(.*:.*)\]$/, '$1')
  if (name.includes(':')) {
    check(/^[A-Fa-f0-9:.]+$/.test(name))
    return new URL('https://[' + name + ']').hostname.slice(1, -1)
  }
  check(name.length <= 253 && name.split('.').every(s => /^[\p{L}\p{N}_-]{1,63}$/u.test(s)))
  return new URL('https://' + name).hostname
}

function sources(text) {
  if (typeof text !== 'string' || Buffer.byteLength(text) > LIMIT_BYTES) throw new Error('原订阅内容超过 1 MiB 或不是文本。')
  let list
  try {
    let body = text.trim()
    if (/^[A-Za-z0-9_+/\s=-]+$/.test(body)) body = decode(body.replace(/\s/g, '')).trim()
    if (/^[a-z][a-z0-9+.-]*:\/\//im.test(body) && !/^proxies\s*:/m.test(body)) {
      const lines = body.split(/\r?\n/, LIMIT_NODES * 3 + 1)
      check(lines.length <= LIMIT_NODES * 3)
      list = lines.map(s => s.trim()).filter(s => s && !s.startsWith('#'))
    } else {
      // Keep numeric-looking passwords (e.g. "00123") byte-for-byte.
      const doc = parseDocument(body, { schema: 'failsafe', strict: true, prettyErrors: false, logLevel: 'silent' })
      check(!doc.errors.length && !doc.warnings.length)
      list = doc.toJS({ maxAliasCount: 32 })?.proxies
    }
    check(Array.isArray(list) && list.length)
  } catch { throw new Error(badSource) }
  if (list.length > LIMIT_NODES) throw new Error('原订阅超过 1000 个节点，请先精简。')
  return list
}

function vmessLink(payload) {
  const p = JSON.parse(decode(payload))
  check(!p.type || p.type === 'none')
  check(!p.tls || ['none', 'tls', ''].includes(p.tls))
  check(!p.pbk && !p.reality && !p.ech && !p.cert && !p.pinSHA256 && !p.streamSettings)
  check(!p.security || ['none', 'auto', 'zero', 'aes-128-gcm', 'chacha20-poly1305'].includes(p.security))
  check(p.allowInsecure === undefined || p.insecure === undefined)
  return { name: p.ps, type: 'vmess', server: p.add, port: p.port, uuid: p.id,
    cipher: p.scy || p.security || 'auto', alterId: p.aid || 0, network: p.net || 'tcp', tls: p.tls === 'tls',
    servername: p.sni, 'client-fingerprint': p.fp, alpn: p.alpn, 'skip-cert-verify': p.allowInsecure ?? p.insecure,
    'ws-opts': { path: p.path, headers: { Host: p.host } },
    'grpc-opts': { 'grpc-service-name': p.path } }
}

// Mihomo and Hysteria use "443,5000-6000". sing-box accepts only
// "start:end" pairs, including for a single member of a multi-port list.
function hoppingPorts(value) {
  const ranges = field(value).split(',')
  check(ranges.length <= 256)
  let count = 0
  return ranges.map(part => {
    const match = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(part.trim())
    check(match)
    const start = number(match[1])
    const end = number(match[2] || match[1], start)
    count += end - start + 1
    check(count <= 65535)
    return start + ':' + end
  })
}

export function multiPort(ranges) {
  return ranges.map(range => {
    const [start, end] = range.split(':')
    return start === end ? start : start + '-' + end
  }).join(',')
}

function parseLink(line) {
  check(field(line, 16384) && !/\s|%(?![\da-f]{2})/i.test(line))
  const scheme = line.split('://', 1)[0].toLowerCase()
  const type = scheme === 'hy2' ? 'hysteria2' : scheme
  check(SUPPORTED.has(type))
  const payload = line.slice(scheme.length + 3)
  if (type === 'vmess') return vmessLink(payload.split('#')[0])
  let url, ports
  if (type === 'hysteria2') {
    // WHATWG URL rejects multi-port authorities. Extract just the port
    // component, leaving credentials, bracketed IPv6 and query untouched.
    const authority = payload.split(/[/?#]/, 1)[0]
    const colon = authority.lastIndexOf(':')
    const raw = authority.slice(colon + 1)
    if (colon > Math.max(authority.lastIndexOf('@'), authority.lastIndexOf(']')) && /[-,]/.test(raw)) {
      ports = raw
      const first = raw.split(/[-,]/, 1)[0]
      url = new URL('hy2://' + authority.slice(0, colon + 1) + first + payload.slice(authority.length))
    } else url = new URL(line)
  } else if (type === 'ss' && !payload.split(/[?#]/)[0].includes('@')) {
    const token = payload.split(/[?#]/)[0]
    const full = decode(token)
    const split = full.lastIndexOf('@')
    check(split > 0)
    url = new URL('ss://' + Buffer.from(full.slice(0, split)).toString('base64url') + full.slice(split) + payload.slice(token.length))
  } else url = new URL(line)
  check(!url.pathname || url.pathname === '/')
  const q = url.searchParams
  const name = decodeURIComponent(url.hash.slice(1))
  const item = { type, name, server: url.hostname, port: url.port || (type === 'hysteria2' ? 443 : '') }
  const user = decodeURIComponent(url.username)
  const password = decodeURIComponent(url.password)
  if (type === 'ss') {
    for (const key of q.keys()) check(['group', 'remarks'].includes(key))
    const pair = password ? user + ':' + password : decode(user)
    const colon = pair.indexOf(':')
    check(colon > 0)
    return { ...item, cipher: pair.slice(0, colon), password: pair.slice(colon + 1) }
  }
  // Do not reinterpret unknown security/transport options as plain TCP.
  const allowed = ['sni', 'peer', 'alpn', 'insecure', 'allowInsecure', 'security', 'type', 'host', 'path',
    'fp', 'encryption', 'flow', 'pbk', 'sid', 'spx', 'serviceName', 'mode', 'headerType', 'obfs', 'obfs-password', 'remarks']
  if (type === 'hysteria2') {
    allowed.push('mport', 'ports', 'hop-interval', 'hopInterval')
    check([ports, q.get('mport'), q.get('ports')].filter(s => s != null).length <= 1)
    check(!q.has('hop-interval') || !q.has('hopInterval'))
    item.ports = ports ?? q.get('mport') ?? q.get('ports') ?? undefined
    item['hop-interval'] = q.get('hop-interval') ?? q.get('hopInterval') ?? undefined
  }
  for (const key of q.keys()) check(allowed.includes(key) && q.getAll(key).length === 1)
  check(!q.has('insecure') || !q.has('allowInsecure'))
  check(!q.has('sni') || !q.has('peer') || q.get('sni') === q.get('peer'))
  if (type !== 'hysteria2') check(!q.get('obfs') && !q.get('obfs-password'))
  if (type !== 'vless') check(!q.get('flow') && !q.get('sid') && !q.get('spx'))
  const security = q.get('security') || (type === 'vless' ? 'none' : 'tls')
  check(security === 'tls' || (type === 'vless' && ['none', 'reality'].includes(security)))
  check(!q.get('encryption') || q.get('encryption') === 'none')
  check(!q.get('headerType') || q.get('headerType') === 'none')
  check(!q.get('mode') || q.get('mode') === 'gun')
  check((!q.get('pbk') && !q.get('sid') && !q.get('spx')) || security === 'reality')
  check(!password || type === 'hysteria2')
  return { ...item, name: name || q.get('remarks') || '', tls: security !== 'none',
    uuid: type === 'vless' ? user : undefined, password: password ? user + ':' + password : user,
    sni: q.get('sni') || q.get('peer'), alpn: q.get('alpn'), 'client-fingerprint': q.get('fp'),
    'skip-cert-verify': q.get('insecure') ?? q.get('allowInsecure') ?? undefined,
    'reality-opts': security === 'reality' ? { 'public-key': q.get('pbk'), 'short-id': q.get('sid') } : undefined,
    network: q.get('type') || 'tcp', flow: q.get('flow'), obfs: q.get('obfs'), 'obfs-password': q.get('obfs-password'),
    'ws-opts': { path: q.get('path'), headers: { Host: q.get('host') } },
    'grpc-opts': { 'grpc-service-name': q.get('serviceName') } }
}

function tlsOptions(p, type) {
  const required = type === 'hysteria2' || type === 'trojan'
  if (required && p.tls !== undefined) check(flag(p.tls))
  check(!p.servername || !p.sni || p.servername === p.sni)
  const sni = p.servername || p.sni
  const fp = p['client-fingerprint']
  const reality = p['reality-opts']
  const insecure = flag(p['skip-cert-verify'])
  if (!required && !flag(p.tls)) {
    check(!reality && !insecure && !sni && !p.alpn && !fp)
    return
  }
  const tls = { enabled: true }
  if (sni) tls.server_name = host(sni)
  if (insecure) tls.insecure = true
  if (p.alpn) {
    const list = Array.isArray(p.alpn) ? p.alpn : field(p.alpn).split(',')
    check(list.length <= 12)
    if (list.length) tls.alpn = list.map(s => field(s.trim(), 128))
  }
  if (fp) {
    check(type !== 'hysteria2' && ['chrome', 'firefox', 'edge', 'safari', 'ios', 'android', 'random', 'randomized'].includes(fp))
    tls.utls = { enabled: true, fingerprint: fp }
  }
  if (reality) {
    const key = reality['public-key']
    const sid = reality['short-id'] || ''
    check(type === 'vless' && !insecure && sni && typeof key === 'string' && typeof sid === 'string')
    check(/^[a-zA-Z0-9_-]{43}$/.test(key) && /^(?:[a-fA-F0-9]{2}){0,8}$/.test(sid))
    tls.utls ??= { enabled: true, fingerprint: 'chrome' }
    tls.reality = { enabled: true, public_key: key, short_id: sid }
  }
  return tls
}

function transportOptions(p) {
  const network = p.network || 'tcp'
  if (network === 'tcp') return
  if (network === 'grpc') {
    const grpc = p['grpc-opts'] || {}
    check(Object.keys(grpc).every(k => k === 'grpc-service-name'))
    return { type: 'grpc', service_name: field(grpc['grpc-service-name']) }
  }
  check(network === 'ws')
  const ws = p['ws-opts'] || {}
  check(Object.keys(ws).every(k => ['headers', 'path', 'max-early-data', 'early-data-header-name'].includes(k)))
  const headers = ws.headers || p['ws-headers'] || {}
  check(Object.keys(headers).every(k => k === 'Host' || k === 'host'))
  check(!headers.Host || !headers.host || headers.Host === headers.host)
  const name = headers.Host || headers.host
  const out = { type: 'ws', path: field(ws.path || p['ws-path'] || '/') }
  check(out.path.startsWith('/'))
  if (name) out.headers = { Host: field(name, 265) }
  if (ws['max-early-data']) out.max_early_data = number(ws['max-early-data'], 0)
  if (ws['early-data-header-name']) out.early_data_header_name = field(ws['early-data-header-name'], 128)
  return out
}

// A single normalized node has only sing-box fields. This allows both
// exporters to use exactly the same credentials and TLS/transport decisions.
function outbound(p) {
  const type = p.type === 'hy2' ? 'hysteria2' : p.type
  check(SUPPORTED.has(type))
  check(!p.plugin && !p.fingerprint && !p.certificate && !p['private-key'] && !p['ech-opts'] &&
    !p.security && !p.reality && !p['tls-opts'] && !p['tls-fingerprint'] && !p['ca-str'] && !p.ca &&
    !p.ech && !p['client-certificate'] && !p['client-key'] && !p.pinSHA256 && !p['certificate-pins'] &&
    !p['dialer-proxy'] && (!p['ip-version'] || p['ip-version'] === 'dual') && !p['packet-encoding'] && !p['port-hopping'] &&
    !flag(p['udp-over-tcp']) && !flag(p.smux?.enabled))
  check(type === 'hysteria2' || (p.ports === undefined && p['hop-interval'] === undefined))
  const ranges = p.ports === undefined ? undefined : hoppingPorts(p.ports)
  const port = number(p.port ?? ranges?.[0].split(':')[0])
  const node = {
    type: type === 'ss' ? 'shadowsocks' : type,
    tag: field(p.name || type + '-' + port, 256),
    server: host(p.server),
    server_port: port,
  }
  // A previously exported, nested status marker is never a real proxy.
  check(node.server !== 'sync.invalid' && !node.tag.startsWith('仅展示 · UID '))
  if (p.udp !== undefined && !flag(p.udp)) node.network = 'tcp'
  if (type === 'ss') {
    check(METHODS.test(field(p.cipher, 64)) && !flag(p.tls) && !p['reality-opts'] && !p.network && !p.sni && !p.servername)
    node.method = p.cipher
    node.password = field(p.password)
    if (node.method.startsWith('2022-')) {
      for (const key of node.password.split(':')) {
        const bytes = Buffer.from(key, 'base64')
        check(bytes.length === (node.method.includes('128') ? 16 : 32) && bytes.toString('base64') === key)
      }
    }
    return node
  }
  const tls = tlsOptions(p, type)
  if (tls) node.tls = tls
  if (type === 'vmess' || type === 'vless') {
    check(/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(field(p.uuid)))
    node.uuid = p.uuid
    if (type === 'vmess') {
      node.alter_id = number(p.alterId ?? 0, 0)
      node.security = p.cipher || 'auto'
      check(['auto', 'aes-128-gcm', 'chacha20-poly1305', 'none', 'zero'].includes(node.security))
    } else {
      check(!p.encryption || p.encryption === 'none')
      if (p.flow) {
        check(p.flow === 'xtls-rprx-vision' && tls && (!p.network || p.network === 'tcp'))
        node.flow = p.flow
      }
    }
  } else node.password = field(p.password)
  if (type === 'hysteria2') {
    check(!p.network || p.network === 'tcp')
    if (ranges) node.server_ports = ranges
    if (p['hop-interval'] !== undefined) {
      const interval = /^(\d{1,8})s?(?:-(\d{1,8})s?)?$/.exec(field(p['hop-interval'], 20))
      check(ranges && interval)
      const start = number(interval[1], 5, 99999999)
      node.hop_interval = start + 's'
      if (interval[2]) node.hop_interval_max = number(interval[2], start + 1, 99999999) + 's'
    }
    if (p.obfs) {
      check(p.obfs === 'salamander')
      node.obfs = { type: p.obfs, password: field(p['obfs-password']) }
    } else check(!p['obfs-password'])
    for (const speed of ['up', 'down']) {
      if (p[speed] && p[speed] !== '0') {
        const rate = /^(\d+)(?:\s*mbps)?$/i.exec(p[speed])
        check(rate)
        node[speed + '_mbps'] = number(rate[1], 1, 1000000)
      }
    }
  } else {
    const transport = transportOptions(p)
    if (transport) node.transport = transport
  }
  return node
}

function shadowLink(node) {
  const { server, server_port: port, tag, tls, transport: t } = node
  // Hysteria's URI scheme encodes all ports in the authority. It defines
  // no hop interval, so receiving clients choose their own interval.
  const addr = (server.includes(':') ? '[' + server + ']' : server) + ':' +
    (node.server_ports ? multiPort(node.server_ports) : port)
  const label = '#' + encodeURIComponent(tag)
  if (node.type === 'shadowsocks') {
    const user = node.method.startsWith('2022-') ? node.method + ':' + encodeURIComponent(node.password)
      : Buffer.from(node.method + ':' + node.password).toString('base64url')
    return 'ss://' + user + '@' + addr + label
  }
  // Do not omit WebSocket early-data options in URI exports.
  check(!t?.max_early_data && !t?.early_data_header_name)
  if (node.type === 'vmess') {
    const p = { v: '2', ps: tag, add: server, port: String(port), id: node.uuid,
      aid: String(node.alter_id), scy: node.security, type: 'none', net: t?.type || 'tcp',
      host: t?.headers?.Host || '', path: t?.path || t?.service_name || '', tls: tls ? 'tls' : '',
      sni: tls?.server_name || '', alpn: tls?.alpn?.join(',') || '', fp: tls?.utls?.fingerprint || '' }
    if (tls?.insecure) p.allowInsecure = true
    return 'vmess://' + Buffer.from(JSON.stringify(p)).toString('base64')
  }
  const params = new URLSearchParams()
  if (node.type === 'hysteria2') {
    if (node.obfs) {
      params.set('obfs', node.obfs.type)
      params.set('obfs-password', node.obfs.password)
    }
  } else {
    if (node.type === 'vless') params.set('encryption', 'none')
    if (node.flow) params.set('flow', node.flow)
    params.set('security', tls?.reality ? 'reality' : tls ? 'tls' : 'none')
    params.set('type', t?.type || 'tcp')
    if (t?.headers?.Host) params.set('host', t.headers.Host)
    if (t?.path) params.set('path', t.path)
    if (t?.service_name) params.set('serviceName', t.service_name)
  }
  if (tls?.server_name) params.set('sni', tls.server_name)
  if (tls?.insecure) params.set(node.type === 'hysteria2' ? 'insecure' : 'allowInsecure', '1')
  if (tls?.alpn) params.set('alpn', tls.alpn.join(','))
  if (tls?.utls) params.set('fp', tls.utls.fingerprint)
  if (tls?.reality) {
    params.set('pbk', tls.reality.public_key)
    params.set('sid', tls.reality.short_id)
  }
  return node.type + '://' + encodeURIComponent(node.uuid || node.password) + '@' + addr +
    (params.size ? '/?' + params.toString().replaceAll('+', '%20') : '') + label
}

export function convert(text) {
  const list = sources(text)
  const lastSuffix = new Map()
  const names = new Set([selector, direct, 'GLOBAL', 'DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE', '同步状态（仅展示）'])
  const nodes = [], links = []
  for (const entry of list) {
    try {
      const n = outbound(typeof entry === 'string' ? parseLink(entry) : entry)
      const base = n.tag
      let index = lastSuffix.get(base) || 1
      while (names.has(n.tag)) n.tag = base + ' (' + ++index + ')'
      lastSuffix.set(base, index)
      names.add(n.tag)
      nodes.push(n)
      links.push(shadowLink(n))
    } catch {
      // Per-node rejection is counted. Never include provider text, URL
      // credentials, parser messages or partial config in a response.
    }
  }
  if (!nodes.length) throw new Error(unsupported)
  return { total: list.length, nodes, links }
}

export function validateProvider(text) {
  const { total, nodes, links } = convert(text)
  return { total, shadowrocket: links.length, singbox: nodes.length }
}

export function buildShadowrocketSubscription(text, statusBase64 = '') {
  const { links } = convert(text)
  if (!links.length) throw new Error(unsupported)
  if (statusBase64) {
    const status = decode(statusBase64)
    check(/^ss:\/\/[A-Za-z0-9_-]+@sync\.invalid:1#[^ \r\n]+$/.test(status))
    links.push(status)
  }
  return Buffer.from(links.join('\n')).toString('base64')
}

// Group only by identical action and exact TCP port. Combining distinct
// ports and domains in one rule would incorrectly route their cross product.
function routeRules(rules) {
  const groups = new Map()
  for (const { host, port, path } of rules) {
    check(path === 'DIRECT' || path === 'PROXY')
    check(typeof host === 'string' && /^[a-z0-9.-]+$/.test(host) && Number.isInteger(port) && port >= 1 && port <= 65535)
    const key = path + port
    if (!groups.has(key)) groups.set(key, { network: 'tcp', port, domain: [],
      action: 'route', outbound: path === 'DIRECT' ? direct : selector })
    groups.get(key).domain.push(host)
  }
  return [
    { port: 53, action: 'hijack-dns' },
    { action: 'sniff' },
    { protocol: 'dns', action: 'hijack-dns' },
    { domain_suffix: protectedNames, action: 'route', outbound: selector },
    ...groups.values(),
  ]
}

export function buildSingBoxConfig(text, rules = [], statusLabel = '') {
  const { nodes } = convert(text)
  // Mihomo keeps the ignored base port, sing-box specifies exactly one
  // of server_port and server_ports. convert() returns fresh objects.
  for (const node of nodes) if (node.server_ports) delete node.server_port
  const tags = nodes.map(n => n.tag)
  // Keep status outside every routing rule and selectable outbound. A changing
  // receipt must not change the selector tag or the user's selected proxy.
  const outbounds = [
    { type: 'selector', tag: selector, outbounds: tags, default: tags[0] },
    ...nodes,
    { type: 'direct', tag: direct },
  ]
  if (statusLabel) {
    const tag = field(statusLabel, 512)
    check(!outbounds.some(n => n.tag === tag))
    outbounds.push({ type: 'shadowsocks', tag, server: 'sync.invalid', server_port: 1,
      method: 'aes-128-gcm', password: 'display-only' })
  }
  return JSON.stringify({
    log: { level: 'warn' },
    dns: {
      servers: [
        { type: 'local', tag: 'bootstrap' },
        { type: 'fakeip', tag: 'virtual', inet4_range: '198.18.0.0/15', inet6_range: '2001:2::/48' },
      ],
      rules: [{ query_type: ['A', 'AAAA'], action: 'route', server: 'virtual' }],
      final: 'bootstrap',
    },
    inbounds: [{ type: 'tun', tag: 'tun-in', address: ['172.19.0.1/30', 'fdfe:dcba:9876::1/126'],
      auto_route: true, strict_route: true }],
    outbounds,
    route: { auto_detect_interface: true, default_domain_resolver: 'bootstrap',
      rules: routeRules(rules), final: selector },
  })
}
