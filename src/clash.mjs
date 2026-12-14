import { convert, multiPort } from './formats.mjs'

// Emit only normalized proxy options. The provider's rules, scripts, local
// listener settings and provider URLs must never reach the generated profile.
function proxy({ type, tag, server, server_port, tls, transport: t, ...node }) {
  const p = { name: tag, type: type === 'shadowsocks' ? 'ss' : type, server, port: server_port, udp: node.network !== 'tcp' }
  if (node.password) p.password = node.password
  if (node.uuid) p.uuid = node.uuid
  if (node.method) p.cipher = node.method
  if (type === 'vmess') Object.assign(p, { alterId: node.alter_id, cipher: node.security })
  if (node.flow) p.flow = node.flow
  if (tls) {
    if (node.uuid) p.tls = true
    if (tls.server_name) p[node.uuid ? 'servername' : 'sni'] = tls.server_name
    if (tls.insecure) p['skip-cert-verify'] = true
    if (tls.alpn) p.alpn = tls.alpn
    if (tls.utls) p['client-fingerprint'] = tls.utls.fingerprint
    if (tls.reality) p['reality-opts'] = { 'public-key': tls.reality.public_key, 'short-id': tls.reality.short_id }
  }
  if (t) {
    p.network = t.type
    if (t.type === 'ws') p['ws-opts'] = { path: t.path, headers: t.headers,
      'max-early-data': t.max_early_data, 'early-data-header-name': t.early_data_header_name }
    if (t.type === 'grpc') p['grpc-opts'] = { 'grpc-service-name': t.service_name }
  }
  if (node.obfs) Object.assign(p, { obfs: node.obfs.type, 'obfs-password': node.obfs.password })
  if (node.server_ports) p.ports = multiPort(node.server_ports)
  if (node.hop_interval) {
    const start = Number(node.hop_interval.slice(0, -1))
    p['hop-interval'] = node.hop_interval_max ? start + '-' + node.hop_interval_max.slice(0, -1) : start
  }
  if (node.up_mbps) p.up = node.up_mbps + ' Mbps'
  if (node.down_mbps) p.down = node.down_mbps + ' Mbps'
  return p
}

// JSON flow values protect YAML syntax even for untrusted labels and passwords.
const yaml = value => JSON.stringify(value).replace(/[\u2028\u2029]/g, c => c === '\u2028' ? '\\u2028' : '\\u2029')

export function buildClash(text, label, proxyRules, directRules) {
  const proxies = convert(text).nodes.map(proxy)
  const group = '手选代理组'
  const rules = (file, target) => file.split('\n').filter(s => s.startsWith('    - ')).map(s => s.slice(6) + ',' + target)
  const entries = [...rules(proxyRules, group), ...rules(directRules, 'DIRECT'), 'MATCH,' + group]
  if (!entries.some(s => s.startsWith('DOMAIN-SUFFIX,openai.com,'))) throw new Error('Missing protected rules')
  return [
    '# 首次导入请在「手选代理组」选择真实节点。请开启客户端订阅更新。',
    'mode: rule', 'allow-lan: false', 'profile:', '  store-selected: false',
    'proxies:', ...proxies.map(p => '  - ' + yaml(p)), '  - ' + yaml({ name: label, type: 'reject' }),
    'proxy-groups:',
    '  - ' + yaml({ name: group, type: 'select', proxies: ['REJECT', ...proxies.map(p => p.name)] }),
    '  - ' + yaml({ name: '同步状态（仅展示）', type: 'select', proxies: [label] }),
    'rules:', ...entries.map(rule => '  - ' + yaml(rule)), '',
  ].join('\n')
}
