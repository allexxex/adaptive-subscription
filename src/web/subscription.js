// Shared with Node acceptance tests. Never fetch, decode, log or persist a
// provider URL here. The browser hands it directly to the selected client.
const protectedNames = ['chatgpt.com', 'openai.com', 'oaistatic.com', 'oaiusercontent.com']
const group = '手选代理组'

export function providerUrl(input) {
  if (typeof input === 'string' && input.length > 8192) throw new Error('HTTPS 订阅链接超过 8192 个字符，请使用完整的短链接。')
  const invalid = () => { throw new Error('请填写完整的 HTTPS 订阅链接，不含空白、账号密码、片段或无效端口。') }
  if (typeof input !== 'string' || !/^https:\/\/[^/?#]/i.test(input) ||
    /[\s\u0000-\u001f\u007f-\u009f\\#<>"\ud800-\udfff]/u.test(input) || /%(?![0-9a-f]{2})|%(?:0a|0d|00)/i.test(input)) invalid()
  const authority = input.slice(8).split(/[/?]/, 1)[0]
  if (authority.includes('@') || authority.includes('%') || authority.endsWith(':')) invalid()
  let url
  try { url = new URL(input) } catch { invalid() }
  if (!url.hostname || url.username || url.password || url.port === '0') invalid()
  // Reject a path that the browser would silently rewrite; otherwise keep
  // signed escapes, repeated parameters, explicit :443 and the original order.
  const rawPath = input.slice(8 + authority.length).split('?', 1)[0]
  if (rawPath.split('/').some(part => /^(?:\.|%2e){1,2}$/i.test(part))) invalid()
  return input
}

function interval(minutes) {
  if (!Number.isInteger(minutes) || minutes < 1 || minutes > 43200) throw new Error('更新周期应为 1 至 43200 的整数分钟。')
  return minutes * 60
}

function ruleRoot(input, file) {
  const invalid = () => { throw new Error('规则链接无效，请重新验证密码。') }
  if (typeof input !== 'string') invalid()
  let url
  try { url = new URL(input) } catch { invalid() }
  const local = url.protocol === 'http:' && ['127.0.0.1', '[::1]'].includes(url.hostname)
  if (!local && url.protocol !== 'https:') invalid()
  const token = /^\/s\/([A-Za-z0-9_-]{32,256})\//.exec(url.pathname)?.[1]
  const root = url.origin + '/s/' + token + '/'
  if (!token || input !== root + file) invalid()
  return root
}

export function syncProviderLines(syncUrl, pullMinutes) {
  ruleRoot(syncUrl, 'sync.yaml')
  return [
    '  cva-sync-status:',
    '    type: http',
    '    url: ' + JSON.stringify(syncUrl),
    '    interval: ' + interval(pullMinutes),
    '    proxy: DIRECT',
    '    health-check:',
    '      enable: false',
  ]
}

export function syncGroupLines() {
  return [
    '  - name: 同步状态（仅展示）',
    '    type: select',
    '    use: [cva-sync-status]',
  ]
}

export function buildMihomoConfig({ subscriptionUrl, providerMinutes, pullMinutes, proxy, direct, sync }) {
  const original = providerUrl(subscriptionUrl)
  const root = ruleRoot(proxy, 'proxy.yaml')
  const status = sync === undefined ? root + 'sync.yaml' : sync
  if (ruleRoot(direct, 'direct.yaml') !== root || status !== root + 'sync.yaml') {
    throw new Error('规则与同步状态链接必须来自同一个账号。')
  }
  // A status link must never be mistaken for the user's selectable nodes.
  const source = new URL(original)
  if (source.href.startsWith(root) || /^\/s\/[A-Za-z0-9_-]{32,256}\/sync\.(?:yaml|txt)$/.test(source.pathname)) {
    throw new Error('请使用机场的节点订阅地址，不能使用规则或同步状态链接。')
  }
  const pull = interval(pullMinutes)
  // Omitting explicit cache paths lets Mihomo derive distinct filenames
  // from the URLs. A selector falls back to its FIRST entry if a selected
  // node disappears. Keep that entry REJECT, never a provider node.
  // Do not restore a cached group selection from another profile/account.
  const lines = [
    '# 私有配置。含机场订阅和只读规则地址，请勿分享。',
    '# 首次导入后，请在「手选代理组」选择一个具体节点。',
    'mode: rule',
    'allow-lan: false',
    'profile:',
    '  store-selected: false',
    'proxy-providers:',
    '  original-subscription:',
    '    type: http',
    '    url: ' + JSON.stringify(original),
    '    interval: ' + interval(providerMinutes),
    '    proxy: DIRECT',
    '    health-check:',
    '      enable: false',
    ...syncProviderLines(status, pullMinutes),
    'proxy-groups:',
    '  - name: ' + group,
    '    type: select',
    '    proxies: [REJECT]',
    '    use: [original-subscription]',
    ...syncGroupLines(),
    'rule-providers:',
  ]
  for (const [name, url] of [['proxy', proxy], ['direct', direct]]) {
    lines.push('  cva-subbridge-' + name + ':', '    type: http', '    behavior: classical',
      '    format: yaml', '    url: ' + JSON.stringify(url), '    interval: ' + pull, '    proxy: DIRECT')
  }
  lines.push('rules:',
    ...protectedNames.map(name => '  - DOMAIN-SUFFIX,' + name + ',' + group),
    '  - RULE-SET,cva-subbridge-proxy,' + group + ',no-resolve',
    '  - RULE-SET,cva-subbridge-direct,DIRECT,no-resolve',
    '  - MATCH,' + group, '')
  return lines.join('\n')
}

export function shadowrocketImport(kind, url) {
  if (kind === 'nodes') return 'shadowrocket://add/' + providerUrl(url)
  if (kind === 'sync') {
    ruleRoot(url, 'sync.txt')
    return 'shadowrocket://add/' + url
  }
  if (kind !== 'rules') throw new Error('请选择节点订阅、同步状态或远程配置。')
  ruleRoot(url, 'shadow.conf')
  return 'shadowrocket://config/add/' + url
}
