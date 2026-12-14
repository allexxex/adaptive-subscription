import test from 'node:test'
import assert from 'node:assert/strict'
import { buildMihomoConfig, providerUrl, shadowrocketImport, syncGroupLines, syncProviderLines } from '../src/web/subscription.js'

const root = 'https://rules.example.test:9443/s/' + 'a'.repeat(64) + '/'
const sync = root + 'sync.yaml'
const provider = 'https://a.example.test:8443/p%2Fq?token=x%3Dy&item=01&item=02&v=+a%26b%23c'
const options = {
  subscriptionUrl: provider, providerMinutes: 1440, pullMinutes: 27,
  direct: root + 'direct.yaml', proxy: root + 'proxy.yaml',
}

test('complete config links two account rules and the original provider with independent clocks', () => {
  const config = buildMihomoConfig({ ...options, writeToken: 'never-include-me', password: 'never-include-me' })
  const urls = Array.from(config.matchAll(/^    url: (.+)$/gm), m => JSON.parse(m[1]))
  assert.deepEqual(urls, [provider, sync, options.proxy, options.direct])
  assert.deepEqual(Array.from(config.matchAll(/^    interval: (\d+)$/gm), m => Number(m[1])), [86400, 1620, 1620, 1620])
  assert.equal((config.match(/^    proxy: DIRECT$/gm) || []).length, 4)
  assert.equal((config.match(/^    format: yaml$/gm) || []).length, 2)
  assert.match(config, /^mode: rule$/m)
  assert.match(config, /^  store-selected: false$/m)
  assert.match(config, /health-check:\n      enable: false/)
  assert.match(config, /type: select\n    proxies: \[REJECT\]\n    use: \[original-subscription\]/)
  assert.doesNotMatch(config, /never-include-me|type: (?:url-test|fallback|load-balance)|include-all|external-controller|^proxies:/m)
  const rules = config.split('\nrules:\n')[1].trim().split(/\n +/).map(r => r.slice(2))
  assert.deepEqual(rules, [
    ...['chatgpt.com','openai.com','oaistatic.com','oaiusercontent.com'].map(h => 'DOMAIN-SUFFIX,' + h + ',手选代理组'),
    'RULE-SET,cva-subbridge-proxy,手选代理组,no-resolve',
    'RULE-SET,cva-subbridge-direct,DIRECT,no-resolve',
    'MATCH,手选代理组',
  ])
})

test('status has its own display-only provider and selector, excluded from route choices', () => {
  const config = buildMihomoConfig({ ...options, sync })
  assert.equal(config, buildMihomoConfig(options))
  const [providers, rest] = config.split('\nproxy-groups:\n')
  const [groups, routes] = rest.split('\nrule-providers:\n')
  const statusLines = syncProviderLines(sync, options.pullMinutes)
  assert.deepEqual(statusLines, [
    '  cva-sync-status:', '    type: http', '    url: ' + JSON.stringify(sync),
    '    interval: 1620', '    proxy: DIRECT', '    health-check:', '      enable: false',
  ])
  assert.ok(providers.endsWith(statusLines.join('\n')))
  assert.deepEqual(syncGroupLines(), [
    '  - name: 同步状态（仅展示）', '    type: select', '    use: [cva-sync-status]',
  ])
  assert.deepEqual(groups.split('\n'), [
    '  - name: 手选代理组', '    type: select', '    proxies: [REJECT]',
    '    use: [original-subscription]', ...syncGroupLines(),
  ])
  assert.doesNotMatch(routes, /cva-sync-status|同步状态|sync\.yaml/)
  assert.equal(config.split(sync).length, 2)
})

test('private status links are bound to the current rules and cannot supply selectable nodes', () => {
  const otherAccount = sync.replace('aaaa', 'bbbb')
  for (const url of [otherAccount, sync.replace('rules.example', 'other.example'), null, false, '',
    root + 'sync.txt', root + 'direct.yaml', sync + '?key=x', sync + '#fragment', sync + '\n']) {
    assert.throws(() => buildMihomoConfig({ ...options, sync: url }))
  }
  for (const subscriptionUrl of [sync, otherAccount, root + 'sync.txt', otherAccount + '?type=clash']) {
    assert.throws(() => buildMihomoConfig({ ...options, subscriptionUrl }))
  }
  assert.throws(() => syncProviderLines(root + 'direct.yaml', 30))
  assert.throws(() => syncProviderLines(sync, 0))
})

test('Shadowrocket status uses a separate subscription entry and only accepts sync.txt', () => {
  const url = root + 'sync.txt'
  assert.equal(shadowrocketImport('sync', url), 'shadowrocket://add/' + url)
  assert.throws(() => shadowrocketImport('rules', url))
  for (const invalid of [sync, options.direct, provider, root + 'shadow.conf', url + '?k=v', url + '#frag',
    url.replace('https:', 'http:'), url.replace('/s/', '/s/short/'), url.replace('rules.', 'user:pass@rules.')]) {
    assert.throws(() => shadowrocketImport('sync', invalid))
  }
})

test('signed URL spelling, IPv6, explicit HTTPS ports and nested escapes survive', () => {
  for (const url of [provider, 'https://[2001:db8::1]:1234/a?x=a+b==', 'https://a.example:443/路径?key=a%3Fb%26v=x',
    'https://a.example/%252F?a=1&b=%22%5Cn']) {
    const config = buildMihomoConfig({ ...options, subscriptionUrl: url })
    assert.equal(JSON.parse(config.match(/    url: (.+)/)[1]), url)
    assert.equal(shadowrocketImport('nodes', url), 'shadowrocket://add/' + url)
  }
  assert.equal(shadowrocketImport('rules', root + 'shadow.conf'), 'shadowrocket://config/add/' + root + 'shadow.conf')
})

test('provider input is HTTPS only and rejected values never appear in errors', () => {
  for (const invalid of [null, false, '', 'http://node.test', 'data:text/plain,abc', 'javascript:alert(1)', '//a.test',
    'https:///a.test', 'https://user:pw@a.test', 'https://@a.test', 'https://a.test:0', 'https://a.test:65536',
    'https://a.test:', 'https://a.test:?q=x', 'https://a.test:443.5', 'https://a.test:abc',
    'https://a.test/?tok=secret#x', 'https://a.test/?tok=secret' + String.fromCharCode(10) + 'proxy-groups: []',
    'https://a.test/%0a', 'https://a.test/%0d', 'https://a.test/../secret', 'https://a.test/%2e./secret',
    'https://a.test/%gg', 'https://a.test/"', 'https://a.test/\\fake', 'https://a.test/x y', 'https://a.test/' + 'a'.repeat(8192)]) {
    assert.throws(() => providerUrl(invalid), e => e.message.includes('HTTPS') && !e.message.includes('secret'))
    assert.throws(() => shadowrocketImport('nodes', invalid))
  }
})

test('reject mixed accounts, incomplete credentials and unsafe intervals', () => {
  for (const field of ['providerMinutes','pullMinutes']) {
    for (const n of [0, -1, 43201, 1.2, Infinity, NaN, '2', null, undefined]) {
      assert.throws(() => buildMihomoConfig({ ...options, [field]: n }))
    }
    for (const n of [1,43200]) assert.ok(buildMihomoConfig({ ...options, [field]: n }).includes('interval: ' + n * 60))
  }
  for (const url of [options.proxy.replace('rules.example','wrong.example'), options.proxy.replace('aaaa','bbbb'),
    options.proxy + '?token=1', options.proxy.replace('https:', 'http:'), options.direct]) {
    assert.throws(() => buildMihomoConfig({ ...options, proxy: url }))
  }
  assert.throws(() => buildMihomoConfig({ ...options, subscriptionUrl: options.direct }))
  assert.throws(() => shadowrocketImport('rules', options.proxy))
  assert.throws(() => shadowrocketImport('unknown', options.direct))
})
