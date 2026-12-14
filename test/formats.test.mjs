import test from 'node:test'
import assert from 'node:assert/strict'
import { Buffer } from 'node:buffer'
import { spawnSync } from 'node:child_process'
import { parse } from 'yaml'
import { buildClash } from '../src/clash.mjs'
import { buildShadowrocketSubscription, buildSingBoxConfig, validateProvider } from '../src/formats.mjs'
import { renderSync } from '../src/sync.mjs'

const uuid = 'e8b43234-0f5f-4558-b2e4-a735c446ecfd'
const publicKey = Buffer.alloc(32, 1).toString('base64url')
const fixture = `proxies:
  - name: "香港 HY2"
    type: hysteria2
    server: hy.example.test
    port: 2083
    password: "password @/:+"
    sni: sni.example.test
    alpn: [h3]
    skip-cert-verify: false
    obfs: salamander
    obfs-password: "secret +%"
  - name: "澳洲 VMess"
    type: vmess
    server: 192.0.2.10
    port: "443"
    uuid: ${uuid}
    alterId: 0
    cipher: auto
    network: ws
    tls: true
    servername: front.example.test
    ws-opts:
      path: /ws?token=abc
      headers:
        Host: edge.example.test
  - { name: VLESS, type: vless, server: reality.example.test, port: 443, uuid: ${uuid}, tls: true, servername: front.example.test, flow: xtls-rprx-vision, client-fingerprint: chrome, reality-opts: { public-key: ${publicKey}, short-id: 01020304 } }
  - { name: SS, type: ss, server: "2001:db8::1", port: 443, cipher: aes-128-gcm, password: 00123 }
  - { name: Trojan, type: trojan, server: node.example.test, port: 443, password: "a?+b/c@token", sni: api.example.test, network: grpc, grpc-opts: { grpc-service-name: "x+y" } }
rules:
  - MATCH,DIRECT
`
const rules = [
  { host: 'a.example.test', port: 443, path: 'DIRECT' },
  { host: 'b.example.test', port: 443, path: 'DIRECT' },
  { host: 'c.example.test', port: 80, path: 'DIRECT' },
  { host: 'c.example.test', port: 443, path: 'PROXY' },
]
const label = '仅展示 · UID 123456ABCDEF · 待首次同步'

const b64 = s => Buffer.from(s).toString('base64')
const plain = s => Buffer.from(s, 'base64').toString('utf8')
const sing = input => JSON.parse(buildSingBoxConfig(input, rules, label))
const clash = input => parse(buildClash(input, label, '    - DOMAIN-SUFFIX,openai.com', ''))
const hopping = fixture.replace('port: 2083', 'port: 2083\n    ports: 5000-6000\n    hop-interval: 17')
const hoppingLink = 'hy2://user:p%40ss@[2001:db8::1]:443,6000-6010,8443/?sni=hy.example.test&obfs=salamander&obfs-password=A%2BB#hy'

test('Hysteria2 ports override the nominal port without dropping Salamander or TLS', () => {
  assert.deepEqual(validateProvider(hopping), { total: 5, shadowrocket: 5, singbox: 5 })
  const hy = sing(hopping).outbounds[1]
  assert.deepEqual(hy.server_ports, ['5000:6000'])
  assert.ok(!('server_port' in hy))
  assert.equal(hy.hop_interval, '17s')
  assert.deepEqual(hy.obfs, { type: 'salamander', password: 'secret +%' })
  assert.equal(hy.tls.server_name, 'sni.example.test')
  const p = clash(hopping).proxies[0]
  assert.equal(p.port, 2083)
  assert.equal(p.ports, '5000-6000')
  assert.equal(p['hop-interval'], 17)
  assert.equal(p['obfs-password'], 'secret +%')
  const links = plain(buildShadowrocketSubscription(hopping))
  assert.match(links, /^hysteria2:\/\/password%20%40%2F%3A%2B@hy\.example\.test:5000-6000\/\?obfs=salamander&obfs-password=secret%20%2B%25/)
  // The official share URI lacks an interval field, so the next client
  // uses its own default and still gets all ports and security options.
  const { hop_interval, ...shared } = hy
  assert.deepEqual(sing(links).outbounds[1], shared)
  const noBase = hopping.replace('    port: 2083\n', '').replace('    hop-interval: 17\n', '')
  assert.equal(clash(noBase).proxies[0].port, 5000)
  assert.deepEqual(sing(noBase).outbounds[1], shared)
  const variable = hopping.replace('hop-interval: 17', 'hop-interval: 15-30')
  assert.equal(clash(variable).proxies[0]['hop-interval'], '15-30')
  assert.equal(sing(variable).outbounds[1].hop_interval, '15s')
  assert.equal(sing(variable).outbounds[1].hop_interval_max, '30s')
})

test('Hysteria2 multi-port URI handles IPv6, userpass, mixed ranges and invalid port lists', () => {
  const node = sing(b64(hoppingLink)).outbounds[1]
  assert.deepEqual(node.server_ports, ['443:443', '6000:6010', '8443:8443'])
  assert.equal(node.server, '2001:db8::1')
  assert.equal(node.password, 'user:p@ss')
  assert.deepEqual(node.obfs, { type: 'salamander', password: 'A+B' })
  assert.deepEqual(sing(buildShadowrocketSubscription(hoppingLink)).outbounds[1], node)
  assert.equal(clash(hoppingLink).proxies[0].ports, '443,6000-6010,8443')
  const query = hoppingLink.replace('443,6000-6010,8443/?', '2083/?mport=443%2C6000-6010%2C8443&hopInterval=17s&')
  assert.deepEqual(sing(query).outbounds[1], { ...node, hop_interval: '17s' })
  for (const bad of ['0,443', '99999-99999', '443,', ',443', '443,,444', '1-65535,1-65535', '1234-1230', '443-443-444', '-443', '443-any']) {
    assert.throws(() => validateProvider(hoppingLink.replace('443,6000-6010,8443', bad)), /未找到可安全转换/)
  }
  for (const bad of ['mport=1-2', 'ports=1-2', 'hopInterval=0', 'hop-interval=60-30', 'hop-interval=abc']) {
    assert.throws(() => validateProvider(hoppingLink.replace('?', '?' + bad + '&')), /未找到可安全转换/)
  }
})

test('duplicate labels pick stable suffixes even when a literal next suffix already exists', () => {
  const link = 'trojan://fake@edge.example.test:443#same'
  const input = [link + '%20(2)', ...Array(999).fill(link)].join('\n')
  const names = sing(input).outbounds[0].outbounds
  assert.deepEqual(names.slice(0, 4), ['same (2)', 'same', 'same (3)', 'same (4)'])
  assert.equal(names.at(-1), 'same (1000)')
  assert.equal(new Set(names).size, 1000)
})

test('YAML proxies convert HY2, VMess WS + TLS, VLESS Reality, SS and Trojan without provider rules', () => {
  assert.deepEqual(validateProvider(fixture), { total: 5, shadowrocket: 5, singbox: 5 })
  const config = sing(fixture)
  const [select, hy, vmess, vless, ss, trojan, direct, marker] = config.outbounds
  assert.equal(config.inbounds.length, 1)
  assert.equal(config.inbounds[0].type, 'tun')
  assert.equal(config.inbounds[0].auto_route, true)
  assert.equal(config.route.auto_detect_interface, true)
  assert.equal(config.route.final, select.tag)
  assert.deepEqual(select.outbounds, [hy.tag, vmess.tag, vless.tag, ss.tag, trojan.tag])
  assert.equal(direct.type, 'direct')
  assert.equal(marker.tag, label)
  assert.equal(marker.server, 'sync.invalid')
  assert.equal(hy.server_port, 2083)
  assert.equal(hy.password, 'password @/:+')
  assert.deepEqual(hy.obfs, { type: 'salamander', password: 'secret +%' })
  assert.deepEqual(hy.tls, { enabled: true, server_name: 'sni.example.test', alpn: ['h3'] })
  assert.equal(vmess.uuid, uuid)
  assert.deepEqual(vmess.tls, { enabled: true, server_name: 'front.example.test' })
  assert.deepEqual(vmess.transport, { type: 'ws', path: '/ws?token=abc', headers: { Host: 'edge.example.test' } })
  assert.equal(vless.flow, 'xtls-rprx-vision')
  assert.deepEqual(vless.tls.reality, { enabled: true, public_key: publicKey, short_id: '01020304' })
  assert.deepEqual(vless.tls.utls, { enabled: true, fingerprint: 'chrome' })
  assert.equal(ss.server, '2001:db8::1')
  assert.equal(ss.password, '00123')
  assert.deepEqual(trojan.transport, { type: 'grpc', service_name: 'x+y' })
  assert.equal(trojan.password, 'a?+b/c@token')
  assert.equal(trojan.tls.server_name, 'api.example.test')
})

test('routing protects domains first and does not mix ports, domains or networks', () => {
  const cfg = sing(fixture)
  const [selector] = cfg.outbounds
  const r = cfg.route.rules
  assert.ok(r.some(x => x.action === 'sniff'))
  assert.ok(r.some(x => x.action === 'hijack-dns'))
  const protectedRule = r.find(x => x.domain_suffix)
  assert.deepEqual(protectedRule.domain_suffix.toSorted(), ['chatgpt.com', 'oaiusercontent.com', 'oaistatic.com', 'openai.com'].toSorted())
  assert.equal(protectedRule.outbound, selector.tag)
  assert.deepEqual(r.filter(x => x.domain).map(x => [x.network, x.port, x.domain, x.outbound]), [
    ['tcp', 443, ['a.example.test', 'b.example.test'], 'direct'],
    ['tcp', 80, ['c.example.test'], 'direct'],
    ['tcp', 443, ['c.example.test'], selector.tag],
  ])
  assert.equal(sing(fixture).route.final, selector.tag)
  assert.equal(JSON.parse(buildSingBoxConfig(fixture)).route.rules.some(x => x.domain), false)
  assert.ok(!JSON.stringify(cfg).includes('MATCH,DIRECT'))
})

test('Shadowrocket Base64 and plain text preserve fields, Unicode, URI escapes and independent display node', () => {
  const encoded = buildShadowrocketSubscription(fixture)
  const links = plain(encoded)
  assert.deepEqual(links.split('\n').map(s => s.split(':')[0]), ['hysteria2', 'vmess', 'vless', 'ss', 'trojan'])
  const hy = new URL(links.split('\n')[0])
  assert.equal(decodeURIComponent(hy.username), 'password @/:+')
  assert.equal(hy.searchParams.get('obfs-password'), 'secret +%')
  assert.equal(decodeURIComponent(hy.hash.slice(1)), '香港 HY2')
  assert.deepEqual(sing(links), sing(fixture))
  assert.deepEqual(sing(encoded), sing(fixture))
  assert.deepEqual(sing(encoded.match(/.{1,60}/g).join('\r\n')), sing(fixture))
  const marker = renderSync('sync.txt', 'c'.repeat(32), { version: '0', count: 0 })
  assert.equal(plain(buildShadowrocketSubscription(encoded, marker)), links + '\n' + plain(marker))
  assert.throws(() => buildShadowrocketSubscription(encoded, b64('ss://unexpected@not.invalid:1#bad')))
})

test('SIP002 and legacy SS user info, IPv6, comments, conflicting selector names and stale labels', () => {
  const raw = 'aes-256-gcm:fake:password'
  const list = [
    '# comment', 'ss://' + b64(raw + '@example.test:1080') + '#direct',
    'ss://' + b64(raw) + '@[2001:db8::1]:1080#direct',
    'ss://aes-256-gcm:fake%3Apassword@example.test:1080#direct',
  ].join('\r\n')
  const cfg = sing(list)
  assert.equal(new Set(cfg.outbounds.map(n => n.tag)).size, cfg.outbounds.length)
  for (const ss of cfg.outbounds.slice(1, 4)) assert.equal(ss.password, 'fake:password')
  assert.equal(cfg.outbounds[2].server, '2001:db8::1')
  const second = JSON.parse(buildSingBoxConfig(list, [], '新状态'))
  assert.deepEqual(cfg.outbounds[0], second.outbounds[0])
})

test('nested display nodes cannot become proxies and unsupported fields are never dropped to change TLS', () => {
  const marker = renderSync('sync.txt', 'f'.repeat(32), { version: '0', count: 0 })
  const ok = 'trojan://abc@edge.example.test:443?security=tls#edge'
  const input = plain(marker) + '\n' + ok
  assert.deepEqual(validateProvider(input), { total: 2, singbox: 1, shadowrocket: 1 })
  const profile = sing(input)
  assert.deepEqual(profile.outbounds[0].outbounds, ['edge'])
  assert.equal(profile.outbounds.filter(n => n.server === 'sync.invalid').length, 1)
  assert.equal(plain(buildShadowrocketSubscription(input, marker)).split('\n').length, 2)
  for (const extra of ['plugin: v2ray-plugin', 'fingerprint: secret', 'security: tls', 'server-name: secret, tls: true',
    'reality-opts: {}', 'ech-opts: {}', 'ca-str: secret', 'private-key: secret']) {
    assert.throws(() => validateProvider('proxies:\n  - {type: ss, name: n, server: s.test, port: 443, password: pass, cipher: aes-128-gcm, ' + extra + '}'), /未找到可安全转换/)
  }
  for (const wrong of [marker, ok.replace('security=tls', 'insecure=1&allowInsecure=0'),
    ok.replace('security=tls', 'security=tls&obfs=salamander'),
    'ss://aes-256-gcm:pass@test.example:443?security=tls']) {
    assert.throws(() => validateProvider(wrong), /未找到可安全转换/)
  }
})

test('only unrepresentable target formats are excluded, without losing early data in supported clients', () => {
  const early = 'proxies:\n  - {name: e, type: vmess, server: a.test, port: 443, uuid: ' + uuid +
    ', cipher: auto, tls: true, network: ws, ws-opts: {path: /early, max-early-data: 1024, early-data-header-name: Sec-WebSocket-Protocol}}'
  assert.deepEqual(validateProvider(early), { total: 1, singbox: 1, shadowrocket: 0 })
  assert.equal(sing(early).outbounds[1].transport.max_early_data, 1024)
  assert.throws(() => buildShadowrocketSubscription(early), /未找到可安全转换/)
})

test('mixed unsupported transports and invalid server settings are counted, never downgraded or leaked', () => {
  const list = [
    'hy2://fake-pass@hy.example.test:443?sni=hy.example.test&insecure=1#test',
    'trojan://secret@test.example:443?security=none',
    'vless://' + uuid + '@test.example:443?security=reality&sni=example.test',
    'vless://' + uuid + '@test.example:443?type=xhttp&security=tls',
    'ss://aes-256-gcm:secret@example.test:1080/?plugin=untrusted',
    'hysteria2://secret@bad.test:99999',
    'hysteria2://secret@bad.test:443?pinSHA256=not-supported',
    'trojan://secret@bad.test:443?sni=x%0D%0AHost%3Abad',
  ]
  assert.deepEqual(validateProvider(list.join('\n')), { total: 8, singbox: 1, shadowrocket: 1 })
  const cfg = sing(list.join('\n'))
  assert.equal(cfg.outbounds[1].tls.insecure, true)
  assert.ok(!JSON.stringify(cfg).includes('secret'))
  assert.ok(!plain(buildShadowrocketSubscription(list.join('\n'))).includes('secret'))
  for (const item of [...list.slice(1), '', 'not a subscription', 'proxies: [secret', 'proxies: []', '<html>secret</html>',
    'proxies:\n  - !!js/function secret', 'proxies: &x [*x]', 'A'.repeat(1024 * 1024 + 1),
    Array(1001).fill(list[0]).join('\n')]) {
    assert.throws(() => validateProvider(item), e => !/secret|example\.test|fake-pass|hy2:/.test(e.message))
  }
})

test('sing-box validates all generated profile forms with the actual release CLI', {
  skip: !process.env.SING_BOX_BINARY && 'Set SING_BOX_BINARY to an official sing-box executable',
}, () => {
  const encoded = buildShadowrocketSubscription(fixture)
  for (const input of [fixture, encoded, plain(encoded), hopping, hoppingLink]) {
    const profile = buildSingBoxConfig(input, rules, label)
    const r = spawnSync(process.env.SING_BOX_BINARY, ['check', '-c', 'stdin'], { input: profile, encoding: 'utf8', windowsHide: true, timeout: 30000 })
    assert.equal(r.status, 0, 'sing-box check rejected a synthetic profile')
  }
})

test('sing-box routes by exact host and port using disposable loopback listeners only', {
  skip: !process.env.SING_BOX_BINARY && 'Set SING_BOX_BINARY to an official sing-box executable',
  timeout: 20000,
}, async t => {
  const { spawn } = await import('node:child_process')
  const { createServer, get } = await import('node:http')
  const { once } = await import('node:events')
  const { setTimeout: pause } = await import('node:timers/promises')
  const loopback = '127.0.0.1'
  const hits = []
  async function serve(label) {
    const server = createServer((req, res) => {
      hits.push([label, req.url])
      res.end(label)
    })
    server.listen(0, loopback)
    await once(server, 'listening')
    t.after(() => { server.closeAllConnections(); server.close() })
    return server
  }
  const origin = await serve('direct')
  const peer = await serve('proxy')
  const inlet = await serve('reserved')
  const ss = await serve('reserved')
  const mixedPort = inlet.address().port, ssPort = ss.address().port
  const host = 'direct.example.test'
  const target = origin.address().port
  const profile = JSON.parse(buildSingBoxConfig('ss://' + b64('aes-128-gcm:local-test') + '@' +
    loopback + ':' + ssPort + '#probe', [{ host, port: target, path: 'DIRECT' }]))
  // Never run the TUN from the generated profile. Only the listener and DNS
  // fixture change. A loopback SS peer records the route taken by each request.
  profile.dns = { servers: [{ type: 'hosts', tag: 'bootstrap', predefined: { [host]: loopback } }] }
  profile.inbounds = [
    { type: 'mixed', tag: 'test-in', listen: loopback, listen_port: mixedPort },
    { type: 'shadowsocks', tag: 'test-ss', listen: loopback, listen_port: ssPort,
      method: 'aes-128-gcm', password: 'local-test', network: 'tcp' },
  ]
  profile.route.auto_detect_interface = false
  profile.route.rules.unshift({ inbound: 'test-ss', action: 'route', outbound: 'direct',
    override_address: loopback, override_port: peer.address().port })
  function fetchThroughProxy(hostname, port, path) {
    return new Promise((resolve, reject) => {
      const authority = hostname + ':' + port
      get({ host: loopback, port: mixedPort, path: 'http://' + authority + path,
        headers: { Host: authority, Connection: 'close' }, agent: false, signal: AbortSignal.timeout(3000) },
      response => {
        let body = ''
        response.on('data', chunk => { body += chunk })
        response.on('end', () => resolve(body))
        response.on('error', reject)
      }).on('error', reject)
    })
  }
  await Promise.all([inlet, ss].map(s => new Promise(resolve => s.close(resolve))))
  const server = spawn(process.env.SING_BOX_BINARY, ['run', '-c', 'stdin'], {
    windowsHide: true, stdio: ['pipe', 'ignore', 'pipe'],
  })
  server.stderr.resume()
  server.stdin.on('error', () => {})
  t.after(async () => {
    if (server.exitCode !== null || server.signalCode !== null) return
    const stopped = once(server, 'exit')
    server.kill()
    await stopped
  })
  server.stdin.end(JSON.stringify(profile))
  const until = Date.now() + 4500
  for (;;) {
    try {
      assert.equal(await fetchThroughProxy(host, target, '/one'), 'direct')
      break
    } catch (error) {
      if (error.code !== 'ECONNREFUSED' || Date.now() > until || server.exitCode !== null) throw error
      await pause(80)
    }
  }
  assert.equal(await fetchThroughProxy(host, 1234, '/two'), 'proxy')
  assert.equal(await fetchThroughProxy('other.example.test', target, '/three'), 'proxy')
  assert.deepEqual(hits, [['direct', '/one'], ['proxy', '/two'], ['proxy', '/three']])
})
