import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import test from 'node:test'
import { randomBytes } from 'node:crypto'
import { mkdtemp, readdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { setTimeout as delay } from 'node:timers/promises'
import { parse } from 'yaml'
import { LocalOrigin, route, signSnapshot } from './local-origin.mjs'

const upstream = 'https://provider.example.org'
const first = upstream + '/one?ticket=fixture%2Bprivate&x=1&x=2'
const second = upstream + '/two'
const password = () => randomBytes(32).toString('hex')
const profile = (source, minutes = 60) => ({ op: 'save', source, minutes })
const files = ['clash.yaml', 'shadow.txt', 'shadow.conf', 'sing-box.json', 'sync.yaml', 'proxy.yaml', 'direct.yaml']

async function local(t) {
  const dir = await mkdtemp(path.join(tmpdir(), 'cva-feed-test-'))
  const origin = new LocalOrigin(process.cwd(), dir, '', '')
  t.after(async () => {
    await origin.stop()
    assert.ok(path.dirname(dir) === path.resolve(tmpdir()) && path.basename(dir).startsWith('cva-feed-test-'))
    await rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 })
  })
  await origin.initialize({ providerFixture: true })
  await origin.start()
  return origin
}

function privateResponse(res) {
  assert.match(res.headers.get('cache-control') || '', /no-store/)
  assert.equal(res.headers.get('access-control-allow-origin'), null)
  assert.equal(res.headers.get('referrer-policy'), 'no-referrer')
  assert.equal(res.headers.get('location'), null)
  const encoded = [res.body, ...res.headers.values()].join('\n')
  assert.ok(!/provider\.example\.org|fixture%2Bprivate|private-upstream-error/i.test(encoded))
}

async function api(o, session, action, body, expected = 200) {
  const headers = { origin: o.base }
  if (session) {
    headers.cookie = session.cookie
    if (session.csrf) headers['x-csrf-token'] = session.csrf
  }
  const res = await o.request('/api/' + action, {
    method: body === undefined ? 'GET' : 'POST', headers, body: JSON.stringify(body),
  })
  privateResponse(res)
  assert.ok([expected].flat().includes(res.status), action + ' ' + (body?.op || '') + ' HTTP ' + res.status)
  const data = JSON.parse(res.body)
  if (res.status !== 200) assert.ok(!data.url && !data.moduleUrl && !data.configUrl && !data.readToken && !data.writeToken && !data.guard)
  if (action === 'bootstrap' || action === 'accept') {
    const user = { cookie: res.headers.get('set-cookie')?.split(';')[0], password: body.password }
    assert.ok(user.cookie)
    const me = await api(o, user, 'me')
    return { ...user, csrf: me.csrf, id: me.id, uid: me.syncUserId }
  }
  return data
}

async function accounts(o) {
  const admin = await api(o, null, 'bootstrap', { password: password(), bootstrapToken: o.bootstrapToken })
  const username = 'feedguest'
  const { inviteToken } = await api(o, admin, 'invite', { username })
  const guest = await api(o, null, 'accept', { username, inviteToken, password: password() })
  assert.ok(admin.uid && guest.uid && admin.uid !== guest.uid)
  return { admin, guest }
}

async function read(o, url, file = '', ua = '', expected = 200, method = 'GET') {
  const address = new URL(url)
  assert.ok(address.origin === o.base && !address.search && !address.hash)
  const res = await o.request(address.pathname + (file ? '/' + file : ''), {
    method, headers: { 'User-Agent': ua || 'profile-test' },
  })
  privateResponse(res)
  assert.equal(res.status, expected, (file || 'auto') + ' HTTP ' + res.status)
  if (method === 'HEAD' || expected === 404) assert.equal(res.body.length, 0)
  return res.body
}

// Check the actual SQLite profile after stopping Wrangler. Restarting also
// proves the saved link and encrypted source survive a fresh Worker instance.
async function checkStorage(o) {
  await o.stop()
  const entries = await readdir(path.join(o.workdir, 'state'), { withFileTypes: true, recursive: true })
  let profiles = 0
  for (const file of entries) {
    if (!file.isFile() || !file.name.endsWith('.sqlite')) continue
    const db = new DatabaseSync(path.join(file.parentPath, file.name), { readOnly: true })
    try {
      if (!db.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='profile'").get()) continue
      const row = db.prepare('SELECT body FROM profile WHERE id=1').get()
      if (!row || !JSON.parse(row.body).feed) continue
      assert.ok(JSON.parse(row.body).feed.source && !row.body.includes(upstream) && !row.body.includes('fixture%2Bprivate'))
      profiles++
    } finally { db.close() }
  }
  assert.equal(profiles, 2)
  await o.start()
}

test('Shadowrocket rules work without a provider and stay separate from node subscriptions and other accounts',
  { timeout: 120_000 }, async t => {
    const o = await local(t)
    const { admin, guest } = await accounts(o)
    const shadow = (user, status = 200) => api(o, user, 'feed', { op: 'shadow' }, status)
    await shadow(null, 401)
    await shadow({ cookie: admin.cookie }, 403)
    await api(o, admin, 'feed', { op: 'shadow', source: first }, 400)
    const keys = await api(o, admin, 'keys', {})
    const links = await shadow(admin)
    const other = await shadow(guest)
    assert.deepEqual(Object.keys(links).sort(), ['configUrl', 'moduleUrl'])
    assert.ok(links.moduleUrl.startsWith(o.base + '/r/' + admin.id + '_'))
    assert.ok(/_[0-9a-f]{64}\/adaptive\.module$/.test(links.moduleUrl))
    assert.ok(links.configUrl === links.moduleUrl.replace('adaptive.module', 'shadow.conf'))
    assert.ok(links.moduleUrl !== other.moduleUrl && links.configUrl !== other.configUrl)
    assert.ok(!JSON.stringify(links).includes(keys.readToken) && !JSON.stringify(links).includes(keys.writeToken))
    assert.equal((await api(o, admin, 'feed', { op: 'info' })).published, false)
    await api(o, admin, 'settings', { uploadMinutes: 5, pullMinutes: 120 })
    for (const url of Object.values(links)) {
      const head = await o.request(new URL(url).pathname, { method: 'HEAD' })
      privateResponse(head)
      assert.equal(head.status, 200)
      assert.equal(head.body.length, 0)
      assert.match(head.headers.get('content-type'), /^text\/plain; charset=utf-8$/i)
      assert.equal(head.headers.get('profile-update-interval'), '2')
      await read(o, url, '', '', 405, 'POST')
      await read(o, url.replace(admin.id, guest.id), '', '', 404)
    }
    const builtins = ['chatgpt.com', 'oaistatic.com', 'oaiusercontent.com', 'openai.com']
      .map(domain => 'DOMAIN-SUFFIX,' + domain + ',PROXY')
    async function checkRules({ moduleUrl, configUrl }, expected = []) {
      const module = await read(o, moduleUrl)
      const config = await read(o, configUrl, '', 'Shadowrocket/2')
      assert.match(module, /^#!name=.+\n\n\[Rule\]\n/)
      assert.doesNotMatch(module, /\[General\]|\[MITM\]|\[Script\]|FINAL,|update-url|https?:/i)
      assert.deepEqual(module.trimEnd().split('[Rule]\n')[1].split('\n'), [...builtins, ...expected])
      assert.ok(config.includes('[General]\nupdate-url = ' + configUrl + '\n\n[Rule]\n'))
      assert.ok(config.endsWith(module.slice(module.indexOf('[Rule]')) + 'FINAL,PROXY\n'))
      for (const content of [module, config]) {
        assert.ok(!content.includes(keys.readToken) && !content.includes(keys.writeToken))
        assert.doesNotMatch(content, /alpha\.example|subscription\.invalid|\/f\/|\/s\//)
      }
    }
    await checkRules(links)
    const a = await api(o, admin, 'feed', profile(first))
    const root = links.configUrl.slice(0, -'/shadow.conf'.length)
    assert.ok(a.url.replace('/f/', '/r/') !== root)
    await read(o, a.url.replace('/f/', '/r/'), 'shadow.conf', '', 404)
    await read(o, root.replace('/r/', '/f/'), 'shadow.conf', '', 404)
    for (const name of ['', 'shadow.txt', 'clash.yaml', 'sing-box.json', 'proxy.yaml', 'sync.yaml']) {
      await read(o, root, name, 'Shadowrocket/2', 404)
    }
    assert.ok((await shadow(admin)).moduleUrl === links.moduleUrl)
    const rules = [route('alpha.test'), route('beta.test', 'PROXY', 8443)]
    assert.equal((await o.put(signSnapshot(1, rules), { token: keys.writeToken })).status, 204)
    const expected = ['AND,((PROTOCOL,TCP),(DOMAIN,beta.test),(DST-PORT,8443)),PROXY',
      'AND,((PROTOCOL,TCP),(DOMAIN,alpha.test),(DST-PORT,443)),DIRECT']
    await checkRules(links, expected)
    await checkRules(other)
    const config = await read(o, links.configUrl)
    assert.ok((await read(o, keys.shadow)) === config.replace(links.configUrl, keys.shadow))
    assert.ok((await read(o, a.url, 'shadow.conf')) === config.replace(links.configUrl, a.url + '/shadow.conf'))
    await api(o, admin, 'feed', { op: 'delete', password: admin.password })
    await checkRules(links, expected)
    await api(o, admin, 'revoke', { version: '1' })
    await checkRules(links)
    await api(o, admin, 'rotate', { kind: 'write', password: admin.password })
    assert.ok((await shadow(admin)).configUrl === links.configUrl)
    await api(o, admin, 'rotate', { kind: 'read', password: admin.password })
    const renewed = await shadow(admin)
    assert.ok(renewed.configUrl !== links.configUrl && renewed.moduleUrl !== links.moduleUrl)
    await checkRules(renewed)
    await api(o, admin, 'access', { id: guest.id, disabled: true })
    for (const url of [...Object.values(links), ...Object.values(other)]) {
      await read(o, url, '', '', 404)
      await read(o, url, '', '', 404, 'HEAD')
    }
  })

test('published links negotiate three profiles, isolate accounts, follow receipts and revoke old links',
  { timeout: 180_000 }, async t => {
    const o = await local(t)
    const { admin, guest } = await accounts(o)
    const feed = (user, body = { op: 'info' }, status) => api(o, user, 'feed', body, status)
    assert.equal((await feed(admin)).published, false)
    await feed(null, profile(first), 401)
    await feed({ cookie: admin.cookie }, profile(first), 403)
    await feed(guest, { ...profile(first), id: admin.id }, 400)
    const a = await feed(admin, profile(first))
    assert.ok(a.published && a.url.startsWith(o.base + '/f/'))
    assert.ok(!a.source && !a.guard && !a.writeToken && !a.readToken)
    assert.equal(a.minutes, 60)
    assert.ok(Number.isFinite(Date.parse(a.updated)))
    assert.equal(a.counts.total, 1)
    assert.equal(a.counts.shadowrocket, 1)
    assert.equal(a.counts.singbox, 1)
    assert.ok((await feed(admin)).url === a.url)
    assert.equal((await feed(guest)).published, false)
    const b = await feed(guest, profile(second, 45))
    assert.ok(a.url !== b.url && b.minutes === 45)
    await checkStorage(o)
    assert.ok((await feed(guest)).url === b.url)
    const before = {}
    const keys = await api(o, admin, 'keys', {})
    for (const file of files) {
      before[file] = await read(o, a.url, file)
      assert.ok(!before[file].includes(keys.writeToken) && !before[file].includes(keys.readToken))
      assert.ok(!before[file].includes(guest.uid) && !before[file].includes('bravo'))
    }
    for (const [ua, file] of [
      ['Mihomo/1.19', 'clash.yaml'], ['Clash.Meta', 'clash.yaml'], ['Unknown', 'clash.yaml'],
      ['Shadowrocket/2', 'shadow.txt'], ['v2rayNG/1.9', 'shadow.txt'],
      ['sing-box/1.14.9', 'sing-box.json'], ['SFI/1.12', 'sing-box.json'],
    ]) {
      assert.ok(await read(o, a.url, '', ua) === before[file], 'UA mismatch for ' + ua)
    }
    assert.ok(await read(o, a.url, 'shadow.txt', 'Mihomo') === before['shadow.txt'])
    await read(o, a.url, 'sing-box.json', '', 200, 'HEAD')
    await read(o, a.url, 'unknown', '', 404)
    await read(o, a.url, 'clash.yaml', '', 405, 'POST')
    const clash = parse(before['clash.yaml'])
    assert.ok(clash.proxies.some(n => n.server === 'alpha.example.test'))
    assert.ok(!clash['external-controller'] && !clash.secret && !clash.rules.includes('MATCH,DIRECT'))
    assert.ok(clash.rules.some(line => line.startsWith('MATCH,')))
    const shadow = Buffer.from(before['shadow.txt'], 'base64').toString()
    assert.ok(shadow.includes('@alpha.example.test:443') && shadow.includes('@sync.invalid:1#'))
    assert.ok(decodeURIComponent(shadow).includes(admin.uid))
    assert.ok(before['shadow.conf'].includes('FINAL,PROXY') && before['shadow.conf'].includes(a.url + '/shadow.conf'))
    assert.ok(before['sync.yaml'].includes(admin.uid) && before['sync.yaml'].includes('待首次同步'))
    assert.ok(parse(before['proxy.yaml']).payload.includes('DOMAIN-SUFFIX,openai.com'))
    assert.deepEqual(parse(before['direct.yaml']).payload, [])
    const sing = JSON.parse(before['sing-box.json'])
    assert.ok(sing.outbounds.some(n => n.server === 'alpha.example.test'))
    assert.ok(sing.inbounds.some(n => n.type === 'tun' && n.auto_route))
    assert.ok((await read(o, b.url, 'clash.yaml')).includes('bravo.example.test'))
    const swapped = a.url.replace(admin.id, guest.id)
    assert.ok(swapped !== a.url)
    await read(o, swapped, '', '', 404)

    const signed = signSnapshot(1, [route('adaptive.example.test'), route('tunnel.example.test', 'PROXY', 8443)])
    assert.equal((await o.put(signed, { token: keys.writeToken })).status, 204)
    const after = {}
    for (const file of files) {
      after[file] = await read(o, a.url, file)
      assert.ok(after[file] !== before[file])
      assert.ok(!after[file].includes(keys.readToken) && !after[file].includes(keys.writeToken))
      assert.ok(!after[file].includes('bravo') && !after[file].includes(guest.uid))
      const other = await read(o, b.url, file)
      assert.ok(!other.includes('adaptive.example.test') && !other.includes('alpha.example.test') && !other.includes(admin.uid))
    }
    const updated = parse(after['clash.yaml'])
    const real = updated['proxy-groups'].find(g => g.name === '手选代理组')
    const status = updated['proxy-groups'].find(g => g.name === '同步状态（仅展示）')
    assert.deepEqual(real.proxies, ['REJECT', 'alpha'])
    assert.equal(status.proxies.length, 1)
    assert.ok(status.proxies[0].includes(admin.uid) && status.proxies[0].includes('同步成功'))
    assert.ok(updated.proxies.some(n => n.type === 'reject' && n.name === status.proxies[0]))
    assert.ok(updated.rules.includes('AND,((NETWORK,TCP),(DOMAIN,adaptive.example.test),(DST-PORT,443)),DIRECT'))
    assert.ok(updated.rules.includes('AND,((NETWORK,TCP),(DOMAIN,tunnel.example.test),(DST-PORT,8443)),手选代理组'))
    assert.ok(after['direct.yaml'].includes('adaptive.example.test') && after['proxy.yaml'].includes('tunnel.example.test'))
    assert.ok(after['shadow.conf'].includes('AND,((PROTOCOL,TCP),(DOMAIN,adaptive.example.test),(DST-PORT,443)),DIRECT'))
    assert.ok(decodeURIComponent(Buffer.from(after['shadow.txt'], 'base64').toString()).includes(status.proxies[0]))
    const config = JSON.parse(after['sing-box.json'])
    assert.ok(config.outbounds.some(n => n.tag === status.proxies[0]))
    assert.ok(config.route.rules.some(r => r.domain?.includes('adaptive.example.test') && r.network === 'tcp' && r.port === 443 && r.outbound === 'direct'))
    assert.ok(config.route.rules.some(r => r.domain?.includes('tunnel.example.test') && r.port === 8443 && r.outbound === config.route.final))
    await verifyProfiles(o, before, 'initial')
    await verifyProfiles(o, after, 'learned')
    await verifyProfiles(o, { 'clash.yaml': await read(o, b.url), 'sing-box.json': await read(o, b.url, 'sing-box.json') }, 'base64')
    // Labels display whole seconds. Confirm the same signed version and check
    // that clients see the new receipt while rules and protected URLs stay put.
    await delay(1100)
    const confirmed = await o.request('/v1/rules/confirm', {
      method: 'POST', token: keys.writeToken, body: JSON.stringify({ version: '1', digest: signed.digest }),
    })
    assert.equal(confirmed.status, 204)
    for (const file of ['clash.yaml', 'sync.yaml', 'sing-box.json', 'shadow.txt']) {
      const body = await read(o, a.url, file)
      const content = file === 'shadow.txt' ? decodeURIComponent(Buffer.from(body, 'base64').toString()) : body
      assert.ok(content.includes(admin.uid) && !content.includes(status.proxies[0]) && content.includes('· v1'))
    }
    for (const file of ['proxy.yaml', 'direct.yaml', 'shadow.conf']) {
      assert.ok(await read(o, a.url, file) === after[file])
    }
    const unchanged = await feed(admin, profile(first, 120))
    assert.ok(unchanged.url === a.url && unchanged.minutes === 120)
    const meta = await o.request(new URL(a.url).pathname, { method: 'HEAD', headers: { 'User-Agent': 'Shadowrocket' } })
    assert.equal(meta.status, 200)
    assert.equal(meta.headers.get('profile-update-interval'), '2')
    assert.match(meta.headers.get('vary'), /user-agent/i)
    assert.match(meta.headers.get('content-type'), /text\/plain/)
    await feed(admin, { op: 'renew' }, 403)
    await feed(admin, { op: 'delete' }, 403)
    assert.ok((await feed(admin)).url === a.url)
    const renewed = await feed(admin, { op: 'renew', password: admin.password })
    assert.ok(renewed.url && renewed.url !== a.url)
    for (const file of ['', ...files]) await read(o, a.url, file, '', 404)
    assert.ok((await read(o, renewed.url, 'shadow.conf')).includes(renewed.url + '/shadow.conf'))
    await api(o, admin, 'rotate', { kind: 'read', password: admin.password })
    await read(o, renewed.url, '', '', 404)
    const changes = await feed(admin)
    assert.ok(changes.url !== renewed.url && changes.url !== a.url)
    await read(o, changes.url)
    await feed(admin, { op: 'delete', password: admin.password })
    assert.equal((await feed(admin)).published, false)
    await read(o, changes.url, 'clash.yaml', '', 404)
    assert.ok((await feed(guest)).url === b.url)
    await read(o, b.url)
    await api(o, admin, 'access', { id: guest.id, disabled: true })
    await read(o, b.url, 'shadow.txt', '', 404)
  })

test('unsafe, expired, oversized and failed provider requests cannot replace a working feed',
  { timeout: 120_000 }, async t => {
    const o = await local(t)
    const admin = await api(o, null, 'bootstrap', { password: password(), bootstrapToken: o.bootstrapToken })
    const saved = await api(o, admin, 'feed', profile(first))
    for (const bad of [
      'http://provider.example.org/one', 'https://127.0.0.1/unsafe', 'https://[::1]/unsafe',
      'https://localhost/unsafe', 'https://example.internal/unsafe', 'https://127.0.0.1.nip.io/unsafe',
      'https://user:pass@provider.example.org/two', upstream + ':8081/two', upstream + '/%2e%2e/two', upstream + '/a/../two', upstream + '/two#fragment',
      upstream + '/f/' + 'a'.repeat(32) + '_' + '1'.repeat(64), saved.url,
    ]) await api(o, admin, 'feed', profile(bad), 400)
    for (const action of ['redirect', 'expired', 'broken', 'large']) {
      await api(o, admin, 'feed', profile(upstream + '/' + action), 502)
    }
    await api(o, admin, 'feed', profile(upstream + '/invalid'), 422)
    for (const m of [0, 1.25, 43201]) await api(o, admin, 'feed', profile(second, m), 400)
    const current = await api(o, admin, 'feed', { op: 'info' })
    assert.ok(current.url === saved.url && current.updated === saved.updated && current.minutes === saved.minutes)
    assert.ok((await read(o, current.url)).includes('alpha.example.test'))
    const replace = await api(o, admin, 'feed', profile(second))
    assert.ok(replace.url === current.url)
    const newConfig = await read(o, replace.url)
    assert.ok(newConfig.includes('bravo.example.test') && !newConfig.includes('alpha.example.test'))
    const mixed = await api(o, admin, 'feed', profile(upstream + ':8443/mixed'))
    assert.ok(mixed.counts.singbox === 4 && mixed.counts.shadowrocket === 4)
    const clash = await read(o, mixed.url)
    const json = await read(o, mixed.url, 'sing-box.json')
    await verifyProfiles(o, { 'clash.yaml': clash, 'sing-box.json': json }, 'mixed')
    const hy = parse(clash).proxies.find(node => node.type === 'hysteria2')
    assert.ok(hy.sni === 'hy-sni.example.test' && hy.port === 2083 && hy['obfs-password'] === 'secret +%')
    assert.equal(hy.ports, '443,5000-6000,8443')
    assert.equal(hy['hop-interval'], 17)
    const hybox = JSON.parse(json).outbounds.find(node => node.type === 'hysteria2')
    assert.deepEqual(hybox.server_ports, ['443:443', '5000:6000', '8443:8443'])
    assert.ok(!('server_port' in hybox) && hybox.hop_interval === '17s')
    assert.deepEqual(hybox.obfs, { type: 'salamander', password: 'secret +%' })
    const vmess = JSON.parse(json).outbounds.find(node => node.type === 'vmess')
    assert.ok(vmess.tls.enabled && vmess.tls.server_name === 'front.example.test' && vmess.transport.headers.Host === 'edge.example.test')
    const links = Buffer.from(await read(o, mixed.url, 'shadow.txt'), 'base64').toString().split('\n')
    assert.deepEqual(links.map(s => s.split(':')[0]), ['hysteria2', 'vmess', 'vless', 'trojan', 'ss'])
    assert.ok(links[0].includes('@hy.example.test:443,5000-6000,8443/?'))
    assert.equal(new URLSearchParams(links[0].split('?')[1].split('#')[0]).get('obfs-password'), 'secret +%')
    assert.ok(JSON.parse(Buffer.from(links[1].slice(8), 'base64').toString()).tls === 'tls')
  })

// Optional native checks validate only the in-memory fixture's exported data.
// Neither client is started in proxy or TUN mode.
async function verifyProfiles(o, data, tag) {
  if (process.env.MIHOMO_BINARY) {
    const profile = path.join(o.workdir, tag + '.yaml')
    await writeFile(profile, data['clash.yaml'], { mode: 0o600 })
    const result = spawnSync(process.env.MIHOMO_BINARY, ['-t', '-d', o.workdir, '-f', profile],
      { cwd: o.workdir, windowsHide: true, timeout: 20000 })
    assert.equal(result.status, 0, 'Mihomo rejected ' + tag + ' export')
  }
  if (process.env.SING_BOX_BINARY) {
    const result = spawnSync(process.env.SING_BOX_BINARY, ['check', '-c', 'stdin'],
      { input: data['sing-box.json'], cwd: o.workdir, windowsHide: true, timeout: 20000 })
    assert.equal(result.status, 0, 'sing-box rejected ' + tag + ' export')
  }
}
