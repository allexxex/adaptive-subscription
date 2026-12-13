import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'

// Integration with the production Go uploader. All endpoints are on loopback.
export async function exercisePublisher(origin, availablePort, waitForExit) {
  const home = path.join(origin.workdir, 'core')
  await mkdir(home)
  const config = path.join(home, 'config.yaml')
  await writeFile(config, JSON.stringify({
    mode: 'rule', 'allow-lan': false, 'geo-auto-update': false, tun: { enable: false },
    proxies: [{ name: 'fixture', type: 'http', server: '127.0.0.1', port: await availablePort() }],
    'proxy-groups': [{
      name: 'VERGE-ADAPTIVE', type: 'fallback', proxies: ['DIRECT', 'fixture'],
      'destination-aware': true, 'destination-network': 'local-integration',
      url: origin.base + '/test', interval: 0, lazy: true,
    }],
    rules: ['MATCH,VERGE-ADAPTIVE'],
  }))
  const port = await availablePort()
  const admin = 'http://127.0.0.1:' + port
  const core = spawn(path.resolve(process.env.CVA_TEST_CORE), ['-d', home, '-f', config], {
    cwd: home, windowsHide: true, stdio: 'ignore',
    env: { ...process.env, CVA_RULE_DIR: home, CVA_RULE_PORT: String(port), CVA_SITE_PORT: String(await availablePort()) },
  })
  try {
    let entry
    for (let step = 0; step < 100 && !entry; step++) {
      await delay(100)
      const shortcut = await readFile(path.join(home, 'admin.url'), 'utf8').catch(() => '')
      entry = shortcut.match(/URL=(.+)/)?.[1].trim()
    }
    assert.ok(entry && new URL(entry).origin === admin)
    const login = await fetch(entry, { redirect: 'manual' })
    assert.equal(login.status, 303)
    const cookie = login.headers.get('set-cookie').split(';')[0]
    async function api(action) {
      const res = await fetch(admin + (action ? '/api/action' : '/api/state'), {
        headers: { Cookie: cookie, 'X-Bridge': '1', 'Content-Type': 'application/json' },
        method: action ? 'POST' : 'GET', body: action && JSON.stringify(action),
        redirect: 'manual', signal: AbortSignal.timeout(25000),
      })
      assert.equal(res.status, 200, 'Desktop rejected ' + (action?.action || 'state'))
      return res.json()
    }
    const { scope } = await api()
    await api({ action: 'bind', scope })
    await api({ action: 'settings', site: origin.base, readToken: origin.readToken,
      writeToken: origin.writeToken, uploadMinutes: 1, pullMinutes: 17, enabled: false })
    const item = { action: 'rule', scope, host: 'desktop.example', port: 8443 }
    for (const target of ['DIRECT', 'PROXY']) {
      await api({ ...item, path: target })
      const published = await api({ action: 'publish', scope })
      assert.equal(published.version, target === 'DIRECT' ? 1 : 2)
      const { rules } = await origin.current()
      assert.deepEqual(rules, [{ host: item.host, port: item.port, path: target }])
      for (const kind of ['direct', 'proxy']) {
        const data = await origin.artifact(kind + '.yaml')
        assert.equal(data.body.includes(item.host), kind.toUpperCase() === target)
      }
      assert.ok((await origin.artifact('shadow.conf')).body.includes('(DOMAIN,desktop.example),(DST-PORT,8443)),' + target))
    }
    await api({ action: 'revoke' })
    assert.deepEqual((await origin.current()).rules, [])
  } finally {
    if (core.exitCode === null && core.signalCode === null) core.kill()
    assert.ok(await waitForExit(core, 5000))
  }
}
