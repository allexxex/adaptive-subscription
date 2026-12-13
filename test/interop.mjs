import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { readFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { canonical, render, sha256, validateSnapshot } from '../src/protocol.mjs'
import { loadGolden } from './fixtures/load-golden.mjs'

// Opt-in only. The normal npm test suite neither starts Go nor reads a core tree.
// CVA_CORE_SOURCE is the core module directory containing go.mod; CVA_GO is an
// explicitly chosen Go executable. This command does not rewrite the fixtures.
if (!process.env.CVA_CORE_SOURCE || !process.env.CVA_GO) {
  console.error('Interop requires CVA_CORE_SOURCE (directory containing core go.mod) and CVA_GO (Go executable).')
  console.error('Usage: set both environment variables, then run node test/interop.mjs')
  process.exitCode = 2
} else {
  try {
    const core = path.resolve(process.env.CVA_CORE_SOURCE)
    const module = await readFile(path.join(core, 'go.mod'), 'utf8')
    assert.match(module, /^module\s+github\.com\/metacubex\/mihomo\s*$/m, 'CVA_CORE_SOURCE must point to the Mihomo core module')
    const generator = fileURLToPath(new URL('./golden.go', import.meta.url))
    const { stdout } = await promisify(execFile)(process.env.CVA_GO, [
      '-C', core, 'run', '-mod=readonly', generator,
    ], {
      timeout: 120000, maxBuffer: 32 * 1024 * 1024, windowsHide: true,
      env: {
        ...process.env, GOMAXPROCS: '2', GOMEMLIMIT: '512MiB',
        GOWORK: 'off', GOPROXY: 'off', GOSUMDB: 'off', GOTOOLCHAIN: 'local',
      },
    })
    const actual = JSON.parse(stdout)
    const { golden, metadata } = await loadGolden()
    assert.deepEqual(actual, golden, 'Go output differs from the checked-in oracle')
    let artifacts = 0
    for (const item of actual.fixtures) {
      const snapshot = await validateSnapshot(item.text)
      assert.equal(canonical(snapshot), item.text, `${item.name}: snapshot differs from Go`)
      const files = render(snapshot, item.base, item.readToken)
      for (const [name, content] of Object.entries(files)) {
        assert.equal(await sha256(content), item.hashes[name], `${item.name}/${name}: artifact differs from Go`)
        if (Object.hasOwn(item.files ?? {}, name)) assert.equal(content, item.files[name])
        artifacts++
      }
    }
    for (const item of actual.hosts) {
      const rules = [{ host: item.host, port: 443, path: 'DIRECT' }]
      const snapshot = { scope: 'a'.repeat(64), version: 1n, rules, count: 1, digest: '' }
      snapshot.digest = await sha256(canonical(snapshot))
      if (item.accepted) await validateSnapshot(canonical(snapshot))
      else await assert.rejects(validateSnapshot(canonical(snapshot)), /Invalid snapshot/)
    }
    console.log(`Go interop passed: ${actual.fixtures.length} snapshots, ${artifacts} artifacts, ${actual.hosts.length} domain cases.`)
    console.log(`Checked-in oracle source: ${metadata.source.commit}; includes exact uint64 and 20,000-rule coverage.`)
  } catch (error) {
    // Never dump whole generated snapshots or inherited process environments.
    console.error('Go interop failed: ' + error.message.split('\n')[0])
    process.exitCode = 1
  }
}
