import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { gunzipSync } from 'node:zlib'

const digest = bytes => createHash('sha256').update(bytes).digest('hex')

export async function loadGolden() {
  const metadata = JSON.parse(await readFile(new URL('./go-5d615f35.json', import.meta.url), 'utf8'))
  assert.equal(metadata.format, 1, 'Unknown golden fixture format')
  const compressed = await readFile(new URL('./go-5d615f35.json.gz', import.meta.url))
  assert.equal(compressed.length, metadata.compressedBytes, 'Golden archive size changed')
  assert.equal(digest(compressed), metadata.compressedSHA256, 'Golden archive checksum changed')
  const data = gunzipSync(compressed, { maxOutputLength: 16 * 1024 * 1024 })
  assert.equal(data.length, metadata.uncompressedBytes, 'Golden JSON size changed')
  assert.equal(digest(data), metadata.uncompressedSHA256, 'Golden JSON checksum changed')
  const generator = await readFile(new URL('../golden.go', import.meta.url))
  // Normalize Git's optional CRLF conversion: the source content is the oracle.
  assert.equal(digest(generator.toString('utf8').replace(/\r\n/g, '\n')), metadata.generatorSHA256, 'Golden generator changed; regenerate from Go')
  return { golden: JSON.parse(data.toString('utf8')), metadata }
}
