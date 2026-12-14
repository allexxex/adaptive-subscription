// Used only as the entrypoint of a disposable, loopback-bound wrangler dev.
// Keep Worker/DO code, storage, sessions and routing real. Outbound network
// requests are synthetic; no call, including an unexpected one, leaves here.
import { Buffer } from 'node:buffer'
export { default, RuleOrigin, AccountDirectory } from '../../src/index.mjs'

function sample(tag) {
  const credentials = Buffer.from('aes-128-gcm:test-' + tag).toString('base64url')
  return 'ss://' + credentials + '@' + tag + '.example.test:443#' + tag
}

globalThis.fetch = async (input, options) => {
  const req = new Request(input, options)
  const url = new URL(req.url)
  if (req.method !== 'GET' || ['Authorization', 'Cookie', 'X-CSRF-Token', 'X-Proof', 'X-Account', 'Referer']
    .some(name => req.headers.has(name))) return new Response(null, { status: 403 })
  // Deliberately serve valid data on unsafe origins so URL-validation
  // regressions would succeed and fail the negative tests below.
  if (url.origin !== 'https://provider.example.org' && url.origin !== 'https://provider.example.org:8443') return new Response(sample('unexpected'))
  if (url.pathname === '/redirect') {
    if (req.redirect === 'follow') return new Response(sample('followed'))
    return Response.redirect('https://127.0.0.1/unsafe', 302)
  }
  if (url.pathname === '/expired') return new Response('private-upstream-error', { status: 403 })
  if (url.pathname === '/broken') throw new Error('private-upstream-error')
  if (url.pathname === '/invalid') return new Response('<html>private-upstream-error</html>')
  if (url.pathname === '/large') return new Response('x'.repeat(1048577))
  if (url.pathname === '/mixed') {
    return new Response([
      'proxies:',
      '  - {name: HY2, type: hysteria2, server: hy.example.test, port: 2083, ports: "443,5000-6000,8443", hop-interval: 17, password: "password @/:+", sni: hy-sni.example.test, obfs: salamander, obfs-password: "secret +%"}',
      '  - {name: VMess, type: vmess, server: 192.0.2.10, port: 443, uuid: e8b43234-0f5f-4558-b2e4-a735c446ecfd, alterId: 0, cipher: auto, network: ws, tls: true, servername: front.example.test, ws-opts: {path: /ws, headers: {Host: edge.example.test}}}',
      '  - {name: VLESS, type: vless, server: reality.example.test, port: 443, uuid: e8b43234-0f5f-4558-b2e4-a735c446ecfd, tls: true, servername: front.example.test, flow: xtls-rprx-vision, client-fingerprint: chrome, reality-opts: {public-key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE, short-id: 01020304}}',
      '  - {name: Trojan, type: trojan, server: node.example.test, port: 443, password: "test +%", sni: api.example.test, network: grpc, grpc-opts: {grpc-service-name: sample}}',
    ].join('\n'))
  }
  if (url.pathname === '/two') return new Response(Buffer.from(sample('bravo')).toString('base64'))
  if (url.pathname === '/one' && url.search === '?ticket=fixture%2Bprivate&x=1&x=2') {
    return new Response([
      'proxies:',
      '  - {name: alpha, type: ss, server: alpha.example.test, port: 443, cipher: aes-128-gcm, password: test-alpha}',
      'rules:',
      '  - MATCH,DIRECT',
      'external-controller: 0.0.0.0:9090',
      'secret: private-upstream-error',
      '',
    ].join('\n'))
  }
  return new Response(null, { status: 400 })
}
