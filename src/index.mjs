import { feedRoute, inspectSource } from './feeds.mjs'
import { assets } from './assets.mjs'
import { ADMIN, accountObject, badInput, bodyText, directory, error, forbidden, hasMaster, hash,
  legacyPair, limited, sessionOf, tokenOwner, unauthorized, unavailable, usernamePattern } from './security.mjs'

export { RuleOrigin } from './account.mjs'
export { AccountDirectory } from './directory.mjs'

const permitted = new Set(['session', 'bootstrap', 'login', 'accept', 'me', 'logout', 'settings', 'keys',
  'feed', 'rotate', 'password', 'revoke', 'users', 'invite', 'access'])
const unauthenticated = new Set(['bootstrap', 'login', 'accept'])
const readOnly = new Set(['session', 'me', 'users'])
const limits = new Map([['login', 20], ['bootstrap', 10], ['accept', 20], ['keys', 40], ['feed', 40], ['rotate', 25], ['password', 12], ['invite', 24]])
const missing = () => new Response(null, { status: 404 })

async function web(request, env, url) {
  const action = url.pathname.slice(5)
  if (!permitted.has(action)) return missing()
  if (request.method !== (readOnly.has(action) ? 'GET' : 'POST')) return error(405, '请求方法不支持')
  const origin = request.headers.get('Origin')
  if ((origin || request.method === 'POST') && origin !== url.origin) return forbidden()
  const site = request.headers.get('Sec-Fetch-Site')
  if (site && site !== 'same-origin' && site !== 'none') return forbidden()
  if (!hasMaster(env)) return unavailable()
  let b = { after: url.searchParams.get('after') || '' }
  if (request.method === 'POST') {
    if (request.headers.get('Content-Type')?.split(';')[0].trim().toLowerCase() !== 'application/json') {
      return error(415, '请发送 JSON 请求')
    }
    try {
      const text = await bodyText(request, action === 'feed' ? 12288 : 8192)
      if (text === null) return error(413, '输入超过长度上限')
      b = JSON.parse(text)
      if (!b || typeof b !== 'object' || Array.isArray(b)) return badInput()
    } catch { return badInput() }
  }
  const session = sessionOf(request, env)
  if (!unauthenticated.has(action) && action !== 'session' && !session) return unauthorized()
  const throttle = limits.get(action)
  if (throttle) {
    // Never derive limits from untrusted X-Forwarded-For.
    const wait = await directory(env).throttle(request.headers.get('CF-Connecting-IP') || 'loopback', action, throttle)
    if (wait) return limited(wait)
  }
  let id = session?.id || ADMIN
  if (action === 'login' || action === 'accept') {
    if (typeof b.username !== 'string' || !usernamePattern.test(b.username)) return badInput()
    id = b.username === 'admin' ? ADMIN : await directory(env).find(b.username) || ADMIN
  }
  if (action === 'bootstrap') id = ADMIN
  const meta = { id, origin: url.origin, session: session?.digest || '', csrf: request.headers.get('X-CSRF-Token') || '' }
  const account = accountObject(env, id)
  if (action === 'feed' && b.op === 'save') {
    // Authenticate before any network request. Check again at commit, including
    // changes to the source or its capability while the provider was loading.
    const allowed = await account.web(action, meta, b)
    if (!allowed.ok) return allowed
    meta.guard = (await allowed.json()).guard
    delete b.password
    const result = await inspectSource(b.source, url.origin)
    if (result instanceof Response) return result
    meta.counts = result
  }
  return account.web(action, meta, b)
}

async function serveRules(request, env, url) {
  const confirm = url.pathname === '/v1/rules/confirm'
  const writer = confirm || url.pathname === '/v1/rules'
  if (!legacyPair(env) && !hasMaster(env)) return unavailable()
  let name, token
  if (writer) {
    const auth = request.headers.get('Authorization') || ''
    token = auth.startsWith('Bearer ') ? auth.slice(7) : ''
    name = confirm ? 'confirm' : 'snapshot'
  } else {
    const match = /^\/s\/([A-Za-z0-9_-]{32,256})\/(direct\.yaml|proxy\.yaml|shadow\.conf|sync\.yaml|sync\.txt)$/.exec(url.pathname)
    if (!match) return missing()
    token = match[1]
    name = match[2]
  }
  const id = tokenOwner(env, token, writer ? 'write' : 'read')
  if (!id) return new Response(null, { status: writer ? 401 : 404 })
  const method = request.method
  const headers = new Headers({ 'X-Account': id, 'X-Proof': hash(token), 'X-Rule-Origin': url.origin })
  for (const key of ['If-None-Match', 'Content-Encoding', 'Content-Type']) {
    const value = request.headers.get(key)
    if (value) headers.set(key, value)
  }
  return accountObject(env, id).fetch('https://internal.invalid/' + name, {
    method, headers, body: writer && method === (confirm ? 'POST' : 'PUT') ? request.body : undefined,
  })
}

async function route(request, env) {
  const url = new URL(request.url)
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && ['127.0.0.1', '[::1]'].includes(url.hostname))) return forbidden()
  if (url.pathname.startsWith('/f/') || url.pathname.startsWith('/r/')) return feedRoute(request, env, url, accountObject)
  if (url.pathname.startsWith('/api/')) return web(request, env, url)
  if (url.pathname === '/v1/rules' || url.pathname === '/v1/rules/confirm' || url.pathname.startsWith('/s/')) return serveRules(request, env, url)
  const asset = assets.get(url.pathname)
  if (!asset || !['GET', 'HEAD'].includes(request.method)) return missing()
  return new Response(request.method === 'HEAD' ? null : asset[1], { headers: { 'Content-Type': asset[0] + '; charset=utf-8' } })
}

const hardening = {
  'Cache-Control': 'private, no-store, no-cache, must-revalidate',
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
  'X-Robots-Tag': 'noindex, nofollow',
  'X-Frame-Options': 'DENY',
  'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; object-src 'none'",
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
}
export default {
  async fetch(request, env) {
    let response
    try { response = await route(request, env) } catch { response = unavailable() }
    const out = new Response(response.body, response)
    for (const [key, value] of Object.entries(hardening)) out.headers.set(key, value)
    return out
  },
}
