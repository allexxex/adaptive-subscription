import { feedController } from './feed.js'
import { buildMihomoConfig, providerUrl, shadowrocketImport } from './subscription.js'

// This page keeps account data in memory. No secrets travel in navigation
// URLs, analytics, browser storage or error messages.
const byId = id => document.getElementById(id)
const all = selector => document.querySelectorAll(selector)
const value = id => byId(id).value
const text = (id, content) => { byId(id).textContent = content }
const show = (id, visible) => { byId(id).hidden = !visible }
const pageNames = new Map(Array.from(all('[data-view]'), node => [node.dataset.view, node.lastChild.textContent]))
const secretFields = {
  readToken: 'read-key', writeToken: 'write-key', direct: 'direct-link', proxy: 'proxy-link', shadow: 'shadow-link',
  sync: 'sync-link', syncShadow: 'sync-shadow-link',
}
let me, keys, invitation, currentView, pendingAction, retryCsrf
let generation = 0, navigation = 0, disclosure = 0, listRequest = 0
let cursors = [''], nextCursor = ''
const mutations = new Set()
const feeds = feedController({ api, submit, run, copy, notify, keyDialog, explain, account: () => me, beijingTime })

function notice(id, message = '', kind = '') {
  const box = byId(id)
  box.textContent = message
  box.className = 'notice ' + kind
  box.hidden = !message
}
function notify(message, kind) {
  notice('notice', message, kind)
  if (message && byId('notice').getBoundingClientRect().bottom < 0) byId('notice').scrollIntoView({ block: 'start' })
}

class RequestError extends Error {
  constructor(message, status = 0, code) {
    super(message)
    this.status = status
    this.code = code
  }
}
async function api(action, body, csrf = me?.csrf) {
  const options = { headers: { Accept: 'application/json' }, credentials: 'same-origin',
    cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(30000) }
  if (body !== undefined) {
    options.method = 'POST'
    options.headers['Content-Type'] = 'application/json'
    if (csrf) options.headers['X-CSRF-Token'] = csrf
    options.body = JSON.stringify(body)
  }
  let response, data
  try {
    response = await fetch('/api/' + action, options)
    data = await response.json()
  } catch {
    throw new RequestError('未能确认操作结果，请检查连接并刷新状态。')
  }
  if (!response.ok) {
    const wait = Number(response.headers.get('Retry-After'))
    throw new RequestError((data.error || '请求失败') + (wait > 0 ? '（约 ' + wait + ' 秒）' : ''), response.status, data.code)
  }
  return data
}

function clearKeys() {
  keys = null
  byId('provider-url').value = ''
  notice('import-notice')
  for (const input of Object.values(secretFields)) byId(input).value = ''
  show('keys-panel', false)
  text('unlock-keys', '查看桌面密钥')
}
function clearInvite() {
  invitation = null
  byId('invitation-token').value = ''
  text('invitation-name', '')
  text('invitation-expiry', '')
  text('reveal-invitation', '显示激活码')
  show('invitation-result', false)
  show('invitation-token-field', false)
}
function closeDialog() {
  disclosure++
  pendingAction = null
  byId('key-dialog').close()
  byId('key-form').reset()
  notice('key-error')
}
function hideSensitive() {
  feeds.clear()
  byId('advanced-import').open = false
  closeDialog()
  clearKeys()
  clearInvite()
  for (const input of all('input[type=password]')) input.value = ''
}
function authPage(tab) {
  if (!['login', 'accept', 'bootstrap'].includes(tab) || (tab === 'bootstrap' && byId('setup-tab').hidden)) tab = 'login'
  for (const button of all('[data-auth]')) {
    const selected = button.dataset.auth === tab
    button.setAttribute('aria-pressed', String(selected))
    show(button.dataset.auth + '-form', selected)
  }
  notice('auth-notice')
}
function signOutLocal() {
  generation++
  navigation++
  listRequest++
  me = null
  currentView = ''
  retryCsrf = null
  cursors = ['']
  nextCursor = ''
  hideSensitive()
  for (const form of all('form')) form.reset()
  for (const id of ['users-list','account-name','account-role','account-initial','scope-summary','users-page','users-summary',
    'upload-summary','pull-summary','download-interval','sync-user-id','synced-at','rule-version','rule-count',
    'updated-date','updated-time','publication-state','publication-detail','snapshot-badge']) text(id, '')
  show('admin-nav', false)
  show('app-shell', false)
  show('auth-shell', true)
  show('auth-loading', false)
  show('auth-content', true)
  show('setup-tab', false)
  show('retry-logout', false)
  notice('connection-notice')
  notice('users-error')
  notice('notice')
  authPage('login')
}

function explain(error, target = 'notice') {
  if (error.status === 401 && me) {
    signOutLocal()
    notice('auth-notice', '登录已失效，请重新登录。', 'error')
    return
  }
  const message = error instanceof RequestError ? error.message : '操作未完成，请刷新页面重试。'
  if (target === 'notice') notify(message, 'error')
  else notice(target, message, 'error')
}

// A new session and an old in-flight response must never share the same view.
async function run(button, fn, target = 'notice') {
  if (mutations.has(button)) return
  const epoch = generation, page = navigation
  mutations.add(button)
  button.disabled = true
  button.setAttribute('aria-busy', 'true')
  try {
    await fn()
  } catch (error) {
    if (generation === epoch && (page === navigation || error.status === 401)) explain(error, target)
  } finally {
    mutations.delete(button)
    button.disabled = false
    button.removeAttribute('aria-busy')
    updateRevoke()
  }
}
function submit(id, handler, target) {
  const form = byId(id)
  form.addEventListener('submit', event => {
    event.preventDefault()
    run(form.querySelector('[type=submit]'), handler, target)
  })
}
function newPassword(first, confirmation) {
  const password = value(first)
  if (password !== value(confirmation)) throw new RequestError('两次输入的密码不一致。')
  const length = [...password].length
  if (!password.trim() || length < 14 || length > 128 || new TextEncoder().encode(password).length > 256) {
    throw new RequestError('密码需为 14–128 个字符，不能全为空白，UTF-8 编码不超过 256 字节。')
  }
  return password
}
function preferencesDraft() {
  if (!me) return
  const changed = byId('upload-minutes').valueAsNumber !== me.uploadMinutes || byId('pull-minutes').valueAsNumber !== me.pullMinutes
  text('preferences-draft', changed ? '更改尚未保存。' : '已与网站保存的偏好一致。')
}
function updateRevoke() {
  const available = me && me.version !== '0' && !me.revoked
  byId('revoke-confirm').disabled = !available
  byId('revoke-rules').disabled = !available || !byId('revoke-confirm').checked || mutations.has(byId('revoke-rules'))
  text('revoke-hint', available ? '将撤回版本 ' + me.version + '。' : '暂无需要撤回的规则。')
}
// The public UID is only a display value. Never substitute the internal account ID.
function displayUid(uid) {
  return typeof uid === 'string' && /^[A-F0-9]{12}$/.test(uid) ? uid : '—'
}
function beijingTime(utc) {
  if (!utc) return ''
  const time = Date.parse(utc)
  if (!Number.isFinite(time)) return ''
  return new Date(time + 8 * 3_600_000).toISOString().slice(0, 19).replace('T', ' ')
}
function applyAccount(data) {
  if (me && data.id !== me.id) {
    signOutLocal()
    notice('auth-notice', '当前浏览器的账号已变更，请重新检查会话。', 'error')
    return false
  }
  me = data
  const admin = me.role === 'admin'
  const empty = me.version === '0'
  const protectedOnly = !empty && (me.revoked || me.count === 0)
  const state = empty ? '等待上传' : protectedOnly ? '仅保护规则' : '已发布'
  const synced = beijingTime(me.syncedAt)
  text('sync-user-id', displayUid(me.syncUserId))
  text('synced-at', empty ? '待首次同步' : synced ? synced + ' UTC+8' : '同步时间未知')
  text('account-name', me.username)
  text('account-initial', me.username[0])
  text('account-role', admin ? '管理员' : '成员')
  text('publication-state', state)
  text('publication-detail', empty ? '请先连接桌面发布器' : protectedOnly ? '客户端更新后生效' : '保留至新上传或主动撤回')
  text('snapshot-badge', state)
  byId('snapshot-badge').className = 'tag ' + (empty ? 'blue' : protectedOnly ? 'amber' : 'green')
  text('rule-count', me.count.toLocaleString('zh-CN'))
  text('rule-version', me.version)
  const updated = beijingTime(me.updated)
  text('updated-date', updated ? updated.slice(0, 10) : '—')
  text('updated-time', updated ? updated.slice(11) + ' · 北京时间' : empty ? '未发布' : '旧版本未记录时间')
  text('scope-summary', me.scope ? me.scope.slice(0, 10) + '…' + me.scope.slice(-6) : '—')
  text('upload-summary', me.uploadMinutes + ' 分钟')
  text('pull-summary', me.pullMinutes + ' 分钟')
  byId('site-base').value = location.origin
  byId('upload-minutes').value = me.uploadMinutes
  byId('pull-minutes').value = me.pullMinutes
  text('download-interval', me.pullMinutes + ' 分钟')
  byId('revoke-confirm').checked = false
  preferencesDraft()
  updateRevoke()
  show('no-upload', empty)
  show('legacy-notice', me.legacyRead || me.legacyWrite)
  show('admin-nav', admin)
  show('auth-shell', false)
  show('app-shell', true)
  notice('connection-notice')
  return true
}
async function refresh() {
  const epoch = generation
  const data = await api('me')
  return generation === epoch && applyAccount(data)
}
function navigate(view) {
  if (!me) return
  if (!pageNames.has(view) || (view === 'admin' && me.role !== 'admin')) view = 'overview'
  navigation++
  hideSensitive()
  notify('')
  currentView = view
  for (const link of all('[data-view]')) {
    const selected = link.dataset.view === view
    if (selected) link.setAttribute('aria-current', 'page')
    else link.removeAttribute('aria-current')
    show('view-' + link.dataset.view, selected)
  }
  if (location.hash !== '#' + view) history.replaceState(null, '', '#' + view)
  text('view-title', pageNames.get(view))
  document.title = pageNames.get(view) + ' · 自适应订阅'
  byId('revoke-confirm').checked = false
  updateRevoke()
  if (view === 'admin') loadUsers([''])
  if (view === 'subscriptions') feeds.load()
  window.scrollTo(0, 0)
}
async function restore() {
  signOutLocal()
  const epoch = generation
  show('auth-loading', true)
  show('auth-content', false)
  try {
    const status = await api('session')
    if (epoch !== generation) return
    if (status.authenticated) {
      if (await refresh()) navigate(location.hash.slice(1))
      return
    }
    show('setup-tab', status.bootstrap)
    authPage(status.bootstrap ? 'bootstrap' : location.hash.slice(1))
  } catch (error) {
    if (epoch === generation) explain(error, 'auth-notice')
  } finally {
    if (epoch === generation) {
      show('auth-loading', false)
      show('auth-content', true)
    }
  }
}
for (const btn of all('[data-auth]')) btn.onclick = () => {
  hideSensitive()
  authPage(btn.dataset.auth)
}
for (const action of ['login','bootstrap','accept']) {
  submit(action + '-form', async () => {
    const epoch = generation
    const body = { password: action === 'login' ? value('login-password') : newPassword(action + '-password', action + '-confirm') }
    if (action !== 'bootstrap') body.username = value(action + '-username')
    if (action === 'bootstrap') body.bootstrapToken = value('bootstrap-token').trim()
    if (action === 'accept') body.inviteToken = value('invite-token').trim()
    notice('auth-notice')
    try { await api(action, body, null) } finally { hideSensitive() }
    if (epoch !== generation) return
    if (await refresh()) {
      for (const form of all('.auth-form')) form.reset()
      retryCsrf = null
      history.replaceState(null, '', '#overview')
      navigate('overview')
    }
  }, 'auth-notice')
}
async function logout() {
  const csrf = me?.csrf || retryCsrf
  signOutLocal()
  const epoch = generation
  history.replaceState(null, '', '#login')
  document.title = '登录 · 自适应订阅'
  show('auth-content', false)
  show('auth-loading', true)
  try {
    await api('logout', {}, csrf)
    if (epoch === generation) notice('auth-notice', '已退出。')
  } catch (error) {
    if (epoch !== generation) return
    if (error.status === 401) notice('auth-notice', '会话已结束。')
    else {
      retryCsrf = csrf
      show('retry-logout', true)
      notice('auth-notice', '已清除本页的账号信息，未能确认服务器退出。请重试退出。', 'error')
    }
  } finally {
    if (epoch === generation) {
      show('auth-content', true)
      show('auth-loading', false)
    }
  }
}
byId('logout').onclick = logout
byId('retry-logout').onclick = logout
byId('retry-session').onclick = restore
window.addEventListener('hashchange', () => {
  if (me && location.hash !== '#main') navigate(location.hash.slice(1))
})
window.addEventListener('pagehide', signOutLocal)
window.addEventListener('pageshow', event => { if (event.persisted) restore() })
document.addEventListener('visibilitychange', () => { if (document.hidden) hideSensitive() })
byId('refresh-account').onclick = event => run(event.currentTarget, async () => {
  if (await refresh()) notify('已刷新发布状态。')
})
byId('preferences-form').oninput = preferencesDraft
submit('preferences-form', async () => {
  const epoch = generation
  const options = { uploadMinutes: byId('upload-minutes').valueAsNumber, pullMinutes: byId('pull-minutes').valueAsNumber }
  await api('settings', options)
  if (epoch !== generation) return
  clearKeys()
  Object.assign(me, options)
  text('upload-summary', me.uploadMinutes + ' 分钟')
  text('pull-summary', me.pullMinutes + ' 分钟')
  text('download-interval', me.pullMinutes + ' 分钟')
  preferencesDraft()
  notify('已保存。请在电脑设置相同的上传周期，并更新客户端的拉取设置。')
})
submit('password-form', async () => {
  const epoch = generation
  const body = { password: value('old-password'), newPassword: newPassword('new-password','new-password-confirm') }
  try { await api('password', body) } finally { byId('password-form').reset() }
  if (epoch !== generation) return
  signOutLocal()
  history.replaceState(null, '', '#login')
  notice('auth-notice', '密码已修改，所有会话已退出。请使用新密码登录。')
})
byId('revoke-confirm').onchange = updateRevoke
byId('revoke-rules').onclick = event => run(event.currentTarget, async () => {
  if (!byId('revoke-confirm').checked || !me) return
  const epoch = generation
  const version = me.version
  byId('revoke-confirm').checked = false
  try {
    await api('revoke', { version })
  } catch (error) {
    if (error.status === 409 && epoch === generation) await refresh()
    throw error
  }
  if (epoch === generation && await refresh()) notify('规则已撤回。请让所有设备重新拉取。')
})

async function copy(value, description) {
  if (!value) return
  const epoch = generation, page = navigation
  try {
    await navigator.clipboard.writeText(value)
    if (epoch === generation && page === navigation) notify(description + '已复制。')
  } catch {
    if (epoch === generation && page === navigation) notify('浏览器没有允许复制。请在页面中选中内容手动复制，或下载示例。', 'error')
  }
}
byId('copy-site').onclick = () => copy(location.origin, '网站基址')
function keyDialog(action) {
  closeDialog()
  pendingAction = action
  const rotate = action === 'rotate'
  text('key-dialog-title', rotate ? '轮换订阅密钥' : '验证密码')
  text('key-dialog-description', rotate ? '选择轮换范围。旧密钥失效后，请更新对应设备。' : '验证当前账号密码后，才能读取密钥与规则链接。')
  show('rotation-options', rotate)
  show('rotation-confirm-row', rotate)
  byId('rotation-confirm').required = rotate
  text('key-submit', rotate ? '确认轮换' : '验证并继续')
  if (action.startsWith('feed-')) {
    const remove = action === 'feed-delete', renew = action === 'feed-renew'
    text('key-dialog-title', remove ? '删除订阅' : renew ? '重置订阅链接' : '验证密码')
    text('key-dialog-description', remove || renew
      ? '旧链接将立即失效。' + (remove ? '清除本站保存的机场地址，保留已上传规则。' : '请在设备上重新导入新链接。')
      : '验证后 30 分钟内可继续生成订阅和查看密钥。')
    text('key-submit', remove ? '确认删除' : renew ? '确认重置' : '验证并继续')
  }
  byId('key-dialog').showModal()
  byId('key-password').focus()
}
byId('key-dialog').oncancel = event => { event.preventDefault(); closeDialog() }
byId('close-key-dialog').onclick = closeDialog
byId('rotate-keys').onclick = () => keyDialog('rotate')
byId('hide-keys').onclick = clearKeys
byId('unlock-keys').onclick = () => keys ? clearKeys() : requestKeys('unlock')

function requestKeys(action) {
  if (mutations.has(byId('unlock-keys'))) return
  const ticket = ++disclosure
  return run(byId('unlock-keys'), async () => {
    try {
      const result = await api('keys', {})
      if (ticket === disclosure && !document.hidden) useKeys(result, action, false)
    } catch (error) {
      if (ticket !== disclosure || document.hidden) return
      if (error.code === 'REAUTH_REQUIRED') return keyDialog(action)
      throw error
    }
  })
}

function downloadYaml(contents, name) {
  const url = URL.createObjectURL(new Blob([contents], { type: 'application/yaml;charset=utf-8' }))
  const link = document.createElement('a')
  link.href = url
  link.download = name
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 30000)
}

const providerInput = byId('provider-url')
function providerAction(action) {
  notice('import-notice')
  try {
    // Unsupported protocol handlers can log the full private URI in desktop browsers.
    if (action !== 'config' && !/iPhone|iPad|iPod/i.test(navigator.userAgent) &&
        !(navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1)) {
      notice('import-notice', '请在已安装小火箭的 iPhone 或 iPad 上操作，也可按下方说明手动添加。', 'info')
      return
    }
    const subscriptionUrl = action === 'nodes' || action === 'config' ? providerUrl(providerInput.value) : null
    const providerMinutes = byId('provider-minutes').valueAsNumber
    if (action === 'config' && !byId('provider-minutes').reportValidity()) return
    if (action !== 'nodes' && !keys) return requestKeys(action === 'sync' ? 'import-sync' : action)
    if (action === 'config') {
      const yaml = buildMihomoConfig({ subscriptionUrl, providerMinutes, pullMinutes: me.pullMinutes,
        direct: keys.direct, proxy: keys.proxy, sync: keys.sync })
      downloadYaml(yaml, 'adaptive-mihomo.yaml')
      notice('import-notice', '已生成私有配置。导入后选择「规则」模式，在「手选代理组」选择具体节点。')
    } else {
      const url = action === 'nodes' ? subscriptionUrl : action === 'sync' ? keys.syncShadow : keys.shadow
      const uri = shadowrocketImport(action, url)
      notice('import-notice', action === 'sync'
        ? '在小火箭中单独添加状态订阅。请保留实际出口，切勿选用「仅展示」节点。若未唤起应用，可复制状态订阅链接手动添加。'
        : '请在小火箭中确认导入。若未唤起应用，请按下方步骤手动添加。', 'info')
      // Never create a persistent link in the DOM for a private URI.
      try { window.location.assign(uri) } catch {
        notice('import-notice', '当前浏览器无法打开小火箭，请按下方步骤手动添加。', 'error')
      }
    }
  } catch (error) {
    notice('import-notice', error.message, 'error')
  }
}
byId('download-config').onclick = () => providerAction('config')
byId('clear-provider').onclick = () => {
  providerInput.value = ''
  notice('import-notice')
  providerInput.focus()
}
byId('import-shadow-nodes').onclick = () => providerAction('nodes')
byId('import-shadow-rules').onclick = () => providerAction('rules')
byId('import-shadow-sync').onclick = () => providerAction('sync')
function keyAction(action) {
  if (!keys) return requestKeys(action)
  if (action === 'import-sync') return providerAction('sync')
  if (action === 'config' || action === 'rules') return providerAction(action)
  if (action === 'download') {
    downloadYaml(keys.example, 'adaptive-rules.yaml')
    notify('下载文件包含读取链接，请妥善保管。')
  } else if (action !== 'unlock') {
    copy(keys[action], action === 'example' ? '接入示例' : secretFields[action]?.endsWith('key') ? '密钥' : '订阅地址')
  }
}
for (const button of all('[data-link-copy],[data-secret-copy]')) {
  button.onclick = () => keyAction(button.dataset.linkCopy || button.dataset.secretCopy)
}
byId('copy-example').onclick = () => keyAction('example')
byId('download-example').onclick = () => keyAction('download')
submit('key-form', async () => {
  const action = pendingAction, ticket = disclosure
  if (!action) return
  const rotate = action === 'rotate'
  const body = { password: value('key-password') }
  if (rotate) {
    if (!byId('rotation-confirm').checked) return
    body.kind = value('rotation-kind')
  }
  byId('key-password').value = ''
  notice('key-error')
  if (action.startsWith('feed-')) {
    await feeds.execute(action.slice(5), body.password)
    if (ticket === disclosure) closeDialog()
    return
  }
  let result
  try {
    result = await api(rotate ? 'rotate' : 'keys', body)
  } catch (error) {
    if (ticket === disclosure || error.status === 401) throw error
    return
  }
  if (ticket !== disclosure || document.hidden) return
  closeDialog()
  if (rotate) {
    if (body.kind !== 'write') me.legacyRead = false
    if (body.kind !== 'read') me.legacyWrite = false
    show('legacy-notice', me.legacyRead || me.legacyWrite)
    history.replaceState(null, '', '#subscriptions')
    navigate('subscriptions')
  }
  useKeys(result, action, rotate)
}, 'key-error')

function useKeys(result, action, rotate) {
  keys = result
  byId('advanced-import').open = true
  for (const [name, input] of Object.entries(secretFields)) byId(input).value = keys[name] || ''
  text('unlock-keys', '隐藏密钥')
  show('keys-panel', true)
  if (rotate) notify('轮换完成。请将新密钥和订阅地址更新到对应设备。')
  if (action === 'unlock' || rotate) byId('keys-panel').scrollIntoView({ block: 'nearest' })
  else keyAction(action)
}

function element(tag, content, className) {
  const node = document.createElement(tag)
  if (content) node.textContent = content
  if (className) node.className = className
  return node
}
const statusLabels = { active: ['已启用', 'green'], disabled: ['已禁用', ''], invited: ['待激活', 'amber'] }
function memberRow(member) {
  const row = element('tr')
  const status = statusLabels[member.state]
  const cell = element('td')
  cell.append(element('span', status[0], 'tag ' + status[1]))
  const controls = element('div', '', 'button-row')
  const disabled = member.state === 'disabled'
  const change = element('button', disabled ? '恢复' : '禁用', 'button small ' + (disabled ? 'secondary' : 'danger'))
  change.type = 'button'
  change.setAttribute('aria-label', change.textContent + ' ' + member.username)
  change.onclick = () => run(change, async () => {
    if (!window.confirm('确认' + change.textContent + '成员 ' + member.username + '？' +
      (disabled ? '原有密钥会重新生效，已注销的会话不会恢复。' : '其会话和规则访问将被禁用。'))) return
    const page = navigation
    await api('access', { id: member.id, disabled: !disabled })
    if (page !== navigation) return
    if (invitation?.username === member.username) clearInvite()
    notify('成员访问权限已更新。')
    await loadUsers(cursors)
  })
  if (member.state === 'invited') {
    const again = element('button', '重发', 'button small secondary')
    again.type = 'button'
    again.setAttribute('aria-label', '重发邀请给 ' + member.username)
    again.onclick = () => {
      if (window.confirm('为 ' + member.username + ' 重新生成邀请？上一次激活码会失效。')) {
        byId('invite-username').value = member.username
        byId('invite-form').requestSubmit()
      }
    }
    controls.append(again)
  }
  controls.append(change)
  const actions = element('td')
  actions.append(controls)
  row.append(element('td', member.username), element('td', displayUid(member.syncUserId), 'sync-uid'),
    cell, element('td', beijingTime(member.created).slice(0, 10)), actions)
  return row
}
function memberTable(users) {
  if (!users.length) return element('p', '暂无成员。可以在上方创建第一份邀请。', 'empty')
  const table = element('table')
  const header = table.createTHead().insertRow()
  for (const title of ['用户名', '同步用户 ID', '状态', '创建日期', '操作']) header.append(element('th', title))
  const body = table.createTBody()
  for (const user of users) body.append(memberRow(user))
  return table
}
async function loadUsers(stack) {
  const ticket = ++listRequest, page = navigation
  const after = stack.at(-1)
  notice('users-error')
  text('users-summary', '加载中…')
  for (const id of ['previous-users','next-users','refresh-users']) byId(id).disabled = true
  try {
    const data = await api('users' + (after ? '?after=' + encodeURIComponent(after) : ''))
    if (ticket !== listRequest || page !== navigation) return
    cursors = stack
    nextCursor = data.next || ''
    byId('users-list').replaceChildren(memberTable(data.users))
    text('users-summary', '本页 ' + data.users.length + ' 名')
    text('users-page', '第 ' + cursors.length + ' 页')
  } catch (error) {
    if (ticket !== listRequest || page !== navigation) return
    text('users-summary', '更新失败')
    explain(error, 'users-error')
  } finally {
    if (ticket === listRequest) {
      byId('previous-users').disabled = cursors.length === 1
      byId('next-users').disabled = !nextCursor
      byId('refresh-users').disabled = false
    }
  }
}
byId('previous-users').onclick = () => loadUsers(cursors.slice(0,-1))
byId('next-users').onclick = () => loadUsers([...cursors, nextCursor])
byId('refresh-users').onclick = () => loadUsers(cursors)
byId('dismiss-invitation').onclick = clearInvite
byId('copy-invitation').onclick = () => {
  if (invitation) copy([location.origin + '/#accept', '用户名 ' + invitation.username,
    '激活码 ' + invitation.inviteToken, '有效期至 ' + new Date(invitation.expires).toLocaleString('zh-CN')].join('\n'), '邀请信息')
}
byId('reveal-invitation').onclick = () => {
  if (!invitation) return
  const reveal = byId('invitation-token-field').hidden
  show('invitation-token-field', reveal)
  byId('invitation-token').value = reveal ? invitation.inviteToken : ''
  text('reveal-invitation', reveal ? '隐藏激活码' : '显示激活码')
}
submit('invite-form', async () => {
  const page = navigation, ticket = disclosure
  clearInvite()
  const data = await api('invite', { username: value('invite-username') })
  if (page !== navigation) return
  byId('invite-form').reset()
  if (ticket === disclosure && !document.hidden) {
    invitation = data
    text('invitation-name', '已生成 ' + data.username + ' 的邀请')
    text('invitation-expiry', '有效期至 ' + new Date(data.expires).toLocaleString('zh-CN'))
    show('invitation-result', true)
    byId('invitation-result').scrollIntoView({ block: 'nearest' })
  } else notify('邀请已创建，因页面离开前台，激活码已清除。请重发邀请。', 'info')
  await loadUsers([''])
})
restore()
