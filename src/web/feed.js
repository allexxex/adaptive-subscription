import qrcode from './qr.js'

const byId = id => document.getElementById(id)
const show = (id, visible) => { byId(id).hidden = !visible }
const text = (id, s) => { byId(id).textContent = s }
const apple = /iPhone|iPad|iPod/i.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1)
const formats = {
  auto: ['', '自动识别', 'Clash 和 sing-box 可直接添加远程订阅。小火箭请切到上方 Shadowrocket，分别导入节点和配置。'],
  clash: ['/clash.yaml', 'Clash / Mihomo', '添加远程订阅，使用规则模式，在「手选代理组」选择真实节点。默认 REJECT 会拒绝连接，重载后请核对选择。请用支持所含节点协议的 Mihomo 内核。'],
  shadow: ['/shadow.txt', 'Shadowrocket · 节点', '在首页添加 Subscribe 并选择真实节点。再点「2　远程配置」。已有节点和自用配置时，可直接点页面上方「只导入小火箭规则」。'],
  rules: ['/shadow.conf', 'Shadowrocket · 规则', '在「配置 → ＋」粘贴链接，下载后点文件 → 使用配置。首页全局路由选「配置」。会切换当前配置，未匹配流量走所选代理。'],
  sing: ['/sing-box.json', 'sing-box', '在配置中添加远程配置，开启更新。配置使用 TUN，需要 VPN 权限。默认选第一个真实节点，导入或更新后请核对。'],
}

function paint(value, id = 'feed-qr') {
  const qr = qrcode(0, 'M')
  qr.addData(value)
  qr.make()
  const canvas = byId(id)
  const size = qr.getModuleCount(), unit = 10
  canvas.width = canvas.height = (size + 8) * unit
  const ctx = canvas.getContext('2d')
  ctx.fillStyle = '#fff'
  ctx.fillRect(0, 0, canvas.width, canvas.height)
  ctx.fillStyle = '#10182a'
  for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) {
    if (qr.isDark(y, x)) ctx.fillRect((x + 4) * unit, (y + 4) * unit, unit, unit)
  }
}

function saveQR(id, name) {
  const a = document.createElement('a')
  a.download = 'adaptive-' + name + '.png'
  a.href = byId(id).toDataURL('image/png')
  a.click()
}

export function feedController({ api, submit, run, copy, notify, keyDialog, explain, account, beijingTime }) {
  let feed, serial = 0, format = 'auto'
  // These private rule URLs don't require a hosted provider. A pending feed
  // lookup may finish independently while the rule panel is open.
  let shadowSerial = 0, links, mode
  function hideShadow() {
    ++shadowSerial
    links = mode = null
    byId('shadow-qr').width = byId('shadow-qr').height = 1
    byId('shadow-url').value = ''
    text('shadow-status', '')
    show('shadow-panel', false)
    show('shadow-entry', true)
    show('hosted-feed', true)
  }
  function chooseShadow(next) {
    if (!links) return
    mode = next
    const isModule = mode === 'module'
    const url = isModule ? links.moduleUrl : links.configUrl
    const title = isModule ? '规则模块' : '完整配置'
    for (const b of document.querySelectorAll('[data-mode]')) b.setAttribute('aria-pressed', String(b.dataset.mode === mode))
    text('shadow-purpose', isModule
      ? '保留当前配置。模块中的保护规则和已学习规则优先，其他连接仍按原配置处理。'
      : '使用一份独立分流配置，替代当前启用的配置。未匹配的连接走所选代理。请先停用同类模块。')
    text('shadow-label', title + '链接')
    text('shadow-copy', isModule ? '复制模块链接' : '复制配置链接')
    text('shadow-caption', title + ' · 扫码获取链接')
    text('shadow-import', isModule
      ? '小火箭「配置 → 模块 → ＋」粘贴链接，下载并启用模块。'
      : '小火箭「配置 → ＋」粘贴链接，下载后点文件 → 使用配置。')
    text('shadow-schedule', '在小火箭「设置 → ' + (isModule ? '模块' : '配置') + '」开启自动后台更新，建议每天一次。')
    byId('shadow-url').value = url
    show('shadow-open', apple)
    paint(url, 'shadow-qr')
  }
  async function revealShadow(password) {
    const ticket = ++shadowSerial
    const data = { op: 'shadow' }
    if (password) data.password = password
    let result
    try { result = await api('feed', data) } catch (error) {
      if (ticket !== shadowSerial || document.hidden) return
      if (error.code === 'REAUTH_REQUIRED') return keyDialog('feed-shadow')
      throw error
    }
    if (ticket !== shadowSerial || document.hidden) return
    links = result
    const me = account()
    const time = beijingTime(me.syncedAt)
    text('shadow-status', time ? '最近同步 ' + time + ' UTC+8' : me.version === '0' ? '等待首次同步，目前仅含保护规则' : '同步时间未知，请在概览核对')
    show('shadow-entry', false)
    show('hosted-feed', false)
    show('shadow-panel', true)
    chooseShadow('module')
    byId('shadow-title').focus({ preventScroll: true })
    if (matchMedia('(max-width: 760px)').matches) byId('shadow-panel').scrollIntoView({ block: 'start' })
  }
  byId('shadow-start').onclick = event => run(event.currentTarget, () => revealShadow())
  byId('shadow-hide').onclick = () => { hideShadow(); byId('shadow-start').focus() }
  for (const b of document.querySelectorAll('[data-mode]')) b.onclick = () => chooseShadow(b.dataset.mode)
  byId('shadow-copy').onclick = () => copy(byId('shadow-url').value, '规则链接')
  byId('shadow-save').onclick = () => { if (links) saveQR('shadow-qr', 'shadow-' + mode) }
  byId('shadow-url').onclick = event => event.target.select()
  byId('shadow-open').onclick = () => {
    if (!apple || !links) return
    location.assign(mode === 'module' ? 'shadowrocket://install?module=' + links.moduleUrl : 'shadowrocket://config/add/' + links.configUrl)
  }
  function clearHosted() {
    ++serial
    feed = null
    format = 'auto'
    byId('feed-form').reset()
    byId('feed-qr').width = byId('feed-qr').height = 1
    byId('feed-url').value = ''
    for (const key of ['status', 'counts', 'interval']) text('feed-' + key, '')
    for (const id of ['feed-panel', 'feed-form', 'feed-loading']) show(id, false)
    for (const detail of document.querySelectorAll('.feed-tools')) detail.open = false
    show('feed-locked', true)
  }
  function select(key) {
    if (!feed) return
    format = key
    const rules = key === 'rules', shadow = rules || key === 'shadow'
    const [suffix, title, tip] = formats[key]
    for (const button of document.querySelectorAll('[data-format]')) {
      button.setAttribute('aria-pressed', String(button.dataset.format === (rules ? 'shadow' : key)))
    }
    for (const button of document.querySelectorAll('[data-shadow]')) {
      button.setAttribute('aria-pressed', String(button.dataset.shadow === (rules ? 'rules' : 'nodes')))
    }
    show('shadow-tabs', shadow)
    show('open-feed', apple && (shadow || key === 'sing'))
    text('feed-title', title + (rules ? '地址' : '订阅地址'))
    text('feed-tip', tip)
    text('copy-feed', rules ? '复制配置链接' : '复制订阅链接')
    text('qr-caption', title + ' · 扫码获取链接')
    const { total, shadowrocket, singbox } = feed.counts
    const partial = Math.min(shadowrocket, singbox) < total
    text('feed-counts', '生成时共 ' + total + ' 个节点，Clash / sing-box 可转换 ' + singbox + ' 个，小火箭 ' + shadowrocket + ' 个。' +
      (partial ? '不兼容的节点已跳过。' : ''))
    byId('feed-counts').classList.toggle('partial', partial)
    text('feed-interval', rules ? '在「设置 → 配置」开启自动后台更新，建议每天一次。请允许 iOS 后台 App 刷新。'
      : shadow ? '在「设置 → 订阅」开启自动后台更新，建议每 ' + Math.min(24, Math.ceil(feed.minutes / 60)) + ' 小时一次。订阅只更新节点。'
        : '请在客户端开启自动更新，建议每 ' + feed.minutes + ' 分钟拉取一次。')
    byId('feed-url').value = feed.url + suffix
    paint(feed.url + suffix)
  }
  function edit() {
    show('feed-panel', false)
    show('feed-form', true)
    show('feed-cancel', !!feed)
    byId('feed-source').value = ''
    byId('feed-minutes').value = feed?.minutes || account().pullMinutes
    text('feed-form-title', feed ? '更换原机场订阅' : '导入机场订阅')
    text('feed-submit', feed ? '更新订阅' : '生成订阅')
  }
  function display(result) {
    const last = format
    clearHosted()
    show('feed-locked', false)
    if (!result.published) return edit()
    feed = result
    show('feed-panel', true)
    const me = account()
    const sync = beijingTime(me.syncedAt)
    text('feed-status', 'UID ' + me.syncUserId + ' · ' + (sync ? '上次同步 ' + sync + ' UTC+8' : me.version === '0' ? '等待电脑首次同步' : '同步时间未知'))
    select(last)
  }
  function clear() {
    hideShadow()
    clearHosted()
  }
  async function execute(op, password, initial = false) {
    if (op === 'shadow') return revealShadow(password)
    const ticket = ++serial
    const data = { op }
    if (password) data.password = password
    if (op === 'save') {
      data.source = byId('feed-source').value.trim()
      data.minutes = byId('feed-minutes').valueAsNumber
    }
    let result
    try { result = await api('feed', data) } catch (error) {
      if (ticket !== serial || document.hidden) return
      if (error.code === 'REAUTH_REQUIRED') {
        if (initial) clearHosted()
        else keyDialog('feed-' + op)
        return
      }
      if (initial) clearHosted()
      throw error
    }
    if (ticket !== serial || document.hidden) return
    display(result)
    if (op !== 'info') notify(({ delete: '已删除订阅，旧链接已停用。', renew: '旧链接已停用，请在设备上重新导入。', save: '订阅已生成。复制链接或扫码后，在客户端开启更新。' })[op])
  }
  for (const b of document.querySelectorAll('[data-format]')) b.onclick = () => select(b.dataset.format)
  for (const b of document.querySelectorAll('[data-shadow]')) b.onclick = () => select(b.dataset.shadow === 'rules' ? 'rules' : 'shadow')
  byId('copy-feed').onclick = () => copy(byId('feed-url').value, format === 'rules' ? '规则链接' : '订阅链接')
  byId('feed-url').onclick = event => event.target.select()
  byId('save-qr').onclick = () => {
    if (!feed) return
    saveQR('feed-qr', format)
  }
  byId('open-feed').onclick = () => {
    if (!apple || !feed) return
    const url = byId('feed-url').value
    if (format === 'sing') location.assign('sing-box://import-remote-profile?url=' + encodeURIComponent(url) + '#Adaptive')
    if (format === 'shadow') location.assign('shadowrocket://add/' + url)
    if (format === 'rules') location.assign('shadowrocket://config/add/' + url)
  }
  byId('feed-unlock').onclick = event => run(event.currentTarget, () => execute('info'))
  byId('feed-hide').onclick = clear
  byId('feed-edit').onclick = edit
  byId('feed-cancel').onclick = () => display(feed)
  byId('feed-delete').onclick = () => keyDialog('feed-delete')
  byId('feed-renew').onclick = () => keyDialog('feed-renew')
  submit('feed-form', () => execute('save'))
  return {
    clear, execute,
    load() {
      show('feed-loading', true)
      show('feed-locked', false)
      execute('info', null, true).catch(error => explain(error))
    },
  }
}
