import qrcode from './qr.js'

const byId = id => document.getElementById(id)
const show = (id, visible) => { byId(id).hidden = !visible }
const text = (id, s) => { byId(id).textContent = s }
const apple = /iPhone|iPad|iPod/i.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1)
const formats = {
  auto: ['', '自动识别', '复制到客户端的订阅栏。识别不正确时，请切换上方格式。小火箭另需添加远程规则。'],
  clash: ['/clash.yaml', 'Clash / Mihomo', '添加远程订阅，使用规则模式，在「手选代理组」选择真实节点。默认 REJECT 会拒绝连接，重载后请核对选择。请用支持所含节点协议的 Mihomo 内核。'],
  shadow: ['/shadow.txt', 'Shadowrocket · 节点', '在首页添加 Subscribe 并选择真实节点。再点上方「2　远程规则」，添加分流配置。'],
  rules: ['/shadow.conf', 'Shadowrocket · 规则', '在「配置 → ＋」中添加远程配置，选中它并把全局路由设为「配置」。节点和规则分别开启更新。'],
  sing: ['/sing-box.json', 'sing-box', '在配置中添加远程配置，开启更新。配置使用 TUN，需要 VPN 权限。默认选第一个真实节点，导入或更新后请核对。'],
}

function paint(value) {
  const qr = qrcode(0, 'M')
  qr.addData(value)
  qr.make()
  const canvas = byId('feed-qr')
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

export function feedController({ api, submit, run, copy, notify, keyDialog, explain, account, beijingTime }) {
  let feed, serial = 0, format = 'auto'
  function clear() {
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
    text('copy-feed', rules ? '复制规则链接' : '复制订阅链接')
    text('qr-caption', title + ' · 扫码获取链接')
    const { total, shadowrocket, singbox } = feed.counts
    const partial = Math.min(shadowrocket, singbox) < total
    text('feed-counts', '生成时共 ' + total + ' 个节点，Clash / sing-box 可转换 ' + singbox + ' 个，小火箭 ' + shadowrocket + ' 个。' +
      (partial ? '不兼容的节点已跳过。' : ''))
    byId('feed-counts').classList.toggle('partial', partial)
    text('feed-interval', '请在客户端开启自动更新，建议每 ' + (rules ? account().pullMinutes : feed.minutes) + ' 分钟拉取一次。')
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
    clear()
    show('feed-locked', false)
    if (!result.published) return edit()
    feed = result
    show('feed-panel', true)
    const me = account()
    const sync = beijingTime(me.syncedAt)
    text('feed-status', 'UID ' + me.syncUserId + ' · ' + (sync ? '上次同步 ' + sync + ' UTC+8' : me.version === '0' ? '等待电脑首次同步' : '同步时间未知'))
    select(last)
  }
  async function execute(op, password, initial = false) {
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
        if (initial) clear()
        else keyDialog('feed-' + op)
        return
      }
      if (initial) clear()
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
    const a = document.createElement('a')
    a.download = 'adaptive-' + format + '.png'
    a.href = byId('feed-qr').toDataURL('image/png')
    a.click()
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
