# 源码与测试样本

## 项目边界

本仓库独立维护自适应分流的 HTTPS 规则站点。初始提交 `c63bfbbb250f3a3d4ec5e528a4a89a78d83f8059` 从原项目提取了单账号 `cva-rule-origin` 站点，版本为 `0.1.0-rc.3-rules.2`。多账号版保留规则协议和管理员的旧数据对象，加入同源网页、账号隔离、邀请、密钥轮换和周期偏好。部署和默认测试均在此仓库内完成。

这里不包含桌面客户端、Mihomo 内核、Shadowrocket 应用、代理节点或可用账号。与这些客户端的互操作以文件格式和发布协议为界。使用者自行选择站点、桌面发布器和出口。操作步骤见 [README.md](README.md)。

## 代码入口

| 文件 | 职责 |
| --- | --- |
| [wrangler.jsonc](wrangler.jsonc) | Worker 入口、资源加载规则、两个 Durable Object 绑定与按序迁移 |
| [src/index.mjs](src/index.mjs)、[src/assets.mjs](src/assets.mjs)、[src/web/](src/web/) | 同源路由、响应头、网页和静态资源 |
| [src/feeds.mjs](src/feeds.mjs) | 验证公网来源，按账号用 AES-256-GCM 加密原地址，派生可撤销链接，并按 User-Agent 分发配置 |
| [src/formats.mjs](src/formats.mjs)、[src/clash.mjs](src/clash.mjs) | 解析节点并按字段重新生成 Mihomo、Shadowrocket 与 sing-box 配置 |
| [src/web/feed.js](src/web/feed.js) | 整合订阅界面，复制链接和本地二维码。依赖 qrcode-generator（Kazuhiko Arase，MIT），从锁定依赖提供同源脚本 |
| [src/web/subscription.js](src/web/subscription.js) | 浏览器本地生成完整 Mihomo 配置和小火箭导入入口。原始机场地址不会提交给云端 |
| [test/subscription.test.mjs](test/subscription.test.mjs)、[test/accounts.test.mjs](test/accounts.test.mjs) | 合成订阅、更新周期、凭据隔离、账户与旧数据迁移 |
| [test/browser.mjs](test/browser.mjs) | 可选的本地 HTTPS 测试站点与隔离 Edge 界面验收 |
| [src/security.mjs](src/security.mjs)、[src/directory.mjs](src/directory.mjs) | 账号标识、密钥派生、口令校验、用户名目录和来源限流 |
| [src/account.mjs](src/account.mjs) | 每账号独立的 SQLite 对象，处理登录、会话、邀请、状态和周期偏好 |
| [src/snapshots.mjs](src/snapshots.mjs) | 核对权限、版本和摘要，原子写入当前快照及渲染文件，支持旧数据 |
| [src/sync.mjs](src/sync.mjs)、[test/sync.test.mjs](test/sync.test.mjs) | 生成展示 ID 和独立状态节点，使用内存 SQLite 和暂停上传测试确认的并发保护 |
| [src/protocol.mjs](src/protocol.mjs) | 规范化、uint64 版本、摘要校验、Mihomo 与 Shadowrocket 规则渲染 |
| [test/local-origin.mjs](test/local-origin.mjs) | 使用临时目录、随机测试凭据、回环网络和本地 Wrangler 的测试工具 |

## 测试来源与复核

**整合订阅。** `test/hosted-feed.test.mjs` 在一次性的回环 Worker 中加载 `test/fixtures/provider-worker.mjs` 作为模拟上游，生产入口不加载此文件。可将 `MIHOMO_BINARY` 与 `SING_BOX_BINARY` 指向本机的兼容内核，再运行 `npm test`。额外检查包括解析整合配置与使用本机回环入口模拟 sing-box 分流。测试不修改系统代理、DNS 或 TUN。格式样本均为合成数据。

**扫码和复制。** 将 `CVA_PLAYWRIGHT` 和 `CVA_JSQR` 设为本机 playwright-core 和 jsqr 包的绝对路径，在装有 Edge 的 Windows 上运行 `node test/feed-browser.mjs`。用独立解码器逐个检查桌面和移动布局的二维码、下载图片及剪贴板地址，并确认已撤销的链接不可读取。用 `node test/browser.mjs` 复核登录、保存偏好、密钥、账号切换和本地导出。

**同步状态。** 展示 ID 取 `SHA256("cva-sync-user-v1:" + account.id)` 的前 12 位大写十六进制字符。短 ID 仅供显示，不用于鉴权或对象寻址。每个现有对象按需增加单行 `confirmation` 表，以版本和摘要关联当前快照。新版本直接采用发布事务的 `publication.updated`。旧版 v1 缺失的时间不补写当前时间。确认只变更关联时间，不重新签名或改写快照。状态文件在读取鉴权后生成，ETag 根据实际返回字节计算。同一秒内重复确认可显示相同时间并返回相同 ETag。

**客户端边界。** `sync.yaml` 只有一项 `type: reject`，没有服务器或端口。`sync.txt` 将一条 SIP002 URI 以标准 Base64 封装，使用固定占位值 `aes-128-gcm:display-only`、`sync.invalid:1` 与百分号编码的标签。二者均无实际节点数据。状态节点是单独的订阅，不能推断手机已经同步规则。

**旧版迁移。** [test/fixtures/v1.mjs](test/fixtures/v1.mjs) 保存本仓库初始提交的 `src/index.mjs`，增加来源注释并调整协议模块的相对路径。它复用当前协议模块，供本地测试建立 v1 的存储结构和已有数据。该文件不是生产入口。迁移请保留原有类、绑定及对象名。

**协议样本。** [test/golden.go](test/golden.go) 调用兼容内核的 `github.com/metacubex/mihomo/component/subbridge`，在内存里构造请求，使用保留示例域名和人为构造的读写值。样本记录的内核源码提交为 `5d615f3516b0035fe1ee9ca3d60047ff185158e4`，生成工具为 Go 1.26.12。此标识指生成时的兼容内核源码，不保证标准上游内核提供相同模块。

- [样本说明](test/fixtures/README.md) 和 [元数据](test/fixtures/go-5d615f35.json) 记录生成器、工具链和校验值。发布源码时须一并保留 `test/fixtures/go-5d615f35.json.gz`。
- [加载器](test/fixtures/load-golden.mjs) 校验压缩文件和原始 JSON 的长度及 SHA-256，并校验规范换行后的生成器源码。默认协议测试覆盖 6 组快照和 22 组主机名输入，含跨越 JavaScript 安全整数范围的版本及 20,000 条规则的上限样本。
- 仅复核协议可执行 `node --test test/protocol.test.mjs`。常规 `npm test` 无需下载 Go 依赖。不要用待测 JavaScript 实现的输出替换独立样本。

**可选互操作。** 在隔离的开发环境中显式设置以下本机环境变量。切勿指向日用程序、真实订阅或生产机密。默认 CI 不设置这些变量。

| 变量 | 命令 | 作用 |
| --- | --- | --- |
| `CVA_PLAYWRIGHT` | `npm run test:browser` | 选择另行安装的 Playwright 包绝对路径。需要本机 Edge。用合成邀请、账号与机场链接检查导入、界面和网络边界，剪贴板在测试上下文中模拟 |
| `CVA_TEST_CORE` | `npm test` | 指定可信兼容内核的可执行文件绝对路径。测试会启动临时进程，在回环地址上验证桌面发布与撤回 |
| `CVA_CORE_SOURCE`、`CVA_GO` | `npm run test:interop` | 分别指向含 `go.mod` 的兼容模块目录和 Go 可执行文件，使用已有模块缓存重算样本并比较，不自动改写文件 |

本地模拟不能证明线上配额、iOS 后台更新、设备选路和真实节点效果。请在自己的测试部署及设备上分别验证。

编排层可从 `src/web/subscription.js` 导入 `buildMihomoConfig({subscriptionUrl,providerMinutes,pullMinutes,proxy,direct,sync})`。输入合成 HTTPS 机场地址、两个整数分钟数、同账号的 `proxy.yaml`、`direct.yaml` 和 `sync.yaml` 完整链接。省略 `sync` 时从同一规则根地址推导。仅本地回环测试允许规则源使用 HTTP。手选代理组使用 `original-subscription`，两个规则提供器为 `cva-subbridge-proxy` 和 `cva-subbridge-direct`。测试时核对 `cva-sync-status` 仅由展示组使用。只在隔离配置下启动测试内核，先核对默认拒绝，再手选模拟节点，分别更新节点、规则及状态，观察请求实际出口。

## 独立源码包

在仓库根目录运行 `pwsh -File ./scripts/Package-Source.ps1`。脚本从白名单生成 `dist/adaptive-subscription-v<版本>-source.zip` 和同名的 `.sha256` 校验文件，逐项验证归档内容，拒绝覆盖已有文件。解压后进入顶层目录，按上方步骤安装并测试。包中不含本地依赖、已编译应用、真实订阅、运行状态和部署密钥。请勿将生成的个人 YAML 放入源码包。

## 许可与归属

初始站点与当前 [package.json](package.json) 均声明 `GPL-3.0-only`。许可全文见 [LICENSE](LICENSE)。保留原有版权和许可声明。许可正文中的 Free Software Foundation 版权声明适用于该许可文本。仓库未据此指定项目代码的版权人。

构建与测试使用 Wrangler，版本和依赖许可证标识见 [package-lock.json](package-lock.json)。依赖、可选外部内核及客户端按各自许可使用。归档项目源码应保留本说明、许可证、源码、测试样本、锁文件及部署配置。排除 `node_modules`、本地数据库、会话、部署凭据、真实规则快照及包含私有链接的文件。
