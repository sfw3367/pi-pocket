# 更新日志

本文件记录 **PI Pocket (`local.pi-pocket`)** 的主要变更历史。

## [0.2.0] - 2026-12-18

### 新增功能
- **手机发消息继承本机权限（免本地弹窗）**：新增 `lib/desktop-turn.js` 宿主直连调度模块，拦截经 PIN 认证后的 `POST /v1/sessions/:id/turns` 请求，在完整复用原生 `GET /v1/me`（设备 Cookie + 常时间 `X-CSRF-Token` + `access.chat`）与 `GET /v1/sessions/:id`（`readOnly` / `archived` / `canSelectModel`）校验后，通过 `pi.desktop.invoke("agent/prompt")` 直连派发，完整继承桌面端当前权限模式（如全自动 `Auto`）而不触发原生局域网 WebUI 的每次弹窗询问。
- **完整兼容原生发消息协议**：支持纯文本 `application/json` 与 `multipart/form-data` 图片/文件附件（含二进制安全解析、PNG/JPEG/GIF/WebP 魔数识别、暂存至会话 scratch 目录与并发上传限流）、`Idempotency-Key` 幂等重放与冲突检测，以及会话繁忙时的本地 FIFO 排队（基于 `session:turnEnded` 事件与兜底轮询自动推进）、`GET /v1/sessions/:id` 队列合并和 `POST /v1/turns/pocket-q-*:cancel` 排队取消。
- **面板即时开关与实时状态徽标**：在高级设置新增「手机发消息继承本机权限（免本地弹窗）」即时切换开关（`inheritDesktopPermissions`，默认开启）与中英文状态徽标（生效 / 已关闭 / 自定义上游暂停 / 需重启激活权限 / 排队数）。
- **新增 `desktop.control` 权限声明**：在 `manifest.json` 中补充 `desktop.control` 权限以启用宿主直连能力。

### 修复与加固
- 适配 PI-Desktop 宿主 `agent/getStatus` 嵌套 `{ status: { sessionId, isRunning } }` 返回结构与 IPC 异常错误码提取。
- 加固上传流中止/超时处理，防止客户端断连导致并发上传槽位泄漏；修复 Multipart 边界前缀碰撞与 RFC 2046 行尾空白解析。
- 修复关闭直连开关后队列派发行为（暂停继续派发的同时保留排队可视化与取消能力，重新开启后自动续跑），以及合并 `GET /v1/sessions/:id` 时保留上游 `Set-Cookie`（HTTPS 自动补齐 `Secure`）与其他响应头。
- 修复 `SettingsStore.save` 写链异常后的恢复机制，并补充 `tests/desktop-turn.test.js`（全部单元与集成测试共 21 项通过）。

## [0.1.0] - 2026-12-18

### 新增功能
- 实现基于 PI-Desktop 原生 `LAN WebUI` 的反向代理网关，支持 `Host` / `Origin` / `Referer` 安全改写、SSE 零缓冲流式透传与 Brotli / Gzip 压缩。
- 实现局域网多网卡自动优选、手动网卡/IP 切换、网卡黑名单与局域网总开关控制。
- 支持 Cloudflare **快速隧道（Quick Tunnel）** 与 **固定域名隧道（Named Tunnel）** 双模式；强制 HTTP/2（TCP 443）并自动剥离本地代理环境变量。
- 实现 `cloudflared` `/ready` 周期健康探活、边缘断连指数退避自动重连，以及 PI-Desktop 重启后自动恢复上次开启的隧道。
- 内置纵深双层安全防护：独立外层 PIN 门禁（支持 8–64 位自定义）、IP/全局三层防爆破限流、HTTPS `Secure` Cookie 自动升级，以及 `#pair=XXXXXX` 一次性扫码配对直通。
- 内置零依赖纯 JS ISO/IEC 18004 QR Code SVG 生成器与中英文双语控制面板。

### 修复与加固
- 将插件配置存储迁移至独立的 `pocket-config.json`（保留旧 `settings.json` 一次性迁移），与 PI-Desktop 宿主设置彻底隔离。
- 新增基于文件状态签名的磁盘变更自动重载机制（`reloadIfChangedSync`），避免多实例或外部更新时旧内存覆写 Token。
- 修复 `startTunnel()` 参数校验时机与 `autoRestoreIfNeeded()` 并发幂等去重逻辑。
- 修复异步调用 `pi.plugin.getDataPath()` 并补齐后台服务清单 `label` 字段。
