# 更新日志

本文件记录 **PI Pocket (`local.pi-pocket`)** 的主要变更历史。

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
