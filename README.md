# PI Pocket — PI-Desktop 手机远程访问插件

> 手机扫码即可远程同步使用电脑上的 **PI-Desktop** —— 复用官方原生移动端 `LAN WebUI` 底座，提供多网卡局域网反代网关、Cloudflare 快速/固定域名公网隧道、双层 PIN 纵深安全防护、手机发消息继承本机权限（免本地弹窗）、SSE 零缓冲流式透传与断线自愈。

- **插件 ID**：`local.pi-pocket`
- **当前版本**：`0.2.0`
- **适用版本**：PI-Desktop `>= 0.20.0`
- **运行依赖**：零外部 `node_modules` 依赖（纯 Node.js 标准库实现，内置纯 JS 二维码 SVG 生成器）

---

## 目录

- [核心特性](#核心特性)
- [工作原理](#工作原理)
- [安装方式](#安装方式)
- [快速上手（局域网扫码）](#快速上手局域网扫码)
- [公网访问配置指南（Cloudflare Tunnel）](#公网访问配置指南cloudflare-tunnel)
  - [方式一：快速隧道（Quick Tunnel，零配置）](#方式一快速隧道quick-tunnel零配置)
  - [方式二：固定域名隧道（Named Tunnel，推荐长期使用）](#方式二固定域名隧道named-tunnel推荐长期使用)
  - [cloudflared 安装与路径说明](#cloudflared-安装与路径说明)
- [安全机制与隐私设计](#安全机制与隐私设计)
- [命令面板与配置说明](#命令面板与配置说明)
- [目录结构](#目录结构)
- [开发、测试与打包](#开发测试与打包)
- [常见问题排查（FAQ）](#常见问题排查faq)
- [开源协议](#开源协议)

---

## 核心特性

- **无缝复用原生移动端 WebUI**：自动监听 `~/.pi-desktop/lan-webui.json`（也可手动覆盖上游地址），安全改写外部请求的 `Host` / `Origin` / `Referer` 后转发给 PI-Desktop 原生 `LAN WebUI`，完整保留会话同步、流式输出、模型切换、附件上传与工具审批体验。
- **局域网多网卡智能网关**：默认监听 `0.0.0.0:37181`（端口冲突自动顺延），自动识别物理网卡并避开 VPN / WSL / Windows 移动热点（ICS `192.168.137.1`）等虚拟网卡；支持手动指定网卡 IPv4、配置网卡/IP 黑名单，以及独立控制局域网访问总开关。
- **Cloudflare 公网隧道双模式**：
  - **快速隧道（Quick Tunnel）**：无需注册 Cloudflare 账号，一键分配临时 `https://*.trycloudflare.com` 公网地址，每次启动自动轮换随机公网 PIN。
  - **固定域名（Named Tunnel）**：绑定自有域名与 Cloudflare Tunnel Token，随时通过固定 HTTPS 域名访问；支持宿主重启后自动恢复上次开启的隧道。
- **网络抗干扰与断线自愈**：
  - 强制使用 HTTP/2（`--protocol http2`，TCP 443），规避国内及企业网络封锁 QUIC UDP 7844 导致连不上的问题；
  - 自动剥离 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` 等代理环境变量，避免本机代理软件干扰隧道连接；
  - 周期探活 `cloudflared` 本地 `/ready` metrics 接口，边缘连接中断后按指数退避自动重启恢复。
- **双层纵深防护 + 一码直通**：
  - 外层由 PI Pocket 提供独立 `pi_pocket_auth` Cookie + CSPRNG 随机/自定义 PIN（8–64 位）+ IP/全局三层防爆破限流；
  - 内层完整保留 PI-Desktop 原生 6 位设备配对码、`pi_lan` Cookie 与 CSRF 校验；
  - 在面板顶部粘贴一次 6 位配对码即可写入二维码 `#pair=XXXXXX`，手机扫码通过外层 PIN 后自动保留 hash 预填配对码，实现一码直通。
- **手机发消息继承本机权限（免本地弹窗）**：通过 PI-Desktop 宿主接口（`desktop.control` / `agent/prompt`）直连派发手机端消息，完整沿用桌面端当前会话的权限模式（例如全自动 `Auto`），不再被原生局域网 WebUI 降级为每次本地弹窗询问；完整兼容纯文本 JSON、Multipart 图片/文件附件、`Idempotency-Key` 幂等重放与会话繁忙时的 FIFO 排队及取消，支持在面板「高级设置」中即时开关。
- **SSE 实时流透传 & 智能压缩**：`text/event-stream` 全程零缓冲直传并在客户端断开时即时释放上游连接；普通静态与文本响应（≥ 1 KiB）支持 Brotli (q=6) / Gzip 压缩，显著提升移动网络加载速度。

---

## 工作原理

```text
手机浏览器（局域网 Wi-Fi 或 4G/5G 公网）
   │
   ├─ 局域网：http://<本机局域网IP>:37181
   └─ 公  网：https://<随机或固定域名> ──▶ Cloudflare Edge ──▶ 本机 cloudflared (HTTP/2)
                                                                     │
                                                                     ▼
                                                 PI Pocket 反向代理（0.0.0.0:37181）
                                                   • Fail-closed 来源识别（Host + Socket IP）
                                                   • 局域网总开关 & 外层 PIN 门禁 + 三层防爆破
                                                   • 同源校验 & Host/Origin/Referer 安全改写
                                                   • SSE 零缓冲透传 / Brotli·Gzip 压缩
                                                   • 发消息直连调度（校验 /v1/me、CSRF、只读/归档后走宿主直连）
                                                                     │
                                               ┌─────────────────────┴─────────────────────┐
                                               ▼                                           ▼
                              常规路由 / SSE / 鉴权校验                           发消息直连（可开关）
                         PI-Desktop 原生 LAN WebUI（默认 :37180）         PI-Desktop 宿主 agent/prompt
                           • 原生 6 位设备配对码 + pi_lan + CSRF          • 沿用本机权限模式（如 Auto）
                                                                         • 流式事件自动推回原生 SSE
```

---

## 安装方式

### 方式一：下载 `.piplug` 安装包直接导入（推荐）

1. 前往本仓库的 [Releases 页面](https://github.com/sfw3367/pi-pocket/releases)，下载最新版本的 `local.pi-pocket-0.2.0.piplug`。
2. 打开 **PI-Desktop**，进入左侧 **插件（Plugins）** 页面。
3. 点击 **从本地安装包导入（Install from Package / `.piplug`）**，选择刚下载的 `local.pi-pocket-0.2.0.piplug` 完成安装并启用（确认授予 `ui.panel`、`background.service`、`desktop.control` 权限）。
4. 首次安装或升级后建议重启一次 PI-Desktop，以激活后台网关服务与宿主直连权限。

### 方式二：从源码克隆并本地打包

```bash
git clone https://github.com/sfw3367/pi-pocket.git
```

可在 PI-Desktop 插件管理页中以本地目录方式加载，或在支持 PI-Desktop 插件工具链的环境中运行 `PluginCheck` 与 `PluginPack` 生成 `.piplug` 文件后再导入安装。

---

## 快速上手（局域网扫码）

1. **开启 PI-Desktop 原生局域网 WebUI**：
   打开 PI-Desktop **设置 → 系统 → 局域网 WebUI**，将其开关设为开启状态（默认监听 `37180` 端口并生成 `~/.pi-desktop/lan-webui.json`）。
2. **打开 PI Pocket 控制面板**：
   在插件列表中点击 **PI Pocket** 面板，或按快捷键打开命令面板执行 **`PI Pocket: Open Phone Access Panel`**。
3. **扫码连接手机**：
   - （可选）将 PI-Desktop 设置页显示的 **6 位一次性配对码** 粘贴到 PI Pocket 面板顶部的「一次性扫码配对辅助」输入框中，二维码会自动附带 `#pair=XXXXXX`。
   - 手机与电脑连在同一 Wi-Fi 下，扫描左侧 **局域网访问** 二维码即可直连；若开启了局域网 PIN，先输入局域网 PIN 后将自动进入原生配对界面。

---

## 公网访问配置指南（Cloudflare Tunnel）

通过 Cloudflare Tunnel 穿透，无需公网 IP 或路由器端口映射，即可在 4G/5G 移动网络下随时访问电脑上的 PI-Desktop。

### 方式一：快速隧道（Quick Tunnel，零配置）

1. 在 PI Pocket 面板的 **公网隧道模式与 Cloudflare 配置** 卡片中选中 **快速隧道**。
2. 点击右侧 **公网访问** 卡片右上角开关开启公网隧道。
3. 等待 3–10 秒状态变为 **已就绪**，用手机扫描公网二维码并输入卡片上显示的 **公网 PIN**（每次启动快速隧道会自动轮换随机 PIN，也支持点击「自定义」设置 8–64 位固定 PIN）。

### 方式二：固定域名隧道（Named Tunnel，推荐长期使用）

如果你拥有已托管在 Cloudflare 的域名（例如 `example.com`），可以配置一条永久固定的子域名（例如 `pi.example.com`）：

1. 登录 [Cloudflare Zero Trust 控制台](https://one.dash.cloudflare.com/)，进入 **Networks → Tunnels**，点击 **Create a tunnel**（类型选择 **Cloudflared**），输入隧道名称（如 `pi`）并保存。
2. 在安装引导页中复制形如 `cloudflared service install eyJ...` 命令末尾的 **Tunnel Token**（以 `eyJ` 开头的长字符串）。
3. 进入该隧道的 **Published application routes / Public Hostname** 页面，点击 **Add route** 添加公网路由：
   - **Subdomain**：`pi`（按需自定义）
   - **Domain**：选择你的域名（如 `example.com`）
   - **Service Type**：`HTTP`
   - **URL**：`127.0.0.1:37181`（即完整地址 `http://127.0.0.1:37181`，与 PI Pocket 面板中显示的本地代理端口一致）
4. 回到 **PI Pocket** 面板：
   - 隧道模式切换到 **固定域名**；
   - **固定域名（Hostname）** 填入 `pi.example.com`（不含 `https://`）；
   - **Cloudflare Tunnel Token** 粘贴第 2 步复制的 Token；
   - 点击 **保存隧道配置**，随后打开右侧 **公网访问** 开关即可连接。
5. 开启后，即使电脑重启或 PI-Desktop 重启，插件也会自动恢复该固定域名隧道；并且支持在面板中查看/自定义长期公网 PIN。

### `cloudflared` 安装与路径说明

插件按以下顺序自动查找 `cloudflared` 可执行文件：

1. 面板中手动填写的「`cloudflared` 路径覆盖」；
2. 系统 `PATH` 中的 `cloudflared`；
3. 常见系统安装目录（如 Windows 的 `Program Files` / `Program Files (x86)`、macOS 的 Homebrew 路径）；
4. 插件数据目录下的缓存目录（若未安装，开启隧道时也会尝试自动下载对应平台二进制）。

若自动下载受限，推荐提前手动安装：

- **Windows (winget)**：
  ```powershell
  winget install --id Cloudflare.cloudflared
  ```
- **macOS (Homebrew)**：
  ```bash
  brew install cloudflared
  ```
- **Linux**：参考 [Cloudflare 官方安装文档](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/)，或安装后在面板「`cloudflared` 路径覆盖」中填入绝对路径。

---

## 安全机制与隐私设计

| 防护层 | 实现细节 |
| --- | --- |
| **来源分类 Fail-Closed** | 结合 HTTP `Host` 与底层 Socket `remoteAddress` 双重判定（`loopback` / `lan` / `public`）；伪造 `Host: 127.0.0.1` 会被收紧为 `lan`，来自 Cloudflare 边缘的 `127.0.0.1` 隧道连接始终严格保持 `public`。 |
| **三层防爆破限流** | 单 IP 60 秒内失败 5 次锁定 60 秒；全局 60 秒内失败 50 次锁定 30 秒。公网来源优先采信 `cf-connecting-ip`，绝不信任可伪造的 `x-forwarded-for`。 |
| **Cookie 安全属性** | 外层 `pi_pocket_auth` 使用 HMAC-SHA256 签名，设置 `HttpOnly`、`SameSite=Lax`（有效期 30 天），HTTPS 访问自动附带 `Secure` 标记，同时为透传的内层 `pi_lan` Cookie 自动补齐 `Secure`。 |
| **密钥与配置隔离** | 插件所有运行配置独立原子写入 `<dataDir>/pocket-config.json`（文件权限 `0600`），与 PI-Desktop 宿主管理的 `settings.json` 完全隔离；读取/写入前自动检测文件变更防止旧进程覆写。 |
| **Token 保护** | `tunnelToken` 仅在后端写入磁盘，前端面板只接收 `hasTunnelToken` 布尔状态从不回显明文；启动 `cloudflared` 时通过 `TUNNEL_TOKEN` 环境变量传入，不出现在命令行参数中。 |
| **同源校验** | 对外部非 GET/HEAD 请求先校验外部 `Origin` / `Referer` 同源性，通过后再重写为上游 LAN WebUI 地址转发。 |
| **宿主直连权限边界** | 开启「手机发消息继承本机权限」时，拦截 `POST /v1/sessions/:id/turns` 前仍严格经过外层 PIN 门禁 + 上游 `GET /v1/me`（原生 `pi_lan` Cookie、常时间比对 `X-CSRF-Token`、`access.chat`）+ `GET /v1/sessions/:id`（`readOnly` / `archived` / `canSelectModel`）校验；关闭开关或启用自定义上游时自动退回原生透传，且不再派发排队消息。开启期间请务必使用强公网 PIN 并妥善保管。 |

---

## 命令面板与配置说明

### 注册命令

| 命令 ID | 命令名称 | 功能说明 |
| --- | --- | --- |
| `pi-pocket.open` | `PI Pocket: Open Phone Access Panel` | 打开 PI Pocket 手机访问控制面板 |
| `pi-pocket.tunnel.toggle` | `PI Pocket: Toggle Public Tunnel` | 快速开启或关闭公网 Cloudflare 隧道 |

### 后台服务与权限

- **后台服务**：`pocket-gateway`（`PI Pocket Remote Gateway`），随 PI-Desktop 启动自动拉起本地代理并按需恢复上次开启的公网隧道。
- **申请权限**：`ui.panel`、`background.service`、`desktop.control`（用于「手机发消息继承本机权限」宿主直连调度）。

### 持久化配置文件

- 默认路径：`~/.pi-desktop/plugins/data/local.pi-pocket/pocket-config.json`
- 若检测到早期版本的 `settings.json`，首次加载时会自动一次性迁移至 `pocket-config.json`。

---

## 目录结构

```text
.
├── manifest.json             # PI-Desktop 插件清单（权限、命令、后台服务、国际化描述）
├── main.js                   # 插件主入口（生命周期管理、命令/服务注册、面板 IPC 分发）
├── lib/
│   ├── desktop-turn.js       # 宿主直连发消息调度（/v1/me+CSRF 校验、Multipart 附件、幂等与 FIFO 排队）
│   ├── ip.js                 # 多网卡识别、虚拟网卡过滤与 Fail-Closed 来源分类
│   ├── proxy.js              # Host/Origin 改写反向代理、PIN 门禁、三层限流、SSE 透传与压缩
│   ├── qr-svg.js             # 零依赖纯 JS ISO/IEC 18004 QR Code SVG 生成器
│   ├── service.js            # 网关与隧道生命周期编排、/ready 健康探活、宿主权限探测与指数退避自愈
│   ├── settings.js           # pocket-config.json 原子持久化、防覆写重载与旧配置迁移
│   ├── tunnel.js             # cloudflared 自动发现/下载、Quick & Named 隧道进程管理
│   └── upstream.js           # ~/.pi-desktop/lan-webui.json 实时监听与上游连通探测
├── renderer/
│   ├── index.html            # 控制面板页面结构
│   ├── app.js                # 面板交互逻辑与中英文双语界面
│   └── styles.css            # 面板样式表
├── tests/
│   ├── desktop-turn.test.js  # 宿主直连发消息、安全门禁、附件解析、幂等与排队自动化测试
│   └── pi-pocket.test.js     # 反代网关、限流、隧道与端到端回归测试（Node.js 内置 node:test）
├── CHANGELOG.md              # 中文更新日志
├── LICENSE                   # MIT 开源协议
└── README.md                 # 本说明文档
```

---

## 开发、测试与打包

本项目使用 Node.js 内置测试运行器 `node:test`，无需安装任何 npm 依赖：

```bash
# 运行全部单元与回归测试（需 Node.js >= 18）
node --test ./tests/pi-pocket.test.js ./tests/desktop-turn.test.js
```

打包 `.piplug` 安装包时，请使用 PI-Desktop 官方提供的 `PluginCheck` 与 `PluginPack` 工具（PI-Desktop 安装器要求 `.piplug` 为无压缩 STORE 模式的归档，请勿直接用常规压缩软件打包）。

---

## 常见问题排查（FAQ）

**1. 面板提示「需要先开启 PI-Desktop 原生局域网 WebUI」？**
请前往 PI-Desktop **设置 → 系统 → 局域网 WebUI** 打开开关，然后点击 PI Pocket 面板中的「重新检测」。如果自定义了非默认上游地址，可在底部「高级设置与诊断」中填写「手动覆盖上游地址」（例如 `http://127.0.0.1:37180`）。

**2. 局域网扫码连不上电脑？**
- 确认手机与电脑处于同一局域网，且未开启路由器 AP 隔离；
- 检查电脑防火墙是否放行代理端口（默认 TCP `37181`）；
- 若默认选中了 VPN/虚拟机网卡，请在局域网卡片下拉框切换到真实 Wi-Fi/以太网 IP，或将虚拟网卡名称加入「忽略的网卡名或 IP」。

**3. 固定域名访问报 Cloudflare `502 Bad Gateway`？**
- 确认 Cloudflare Tunnel 的 Public Hostname 指向 `http://127.0.0.1:37181`（与面板顶部显示的本地代理实际端口一致）；
- 确认 PI-Desktop 原生局域网 WebUI 处于运行状态（顶部上游状态灯为绿色）。

**4. 开启公网隧道一直停留在「连接中」？**
- 查看是否已安装 `cloudflared`（顶部 `cloudflared` 状态指示灯）；
- 若所在网络封锁特殊端口，插件已默认采用 `--protocol http2` 并剥离系统代理环境变量；可尝试检查本机是否能直连 Cloudflare 443 端口。

**5. 手机发消息仍提示在电脑上点允许，或面板提示「需重启 PI-Desktop 激活权限」？**
- 升级至 `0.2.0` 后新增了 `desktop.control` 权限，请在 PI-Desktop 插件页确认授权并**重启一次 PI-Desktop**；
- 打开 PI Pocket 面板 → 展开「高级设置与诊断」，确认「手机发消息继承本机权限（免本地弹窗）」为开启状态，且状态徽标显示 **已生效（宿主直连）**；
- 若填写了「手动覆盖上游地址」，宿主直连会自动暂停（仅针对本机原生 LAN WebUI 生效），清空覆盖地址后即可恢复；
- 该功能会继承桌面端对应会话当前的权限模式（如 `Auto`），请确保桌面端会话已设为期望的权限模式。

---

## 开源协议

本项目基于 [MIT License](./LICENSE) 开源。
