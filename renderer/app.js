(function () {
  "use strict";

  const bridge = window.pluginBridge;

  const I18N = {
    "zh-CN": {
      title: "PI Pocket 手机访问",
      subtitle: "手机扫码远程同步使用 PI-Desktop（局域网 + Cloudflare 公网隧道）",
      refresh: "刷新",
      proxyRunning: "代理运行中",
      proxyStopped: "代理未启动",
      upstreamOk: "上游 LAN WebUI 正常",
      upstreamOff: "上游 LAN WebUI 未开启",
      upstreamErr: "上游连接失败",
      upstreamWarnTitle: "需要先开启 PI-Desktop 原生局域网 WebUI",
      upstreamWarnBody:
        "PI Pocket 复用 PI-Desktop 内置移动端界面与实时会话能力。请先在 PI-Desktop「设置 → 系统 → 局域网 WebUI」中开启服务。",
      recheck: "重新检测",
      cloudflaredReady: "cloudflared 已就绪",
      cloudflaredMissing: "首次开启公网时自动下载 cloudflared",
      pairHelperTitle: "一次性扫码配对辅助（可选）",
      pairHelperSub:
        "粘贴 PI-Desktop 设置页中显示的 6 位设备配对码，将实时拼入下方二维码（#pair=XXXXXX），仅驻留内存不落盘。",
      pairPlaceholder: "6位配对码",
      pairApplied: "已写入二维码",
      clear: "清除",
      lanTitle: "局域网访问",
      lanSub: "手机与电脑在同一 Wi-Fi 或虚拟局域网（Tailscale 等）时扫码直连",
      lanDisabledPlaceholder: "局域网访问已关闭",
      lanNoIpPlaceholder: "未检测到可用局域网 IP",
      adapterLabel: "网卡 / IPv4 选择",
      autoSelect: "自动选择",
      manualIpPlaceholder: "手动指定 IPv4（可选，留空自动）",
      apply: "应用",
      lanPinLabel: "局域网 PIN 保护",
      lanPinHint: "PI-Desktop 原生自带 6 位设备配对；开启此项将叠加一层独立访问密码。",
      publicTitle: "公网访问",
      publicSub: "通过 Cloudflare Tunnel 随时随地使用手机访问（强制 PIN 保护）",
      startPublic: "开启公网访问",
      stopPublic: "关闭公网访问",
      cancelReconnect: "停止重连",
      startingPublic: "启动中…",
      publicIdlePlaceholder: "点击上方按钮开启公网隧道",
      publicPinLabel: "公网 PIN（强制开启）",
      publicPinQuickHint: "快速隧道每次重启会自动轮换随机密码；自定义密码后不会自动轮换。",
      publicPinNamedHint: "固定域名模式下公网密码保持不变，可随时手动刷新或自定义。",
      copy: "复制",
      copied: "已复制",
      show: "显示",
      hide: "隐藏",
      refreshPin: "换一个",
      customPin: "自定义",
      customPinPlaceholder: "8-64 位英文/数字/常用符号",
      save: "保存",
      cancel: "取消",
      tunnelModeTitle: "公网隧道模式与 Cloudflare 配置",
      tunnelModeSub: "支持零配置随机域名（Quick Tunnel）和自有固定域名（Named Tunnel）",
      modeQuick: "快速隧道（随机域名）",
      modeNamed: "固定域名（Named Tunnel）",
      quickGuide:
        "无需 Cloudflare 账号，每次开启自动分配临时 https://*.trycloudflare.com 地址，并强制 HTTP/2（TCP 443）与 /ready 断线自愈。",
      namedOriginLabel: "Cloudflare 后台 Service 目标地址",
      namedOriginHint: "在 Cloudflare Zero Trust → Networks → Tunnels 中将 Public Hostname 的 HTTP Service 指向此地址。",
      fixedHostnameLabel: "固定域名（Hostname）",
      fixedHostnamePlaceholder: "例如 pi.example.com",
      tokenLabel: "Cloudflare Tunnel Token",
      tokenConfigured: "已配置 Token（只写不回显）",
      tokenUnconfigured: "未配置",
      tokenPlaceholder: "粘贴新 Token（留空则保持原有 Token 不变）",
      clearToken: "清除 Token",
      cloudflaredPathLabel: "cloudflared 路径覆盖（可选）",
      cloudflaredPathPlaceholder: "留空自动检测系统 PATH 或自动下载",
      saveTunnelConfig: "保存隧道配置",
      advancedTitle: "高级设置与诊断",
      advancedSub: "本机权限继承、代理端口、非 SSE 压缩、上游地址覆盖与网卡黑名单",
      inheritDesktopPermissionsLabel: "手机发消息继承本机权限（免本地弹窗）",
      inheritDesktopPermissionsHint:
        "开启后，手机发送的对话将通过宿主直连触发并沿用本机权限模式（如全自动 auto），不再被原生局域网 WebUI 降级为每次询问。请确保公网 PIN 强度并妥善保管。",
      dispatchActive: "已生效（宿主直连）",
      dispatchQueued: "排队 {n}",
      dispatchDisabled: "已关闭（走原生 LAN）",
      dispatchPausedUpstream: "已暂停（自定义上游）",
      dispatchNeedRestart: "需重启 PI-Desktop 激活权限",
      proxyPortLabel: "本地代理端口（默认 37181）",
      compressionLabel: "启用 Brotli / Gzip 压缩（自动跳过 SSE 实时流）",
      upstreamOverrideLabel: "手动覆盖上游地址（可选）",
      upstreamOverridePlaceholder: "留空自动读取 ~/.pi-desktop/lan-webui.json",
      blacklistLabel: "忽略的网卡名或 IP（逗号分隔）",
      blacklistPlaceholder: "例如 vEthernet, 192.168.137.1",
      saveAdvanced: "保存并应用",
      restartProxy: "重启本地代理",
      resetBtn: "恢复默认设置",
      resetConfirm: "确认清空所有配置并重置？",
      phaseIdle: "未启动",
      phaseDownloading: "正在下载 cloudflared…",
      phaseStarting: "正在启动隧道进程…",
      phaseRegistering: "正在注册 Cloudflare 边缘节点…",
      phaseReady: "公网隧道在线",
      phaseReconnecting: "断线自动重连中…",
      phaseError: "隧道异常",
      readyConns: "边缘连接",
      physicalTag: "物理网卡",
      virtualTag: "虚拟/VPN",
      savedToast: "已保存",
      pinRefreshedToast: "已刷新访问密码",
      resetDoneToast: "已恢复默认设置",
    },
    en: {
      title: "PI Pocket Phone Access",
      subtitle: "Remote phone access to PI-Desktop over LAN and Cloudflare Tunnel",
      refresh: "Refresh",
      proxyRunning: "Proxy Active",
      proxyStopped: "Proxy Stopped",
      upstreamOk: "LAN WebUI Ready",
      upstreamOff: "LAN WebUI Disabled",
      upstreamErr: "Upstream Unreachable",
      upstreamWarnTitle: "Enable PI-Desktop Native LAN WebUI First",
      upstreamWarnBody:
        "PI Pocket proxies PI-Desktop's built-in mobile WebUI and real-time SSE sessions. Please enable it in Settings → System → LAN WebUI.",
      recheck: "Re-check",
      cloudflaredReady: "cloudflared Ready",
      cloudflaredMissing: "cloudflared will download on first start",
      pairHelperTitle: "One-Scan Pairing Code Helper (Optional)",
      pairHelperSub:
        "Paste the 6-digit pairing code from PI-Desktop LAN WebUI settings to embed #pair=XXXXXX in both QR codes (memory-only, never saved).",
      pairPlaceholder: "6-digit code",
      pairApplied: "Embedded in QR",
      clear: "Clear",
      lanTitle: "LAN Access",
      lanSub: "Scan on the same Wi-Fi or virtual LAN (Tailscale, etc.)",
      lanDisabledPlaceholder: "LAN access is turned off",
      lanNoIpPlaceholder: "No LAN IPv4 address detected",
      adapterLabel: "Network Interface / IPv4",
      autoSelect: "Auto-select",
      manualIpPlaceholder: "Manual IPv4 override (blank = auto)",
      apply: "Apply",
      lanPinLabel: "LAN PIN Protection",
      lanPinHint: "Adds an extra outer PIN in front of PI-Desktop's native 6-digit device pairing.",
      publicTitle: "Public Access",
      publicSub: "Access PI-Desktop from anywhere via Cloudflare Tunnel (PIN always required)",
      startPublic: "Start Public Tunnel",
      stopPublic: "Stop Public Tunnel",
      cancelReconnect: "Cancel Reconnect",
      startingPublic: "Starting…",
      publicIdlePlaceholder: "Click Start Public Tunnel above",
      publicPinLabel: "Public PIN (Always On)",
      publicPinQuickHint: "Auto-rotates on every Quick Tunnel start unless you set a custom PIN.",
      publicPinNamedHint: "Persists across restarts in Named Tunnel mode; refresh or customize anytime.",
      copy: "Copy",
      copied: "Copied",
      show: "Show",
      hide: "Hide",
      refreshPin: "Rotate",
      customPin: "Custom",
      customPinPlaceholder: "8-64 ASCII letters/digits/symbols",
      save: "Save",
      cancel: "Cancel",
      tunnelModeTitle: "Public Tunnel Mode & Cloudflare Settings",
      tunnelModeSub: "Choose zero-config Quick Tunnel or your own fixed domain (Named Tunnel)",
      modeQuick: "Quick Tunnel (Random URL)",
      modeNamed: "Named Tunnel (Fixed Domain)",
      quickGuide:
        "No Cloudflare account required. Assigns a temporary https://*.trycloudflare.com URL using HTTP/2 (TCP 443) with /ready self-healing.",
      namedOriginLabel: "Cloudflare Zero Trust Service Target",
      namedOriginHint: "Point your Public Hostname HTTP Service in Cloudflare Zero Trust to this local proxy address.",
      fixedHostnameLabel: "Fixed Hostname",
      fixedHostnamePlaceholder: "e.g. pi.example.com",
      tokenLabel: "Cloudflare Tunnel Token",
      tokenConfigured: "Token configured (write-only)",
      tokenUnconfigured: "Not set",
      tokenPlaceholder: "Paste new Token (leave blank to keep existing)",
      clearToken: "Clear Token",
      cloudflaredPathLabel: "cloudflared Binary Override (Optional)",
      cloudflaredPathPlaceholder: "Blank = auto-detect system PATH or download",
      saveTunnelConfig: "Save Tunnel Config",
      advancedTitle: "Advanced & Diagnostics",
      advancedSub: "Desktop permission inheritance, proxy port, non-SSE compression, upstream override, and adapter blacklist",
      inheritDesktopPermissionsLabel: "Inherit desktop permissions for mobile turns (no local prompt)",
      inheritDesktopPermissionsHint:
        "When enabled, mobile turns are dispatched via the desktop host and inherit local permission mode (e.g. Auto) instead of LAN WebUI's ask ceiling. Keep your public PIN strong and private.",
      dispatchActive: "Active (Host Dispatch)",
      dispatchQueued: "{n} queued",
      dispatchDisabled: "Off (Native LAN)",
      dispatchPausedUpstream: "Paused (Custom Upstream)",
      dispatchNeedRestart: "Restart PI-Desktop to activate",
      proxyPortLabel: "Local Proxy Port (default 37181)",
      compressionLabel: "Enable Brotli / Gzip compression (skips SSE streams)",
      upstreamOverrideLabel: "Manual Upstream Override (Optional)",
      upstreamOverridePlaceholder: "Blank = auto-read ~/.pi-desktop/lan-webui.json",
      blacklistLabel: "Ignored Adapters or IPs (comma-separated)",
      blacklistPlaceholder: "e.g. vEthernet, 192.168.137.1",
      saveAdvanced: "Save & Apply",
      restartProxy: "Restart Proxy",
      resetBtn: "Reset to Defaults",
      resetConfirm: "Confirm resetting all PI Pocket settings?",
      phaseIdle: "Idle",
      phaseDownloading: "Downloading cloudflared…",
      phaseStarting: "Starting tunnel process…",
      phaseRegistering: "Registering Cloudflare edge…",
      phaseReady: "Public Tunnel Online",
      phaseReconnecting: "Auto-reconnecting…",
      phaseError: "Tunnel Error",
      readyConns: "Edge Conns",
      physicalTag: "Physical",
      virtualTag: "Virtual/VPN",
      savedToast: "Saved",
      pinRefreshedToast: "PIN rotated",
      resetDoneToast: "Reset to defaults",
    },
  };

  let locale = "zh-CN";
  let snapshot = null;
  let pairCode = "";
  let revealLanPin = false;
  let revealPublicPin = false;
  let editingPinScope = null; // "lan" | "public" | null
  let confirmReset = false;
  let busyAction = false;
  let pollTimer = null;
  let formDirty = {
    tunnel: false,
    advanced: false,
    lanIp: false,
  };

  const $ = (id) => document.getElementById(id);

  function t(key) {
    return (I18N[locale] && I18N[locale][key]) || I18N.en[key] || key;
  }

  function invoke(channel, payload) {
    if (!bridge || typeof bridge.invoke !== "function") {
      return Promise.reject(new Error("window.pluginBridge is unavailable"));
    }
    return bridge.invoke(channel, payload);
  }

  function toast(message) {
    invoke("ui.showToast", { message }).catch(() => {});
  }

  async function copyText(text) {
    if (!text) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        throw new Error("no clipboard api");
      }
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
    }
    toast(`${t("copied")}: ${text.length > 44 ? text.slice(0, 44) + "…" : text}`);
  }

  function applyAppearance(ap) {
    const base = ap && ap.base;
    document.documentElement.dataset.base =
      base === "light" || base === "dark"
        ? base
        : window.matchMedia("(prefers-color-scheme: light)").matches
          ? "light"
          : "dark";

    if (ap && typeof ap.locale === "string" && ap.locale) {
      locale = ap.locale.toLowerCase().startsWith("zh") ? "zh-CN" : "en";
      document.documentElement.lang = locale;
      applyTranslations();
      if (snapshot) renderSnapshot(snapshot);
    }
  }

  function applyTranslations() {
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      if (key) el.textContent = t(key);
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
      const key = el.getAttribute("data-i18n-placeholder");
      if (key) el.setAttribute("placeholder", t(key));
    });
    $("langToggleBtn").textContent = locale === "zh-CN" ? "EN" : "中文";
  }

  function maskPin(pin, revealed) {
    if (!pin) return "••••••••";
    return revealed ? pin : "•".repeat(Math.min(12, Math.max(8, pin.length)));
  }

  function phaseLabel(phase) {
    switch (phase) {
      case "downloading": return t("phaseDownloading");
      case "starting": return t("phaseStarting");
      case "registering": return t("phaseRegistering");
      case "ready": return t("phaseReady");
      case "reconnecting": return t("phaseReconnecting");
      case "error": return t("phaseError");
      default: return t("phaseIdle");
    }
  }

  function showErrorBanner(msg) {
    const el = $("actionErrorBanner");
    if (!msg) {
      el.classList.add("hidden");
      return;
    }
    $("actionErrorText").textContent = String(msg);
    el.classList.remove("hidden");
  }

  function renderSnapshot(s) {
    snapshot = s;
    const { proxy, upstream, lan, public: pub, cloudflared, advanced, desktopDispatch } = s;

    // 1. Top status pills
    const proxyPill = $("pillProxy");
    proxyPill.className = `pill ${proxy.running ? "pill-ok" : "pill-err"}`;
    $("pillProxyText").textContent = proxy.running
      ? `${t("proxyRunning")} :${proxy.port}`
      : t("proxyStopped");

    const upPill = $("pillUpstream");
    const upOk = upstream.enabled && upstream.reachable !== false;
    upPill.className = `pill ${upOk ? "pill-ok" : upstream.enabled ? "pill-err" : "pill-warn"}`;
    $("pillUpstreamText").textContent = upOk
      ? `${t("upstreamOk")} (${upstream.host}:${upstream.port})`
      : upstream.enabled
        ? `${t("upstreamErr")} (${upstream.host}:${upstream.port})`
        : t("upstreamOff");

    const cfPill = $("pillCloudflared");
    cfPill.className = `pill ${cloudflared.found ? "pill-accent" : ""}`;
    $("pillCloudflaredText").textContent = cloudflared.found
      ? `${t("cloudflaredReady")} (${cloudflared.source})`
      : t("cloudflaredMissing");
    cfPill.title = cloudflared.path || "";

    // Upstream warning banner
    const upBanner = $("upstreamWarnBanner");
    if (!upstream.enabled || upstream.reachable === false) {
      upBanner.classList.remove("hidden");
      $("upstreamWarnDetail").textContent = upstream.error || "";
    } else {
      upBanner.classList.add("hidden");
    }

    // Pairing helper badge
    $("pairAppliedBadge").classList.toggle("hidden", !advanced.pairCodeApplied);

    // 2. LAN card
    $("lanToggle").checked = Boolean(lan.enabled);

    if (lan.url && lan.qrDataUrl) {
      $("lanQrImg").src = lan.qrDataUrl;
      $("lanQrFrame").classList.remove("hidden");
      $("lanQrPlaceholder").classList.add("hidden");
    } else {
      $("lanQrFrame").classList.add("hidden");
      $("lanQrPlaceholder").classList.remove("hidden");
      $("lanQrPlaceholderText").textContent = lan.enabled
        ? t("lanNoIpPlaceholder")
        : t("lanDisabledPlaceholder");
    }

    $("lanUrlText").textContent = lan.url || "—";
    $("copyLanUrlBtn").disabled = !lan.url;

    // Populate adapter dropdown without losing user edit focus
    const sel = $("lanAdapterSelect");
    if (document.activeElement !== sel) {
      const prevVal = lan.ipOverride || "";
      sel.innerHTML = "";
      const autoOpt = document.createElement("option");
      autoOpt.value = "";
      autoOpt.textContent = `${t("autoSelect")}${lan.autoIp ? ` (${lan.autoIp})` : ""}`;
      sel.appendChild(autoOpt);

      for (const c of lan.candidates || []) {
        const opt = document.createElement("option");
        opt.value = c.ip;
        const tag = c.kind === "physical" ? t("physicalTag") : c.kind === "virtual" ? t("virtualTag") : "";
        opt.textContent = `${c.ip} — ${c.name}${tag ? ` [${tag}]` : ""}${c.blacklisted ? " (ignored)" : ""}`;
        sel.appendChild(opt);
      }
      sel.value = prevVal;
      if (prevVal && sel.value !== prevVal) {
        const customOpt = document.createElement("option");
        customOpt.value = prevVal;
        customOpt.textContent = `${prevVal} (manual)`;
        sel.appendChild(customOpt);
        sel.value = prevVal;
      }
    }

    if (!formDirty.lanIp && document.activeElement !== $("lanManualIp")) {
      $("lanManualIp").value = lan.ipOverride || "";
    }

    // LAN PIN
    $("lanPinToggle").checked = Boolean(lan.pinEnabled);
    $("lanPinControls").classList.toggle("hidden", !lan.pinEnabled);
    $("lanPinCode").textContent = maskPin(lan.pin, revealLanPin);
    $("lanPinEyeBtn").textContent = revealLanPin ? t("hide") : t("show");

    // 3. Public card
    const isTransitioning =
      pub.phase === "downloading" || pub.phase === "starting" || pub.phase === "registering";
    const isActive = pub.phase === "ready" || pub.phase === "reconnecting" || isTransitioning;

    const pubBtn = $("publicToggleBtn");
    pubBtn.disabled = busyAction;
    if (pub.phase === "reconnecting") {
      pubBtn.textContent = t("cancelReconnect");
      pubBtn.className = "btn-danger";
    } else if (isTransitioning) {
      pubBtn.textContent = t("stopPublic");
      pubBtn.className = "btn-danger";
    } else if (pub.phase === "ready") {
      pubBtn.textContent = t("stopPublic");
      pubBtn.className = "btn-danger";
    } else {
      pubBtn.textContent = t("startPublic");
      pubBtn.className = "btn-primary";
    }

    const phaseBox = $("publicPhaseBox");
    phaseBox.className =
      "phase-box" +
      (pub.phase === "ready" ? " is-ok" : pub.phase === "error" ? " is-err" : "");
    let phaseSummary = phaseLabel(pub.phase);
    if (pub.phase === "ready") {
      const connStr = pub.healthSupported
        ? ` · ${t("readyConns")}: ${pub.readyConnections || "..."}`
        : "";
      phaseSummary = `${phaseSummary} (${pub.mode === "named" ? t("modeNamed") : t("modeQuick")})${connStr}`;
    } else if (pub.phase === "reconnecting" && pub.detail) {
      phaseSummary = `${phaseSummary} — ${pub.detail}`;
    } else if (pub.phase === "error" && pub.error) {
      phaseSummary = `${phaseSummary}: ${pub.error}`;
    } else if (pub.detail) {
      phaseSummary = pub.detail;
    }
    phaseBox.textContent = phaseSummary;

    if (pub.url && pub.qrDataUrl) {
      $("publicQrImg").src = pub.qrDataUrl;
      $("publicQrFrame").classList.remove("hidden");
      $("publicQrPlaceholder").classList.add("hidden");
    } else {
      $("publicQrFrame").classList.add("hidden");
      $("publicQrPlaceholder").classList.remove("hidden");
      $("publicQrPlaceholderText").textContent = isTransitioning || pub.phase === "reconnecting"
        ? phaseLabel(pub.phase)
        : t("publicIdlePlaceholder");
    }

    $("publicUrlText").textContent = pub.url || "—";
    $("copyPublicUrlBtn").disabled = !pub.url;

    $("publicPinCode").textContent = maskPin(pub.pin, revealPublicPin);
    $("publicPinEyeBtn").textContent = revealPublicPin ? t("hide") : t("show");
    $("publicPinHint").textContent =
      pub.mode === "named" ? t("publicPinNamedHint") : t("publicPinQuickHint");

    // 4. Tunnel Mode Card
    if (!formDirty.tunnel) {
      setTunnelModeUI(pub.mode);
      if (document.activeElement !== $("tunnelHostnameInput")) {
        $("tunnelHostnameInput").value = pub.hostname || "";
      }
      if (document.activeElement !== $("cloudflaredPathInput")) {
        $("cloudflaredPathInput").value = cloudflared.customPath || "";
      }
    }
    $("namedOriginText").textContent = proxy.localTarget;
    const tokenBadge = $("tokenStatusBadge");
    tokenBadge.className = `pill ${pub.hasTunnelToken ? "pill-ok" : ""}`;
    tokenBadge.textContent = pub.hasTunnelToken ? t("tokenConfigured") : t("tokenUnconfigured");
    $("clearTokenBtn").classList.toggle("hidden", !pub.hasTunnelToken);
    $("detectedCloudflaredHint").textContent = cloudflared.found
      ? `${cloudflared.path}`
      : t("cloudflaredMissing");

    // 5. Advanced Card
    const dd = desktopDispatch && typeof desktopDispatch === "object" ? desktopDispatch : {};
    const inheritEnabled =
      typeof advanced.inheritDesktopPermissions === "boolean"
        ? advanced.inheritDesktopPermissions
        : Boolean(dd.enabled);
    $("inheritDesktopPermissionsToggle").checked = inheritEnabled;

    const dispatchBadge = $("desktopDispatchBadge");
    const queued = Number(dd.queuedCount) > 0 ? Number(dd.queuedCount) : 0;
    if (dd.active === true) {
      dispatchBadge.className = "pill pill-ok";
      dispatchBadge.textContent =
        queued > 0
          ? `${t("dispatchActive")} · ${t("dispatchQueued").replace("{n}", String(queued))}`
          : t("dispatchActive");
    } else if (dd.pausedReason === "disabled") {
      dispatchBadge.className = "pill";
      dispatchBadge.textContent = t("dispatchDisabled");
    } else if (dd.pausedReason === "upstream_override") {
      dispatchBadge.className = "pill pill-warn";
      dispatchBadge.textContent = t("dispatchPausedUpstream");
    } else if (!dd.permissionGranted) {
      dispatchBadge.className = "pill pill-warn";
      dispatchBadge.textContent = t("dispatchNeedRestart");
    } else {
      dispatchBadge.className = "pill";
      dispatchBadge.textContent = t("dispatchDisabled");
    }

    if (!formDirty.advanced) {
      if (document.activeElement !== $("proxyPortInput")) {
        $("proxyPortInput").value = String(proxy.configuredPort || 37181);
      }
      $("compressionToggle").checked = Boolean(advanced.compressionEnabled);
      if (document.activeElement !== $("upstreamOverrideInput")) {
        $("upstreamOverrideInput").value = advanced.upstreamOverride || "";
      }
      if (document.activeElement !== $("blacklistInput")) {
        $("blacklistInput").value = (lan.blacklist || []).join(", ");
      }
    }

    scheduleNextPoll(isTransitioning || pub.phase === "reconnecting" || queued > 0);
  }

  function setTunnelModeUI(mode) {
    const isNamed = mode === "named";
    $("modeQuickBtn").classList.toggle("active", !isNamed);
    $("modeNamedBtn").classList.toggle("active", isNamed);
    $("quickModePanel").classList.toggle("hidden", isNamed);
    $("namedModePanel").classList.toggle("hidden", !isNamed);
    $("tunnelModeCard").dataset.selectedMode = isNamed ? "named" : "quick";
  }

  function scheduleNextPoll(fast) {
    clearTimeout(pollTimer);
    const delay = fast ? 1500 : 6000;
    pollTimer = setTimeout(async () => {
      if (document.hidden || busyAction) {
        scheduleNextPoll(false);
        return;
      }
      await refreshStatus(false);
    }, delay);
  }

  async function refreshStatus(probeUpstream = false) {
    try {
      const s = await invoke("pocket.status", { probeUpstream, pairCode });
      renderSnapshot(s);
    } catch (err) {
      showErrorBanner(err && err.message ? err.message : String(err));
      scheduleNextPoll(false);
    }
  }

  async function runAction(fn, successToast) {
    if (busyAction) return;
    busyAction = true;
    showErrorBanner("");
    try {
      const res = await fn();
      if (res && res.proxy) renderSnapshot(res);
      else if (res && res.snapshot) renderSnapshot(res.snapshot);
      if (successToast) toast(successToast);
    } catch (err) {
      showErrorBanner(err && err.message ? err.message : String(err));
    } finally {
      busyAction = false;
      if (snapshot) renderSnapshot(snapshot);
    }
  }

  function openCustomPinEditor(scope) {
    editingPinScope = scope;
    const target = scope === "lan" ? $("lanCustomPinBox") : $("publicCustomPinBox");
    const other = scope === "lan" ? $("publicCustomPinBox") : $("lanCustomPinBox");
    other.classList.add("hidden");
    target.classList.remove("hidden");
    const input = target.querySelector("input");
    if (input) {
      input.value = "";
      input.focus();
    }
  }

  function closeCustomPinEditors() {
    editingPinScope = null;
    $("lanCustomPinBox").classList.add("hidden");
    $("publicCustomPinBox").classList.add("hidden");
  }

  function bindEvents() {
    $("langToggleBtn").addEventListener("click", () => {
      locale = locale === "zh-CN" ? "en" : "zh-CN";
      document.documentElement.lang = locale;
      applyTranslations();
      if (snapshot) renderSnapshot(snapshot);
    });

    $("refreshBtn").addEventListener("click", () => runAction(() => invoke("pocket.status", { probeUpstream: true, pairCode })));
    $("recheckUpstreamBtn").addEventListener("click", () => runAction(() => invoke("pocket.probeUpstream", { pairCode })));
    $("dismissErrorBtn").addEventListener("click", () => showErrorBanner(""));

    // Pairing code helper (memory-only)
    $("pairCodeInput").addEventListener("input", (e) => {
      const cleaned = e.target.value.replace(/\D/g, "").slice(0, 6);
      e.target.value = cleaned;
      pairCode = cleaned;
      if (cleaned.length === 0 || cleaned.length === 6) {
        refreshStatus(false);
      }
    });
    $("clearPairCodeBtn").addEventListener("click", () => {
      pairCode = "";
      $("pairCodeInput").value = "";
      refreshStatus(false);
    });

    // LAN controls
    $("lanToggle").addEventListener("change", (e) => {
      runAction(() => invoke("pocket.lan.setEnabled", { enabled: e.target.checked, pairCode }));
    });
    $("copyLanUrlBtn").addEventListener("click", () => copyText(snapshot && snapshot.lan && snapshot.lan.url));

    $("lanAdapterSelect").addEventListener("change", (e) => {
      const ip = e.target.value;
      formDirty.lanIp = false;
      runAction(() => invoke("pocket.lan.setIpOverride", { ip, pairCode }), t("savedToast"));
    });
    $("lanManualIp").addEventListener("input", () => {
      formDirty.lanIp = true;
    });
    $("applyLanIpBtn").addEventListener("click", () => {
      const ip = $("lanManualIp").value.trim();
      formDirty.lanIp = false;
      runAction(() => invoke("pocket.lan.setIpOverride", { ip, pairCode }), t("savedToast"));
    });

    // LAN PIN
    $("lanPinToggle").addEventListener("change", (e) => {
      runAction(() => invoke("pocket.pin.setLanEnabled", { enabled: e.target.checked, pairCode }));
    });
    $("lanPinEyeBtn").addEventListener("click", () => {
      revealLanPin = !revealLanPin;
      if (snapshot) renderSnapshot(snapshot);
    });
    $("lanPinCopyBtn").addEventListener("click", () => copyText(snapshot && snapshot.lan && snapshot.lan.pin));
    $("lanPinRefreshBtn").addEventListener("click", () => {
      runAction(() => invoke("pocket.pin.refresh", { scope: "lan", pairCode }), t("pinRefreshedToast"));
    });
    $("lanPinCustomBtn").addEventListener("click", () => openCustomPinEditor("lan"));
    $("saveLanCustomPinBtn").addEventListener("click", () => {
      const pin = $("lanCustomPinInput").value.trim();
      closeCustomPinEditors();
      runAction(() => invoke("pocket.pin.setCustom", { scope: "lan", pin, pairCode }), t("savedToast"));
    });
    $("cancelLanCustomPinBtn").addEventListener("click", closeCustomPinEditors);

    // Public Tunnel controls
    $("publicToggleBtn").addEventListener("click", () => {
      if (!snapshot) return;
      const phase = snapshot.public.phase;
      const active =
        phase === "ready" ||
        phase === "reconnecting" ||
        phase === "downloading" ||
        phase === "starting" ||
        phase === "registering";
      if (active) {
        runAction(() => invoke("pocket.tunnel.stop", { pairCode }));
      } else {
        runAction(() => invoke("pocket.tunnel.start", { pairCode }));
      }
    });
    $("copyPublicUrlBtn").addEventListener("click", () => copyText(snapshot && snapshot.public && snapshot.public.url));

    // Public PIN
    $("publicPinEyeBtn").addEventListener("click", () => {
      revealPublicPin = !revealPublicPin;
      if (snapshot) renderSnapshot(snapshot);
    });
    $("publicPinCopyBtn").addEventListener("click", () => copyText(snapshot && snapshot.public && snapshot.public.pin));
    $("publicPinRefreshBtn").addEventListener("click", () => {
      runAction(() => invoke("pocket.pin.refresh", { scope: "public", pairCode }), t("pinRefreshedToast"));
    });
    $("publicPinCustomBtn").addEventListener("click", () => openCustomPinEditor("public"));
    $("savePublicCustomPinBtn").addEventListener("click", () => {
      const pin = $("publicCustomPinInput").value.trim();
      closeCustomPinEditors();
      runAction(() => invoke("pocket.pin.setCustom", { scope: "public", pin, pairCode }), t("savedToast"));
    });
    $("cancelPublicCustomPinBtn").addEventListener("click", closeCustomPinEditors);

    // Tunnel mode config
    $("modeQuickBtn").addEventListener("click", () => {
      formDirty.tunnel = true;
      setTunnelModeUI("quick");
    });
    $("modeNamedBtn").addEventListener("click", () => {
      formDirty.tunnel = true;
      setTunnelModeUI("named");
    });
    $("copyNamedOriginBtn").addEventListener("click", () => copyText(snapshot && snapshot.proxy && snapshot.proxy.localTarget));
    ["tunnelHostnameInput", "tunnelTokenInput", "cloudflaredPathInput"].forEach((id) => {
      $(id).addEventListener("input", () => {
        formDirty.tunnel = true;
      });
    });
    $("saveTunnelConfigBtn").addEventListener("click", () => {
      const mode = $("tunnelModeCard").dataset.selectedMode || "quick";
      const hostname = $("tunnelHostnameInput").value.trim();
      const token = $("tunnelTokenInput").value.trim();
      const cloudflaredPath = $("cloudflaredPathInput").value.trim();
      formDirty.tunnel = false;
      $("tunnelTokenInput").value = "";
      runAction(
        () =>
          invoke("pocket.tunnel.config", {
            mode,
            hostname,
            ...(token ? { token } : {}),
            cloudflaredPath,
            pairCode,
          }),
        t("savedToast")
      );
    });
    $("clearTokenBtn").addEventListener("click", () => {
      formDirty.tunnel = false;
      $("tunnelTokenInput").value = "";
      runAction(() => invoke("pocket.tunnel.config", { clearToken: true, pairCode }), t("savedToast"));
    });

    // Advanced settings
    ["proxyPortInput", "upstreamOverrideInput", "blacklistInput"].forEach((id) => {
      $(id).addEventListener("input", () => {
        formDirty.advanced = true;
      });
    });
    $("compressionToggle").addEventListener("change", () => {
      formDirty.advanced = true;
    });
    $("inheritDesktopPermissionsToggle").addEventListener("change", (e) => {
      const inheritDesktopPermissions = e.target.checked;
      runAction(
        () =>
          invoke("pocket.settings.update", {
            inheritDesktopPermissions,
            pairCode,
          }),
        t("savedToast")
      );
    });
    $("saveAdvancedBtn").addEventListener("click", () => {
      const proxyPort = Number($("proxyPortInput").value);
      const compressionEnabled = $("compressionToggle").checked;
      const inheritDesktopPermissions = $("inheritDesktopPermissionsToggle").checked;
      const upstreamOverride = $("upstreamOverrideInput").value.trim();
      const blacklist = $("blacklistInput").value.trim();
      formDirty.advanced = false;
      runAction(async () => {
        await invoke("pocket.lan.setBlacklist", { blacklist, pairCode });
        return invoke("pocket.settings.update", {
          proxyPort,
          compressionEnabled,
          inheritDesktopPermissions,
          upstreamOverride,
          pairCode,
        });
      }, t("savedToast"));
    });
    $("restartProxyBtn").addEventListener("click", () => {
      runAction(() => invoke("pocket.proxy.restart", { pairCode }), t("savedToast"));
    });

    // Two-step Reset confirmation (avoids window.confirm)
    $("resetBtn").addEventListener("click", () => {
      if (!confirmReset) {
        confirmReset = true;
        $("resetBtn").textContent = t("resetConfirm");
        setTimeout(() => {
          if (confirmReset) {
            confirmReset = false;
            $("resetBtn").textContent = t("resetBtn");
          }
        }, 5000);
        return;
      }
      confirmReset = false;
      $("resetBtn").textContent = t("resetBtn");
      formDirty = { tunnel: false, advanced: false, lanIp: false };
      runAction(() => invoke("pocket.reset", {}), t("resetDoneToast"));
    });
  }

  // Bootstrap
  bridge?.on?.("appearance:changed", applyAppearance);
  invoke("app.getAppearance")
    .then(applyAppearance)
    .catch(() => applyAppearance(null));

  applyTranslations();
  bindEvents();
  refreshStatus(true);
})();
