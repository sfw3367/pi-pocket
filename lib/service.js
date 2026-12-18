"use strict";

/**
 * Unified PI Pocket Gateway Service:
 *   - Manages the Host/Origin-rewriting reverse proxy (with EADDRINUSE auto-port fallback)
 *   - Watches PI-Desktop's native `lan-webui.json` upstream
 *   - Orchestrates Quick Tunnel & Named Tunnel with single-flight start, metrics `/ready`
 *     probing, exponential-backoff self-healing with restart budget, and startup auto-restore
 *   - Caches zero-dependency SVG QR DataURLs (supporting optional transient `#pair=XXXXXX`)
 */

const crypto = require("node:crypto");
const os = require("node:os");
const path = require("node:path");
const { createPocketProxy } = require("./proxy");
const { createDesktopTurnDispatcher } = require("./desktop-turn");
const {
  startQuickTunnel,
  startNamedTunnel,
  probeTunnelReady,
  detectCloudflaredSync,
} = require("./tunnel");
const { listLanCandidates, selectLanIPv4, isValidIpv4 } = require("./ip");
const { qrToDataUrl } = require("./qr-svg");

const PAIR_CODE_RE = /^\d{6}$/;

function createPocketService({
  settingsStore,
  upstreamWatcher,
  dataDir,
  desktopApi = globalThis.pi?.desktop ?? null,
  eventsApi = globalThis.pi?.events ?? null,
  desktopDataDir = path.join(os.homedir(), ".pi-desktop"),
  internals = {},
  healthCheckIntervalMs = 20_000,
  healthCheckFailures = 3,
  healthStartupGraceMs = 30_000,
  healthRestartBackoffMs = [5_000, 15_000, 30_000, 60_000, 120_000],
  healthMaxRestarts = 5,
  healthStableMs = 10 * 60_000,
  log = console,
} = {}) {
  const logInfo = (...args) => (log.info ?? log.log).call(log, "[pi-pocket]", ...args);
  const logWarn = (...args) => (log.warn ?? log.log).call(log, "[pi-pocket]", ...args);

  const createProxyImpl = internals.createProxy ?? createPocketProxy;
  const startQuickImpl = internals.startQuickTunnel ?? startQuickTunnel;
  const startNamedImpl = internals.startNamedTunnel ?? startNamedTunnel;
  const probeReadyImpl = internals.probeTunnelReady ?? probeTunnelReady;
  const getInterfacesImpl = internals.networkInterfaces ?? (() => os.networkInterfaces());
  const detectBinaryImpl =
    internals.detectCloudflared ??
    ((customPath) => detectCloudflaredSync({ dataDir, customPath }));

  const sessionKey = crypto.randomBytes(32).toString("hex");
  const qrCache = new Map();
  const desktopTurnDispatcher = createDesktopTurnDispatcher({
    getUpstream: () => upstreamWatcher.resolve(),
    isEnabled: () => {
      settingsStore.reloadIfChangedSync?.();
      const cfg = settingsStore.get();
      return Boolean(cfg.inheritDesktopPermissions && !cfg.upstreamOverride);
    },
    desktopApi,
    eventsApi,
    desktopDataDir,
    log,
  });
  const unsubSettings =
    typeof settingsStore.onChange === "function"
      ? settingsStore.onChange((next, prev) => {
          if (
            next &&
            next.inheritDesktopPermissions &&
            !next.upstreamOverride &&
            (!prev ||
              prev.inheritDesktopPermissions !== next.inheritDesktopPermissions ||
              prev.upstreamOverride !== next.upstreamOverride) &&
            desktopTurnDispatcher.getStatus().queuedCount > 0
          ) {
            desktopTurnDispatcher.kickDrain?.();
          }
        })
      : null;
  let proxy = null;
  let proxyStartPromise = null;
  let proxyError = "";

  let tunnel = null;
  let tunnelPromise = null;
  let tunnelAbort = null;
  let tunnelWanted = false;
  let tunnelExitUnsub = null;
  let disposed = false;

  // Health probe & self-healing state
  let healthTimer = null;
  let healthRunning = false;
  let healthFailStreak = 0;
  let healthUnsupported = false;
  let tunnelReadyAt = 0;
  let firstHealthyAt = 0;
  let lastHealthyAt = 0;
  let lastReadyConnections = 0;
  let restartCount = 0;
  let restartGeneration = 0;
  let restartPromise = null;
  let restartSleepTimer = null;
  let restartSleepResolve = null;

  const tunnelState = {
    phase: "idle", // idle | downloading | starting | registering | ready | reconnecting | error
    mode: "quick",
    url: "",
    detail: "",
    error: "",
    startedAt: 0,
    readyConnections: 0,
    healthSupported: true,
    restartCount: 0,
    maxRestarts: healthMaxRestarts,
  };

  function cachedQr(text) {
    if (!text) return "";
    if (qrCache.has(text)) return qrCache.get(text);
    const dataUrl = qrToDataUrl(text, { margin: 2 });
    if (qrCache.size > 32) {
      const firstKey = qrCache.keys().next().value;
      qrCache.delete(firstKey);
    }
    qrCache.set(text, dataUrl);
    return dataUrl;
  }

  function interruptRestartSleep() {
    if (restartSleepTimer) {
      clearTimeout(restartSleepTimer);
      restartSleepTimer = null;
    }
    if (restartSleepResolve) {
      const resolve = restartSleepResolve;
      restartSleepResolve = null;
      resolve();
    }
  }

  function sleepInterruptible(ms) {
    return new Promise((resolve) => {
      restartSleepResolve = resolve;
      restartSleepTimer = setTimeout(() => {
        restartSleepTimer = null;
        restartSleepResolve = null;
        resolve();
      }, ms);
      restartSleepTimer.unref?.();
    });
  }

  function stopHealthLoop() {
    if (healthTimer) {
      clearInterval(healthTimer);
      healthTimer = null;
    }
    healthRunning = false;
    healthFailStreak = 0;
  }

  function teardownTunnelHandle({ fast = false } = {}) {
    stopHealthLoop();
    if (tunnelExitUnsub) {
      try {
        tunnelExitUnsub();
      } catch {
        // ignore
      }
      tunnelExitUnsub = null;
    }
    if (tunnel) {
      const handle = tunnel;
      tunnel = null;
      try {
        handle.kill({ fast });
      } catch {
        // ignore
      }
    }
  }

  function resetRestartBudget() {
    restartCount = 0;
    firstHealthyAt = 0;
    tunnelState.restartCount = 0;
  }

  function startHealthLoop(activeHandle) {
    stopHealthLoop();
    if (healthCheckIntervalMs <= 0) return;
    if (!activeHandle?.metricsPort) {
      tunnelState.healthSupported = false;
      logWarn("tunnel has no metrics port; readiness self-heal disabled");
      return;
    }
    healthUnsupported = false;
    tunnelState.healthSupported = true;
    healthFailStreak = 0;

    const tick = async () => {
      if (healthRunning || disposed || tunnel !== activeHandle || !tunnelWanted) return;
      healthRunning = true;
      try {
        const res = await probeReadyImpl({ port: activeHandle.metricsPort, timeoutMs: 2000 });
        if (tunnel !== activeHandle || !tunnelWanted || disposed) return;

        if (res.unsupported) {
          healthUnsupported = true;
          tunnelState.healthSupported = false;
          stopHealthLoop();
          return;
        }

        const now = Date.now();
        if (res.ok) {
          healthFailStreak = 0;
          lastHealthyAt = now;
          lastReadyConnections = res.readyConnections;
          tunnelState.readyConnections = res.readyConnections;
          if (!firstHealthyAt) firstHealthyAt = now;
          if (restartCount > 0 && now - firstHealthyAt >= healthStableMs) {
            resetRestartBudget();
          }
          return;
        }

        tunnelState.readyConnections = res.readyConnections;
        // Startup grace window: edge connections may take a few seconds to appear in /ready
        if (!firstHealthyAt && now - tunnelReadyAt < healthStartupGraceMs) {
          return;
        }

        healthFailStreak += 1;
        logWarn(
          `tunnel readiness probe failed (${healthFailStreak}/${healthCheckFailures}): ${res.error || "readyConnections=0"}`
        );
        if (healthFailStreak >= healthCheckFailures) {
          triggerSelfHeal(
            `Cloudflare 边缘连接失效（readyConnections=0），正在自动重建隧道 | edge connection lost (${res.error || "readyConnections=0"})`
          );
        }
      } finally {
        healthRunning = false;
      }
    };

    healthTimer = setInterval(tick, healthCheckIntervalMs);
    healthTimer.unref?.();
    // Initial check shortly after startup
    const initial = setTimeout(tick, Math.min(3000, healthCheckIntervalMs));
    initial.unref?.();
  }

  function triggerSelfHeal(reason) {
    if (!tunnelWanted || disposed) return;
    if (restartPromise) return;

    const myGen = restartGeneration;
    teardownTunnelHandle({ fast: false });

    if (restartCount >= healthMaxRestarts) {
      tunnelState.phase = "error";
      tunnelState.url = "";
      tunnelState.error = `自动重连已达上限（${healthMaxRestarts} 次）：${reason}。请检查网络后手动重启。`;
      tunnelState.detail = "";
      logWarn(`tunnel self-heal exhausted (${restartCount}/${healthMaxRestarts}): ${reason}`);
      return;
    }

    const myPromise = (async () => {
      try {
        while (tunnelWanted && !disposed && myGen === restartGeneration) {
          if (restartCount >= healthMaxRestarts) {
            tunnelState.phase = "error";
            tunnelState.url = "";
            tunnelState.error = `自动重连已达上限（${healthMaxRestarts} 次）：${reason}`;
            tunnelState.detail = "";
            return;
          }

          const delay =
            healthRestartBackoffMs[Math.min(restartCount, healthRestartBackoffMs.length - 1)] ??
            15_000;
          restartCount += 1;
          tunnelState.restartCount = restartCount;
          tunnelState.phase = "reconnecting";
          tunnelState.url = "";
          tunnelState.error = reason;
          tunnelState.detail = `第 ${restartCount}/${healthMaxRestarts} 次自动重连，${Math.round(delay / 1000)}s 后重试… | Reconnecting (${restartCount}/${healthMaxRestarts}) in ${Math.round(delay / 1000)}s…`;

          logInfo(`scheduling tunnel self-heal #${restartCount} in ${delay}ms (${reason})`);
          await sleepInterruptible(delay);
          if (!tunnelWanted || disposed || myGen !== restartGeneration) return;

          try {
            await ensureTunnel();
            return;
          } catch (err) {
            if (!tunnelWanted || disposed || myGen !== restartGeneration) return;
            reason = String(err?.message ?? err);
            logWarn(`tunnel self-heal attempt #${restartCount} failed: ${reason}`);
          }
        }
      } finally {
        if (restartPromise === myPromise) restartPromise = null;
      }
    })();

    restartPromise = myPromise;
  }

  async function startProxy() {
    if (proxy) return proxy;
    if (proxyStartPromise) return proxyStartPromise;

    const p = (async () => {
      await null;
      const cfg = settingsStore.get();
      const basePort = cfg.proxyPort;
      let lastErr = null;
      proxyError = "";

      for (let candidate = basePort; candidate < basePort + 10; candidate++) {
        try {
          const started = await createProxyImpl({
            port: candidate,
            host: "0.0.0.0",
            getUpstream: () => upstreamWatcher.resolve(),
            lanAccessEnabled: () => settingsStore.get().lanEnabled,
            compressionEnabled: () => settingsStore.get().compressionEnabled,
            auth: {
              getPublicPin: () => settingsStore.get().publicPin,
              getLanPin: () => settingsStore.get().lanPin,
              isLanPinEnabled: () => settingsStore.get().lanPinEnabled,
              getSessionKey: () => sessionKey,
            },
            desktopTurnDispatcher,
          });
          proxy = started;
          desktopTurnDispatcher.probeDesktopControl().catch(() => {});
          if (candidate !== basePort) {
            logInfo(`port ${basePort} busy, proxy listening on ${candidate}`);
          } else {
            logInfo(`proxy listening on 0.0.0.0:${candidate}`);
          }
          return proxy;
        } catch (err) {
          if (err?.code !== "EADDRINUSE") {
            proxyError = String(err?.message ?? err);
            throw err;
          }
          lastErr = err;
        }
      }
      proxyError = String(lastErr?.message ?? "Failed to bind proxy port");
      throw lastErr ?? new Error("Failed to bind proxy port");
    })();

    proxyStartPromise = p;
    try {
      return await p;
    } finally {
      if (proxyStartPromise === p) proxyStartPromise = null;
    }
  }

  async function restartProxy() {
    const oldProxy = proxy;
    proxy = null;
    if (oldProxy) {
      await oldProxy.close().catch(() => {});
    }
    const started = await startProxy();
    // If Quick Tunnel was running, restart it so cloudflared targets the new local port
    if (tunnel && tunnelWanted && settingsStore.get().tunnelMode === "quick") {
      teardownTunnelHandle({ fast: false });
      await ensureTunnel().catch((err) => {
        logWarn("failed to restart quick tunnel after proxy port change:", err?.message ?? err);
      });
    }
    return started;
  }

  async function ensureTunnel() {
    if (tunnel) return tunnelState.url;
    if (tunnelPromise) return tunnelPromise;

    const controller = new AbortController();
    tunnelAbort = controller;
    tunnelState.startedAt = Date.now();
    tunnelState.error = "";

    const cfg = settingsStore.get();
    tunnelState.mode = cfg.tunnelMode;

    const onPhase = (phase) => {
      if (controller.signal.aborted) return;
      tunnelState.phase = phase;
      if (phase === "downloading") {
        tunnelState.detail = "首次下载 cloudflared（约 20MB）… | Downloading cloudflared…";
      } else if (phase === "starting") {
        tunnelState.detail = "正在启动隧道进程… | Starting tunnel process…";
      } else if (phase === "registering") {
        tunnelState.detail = "正在连接 Cloudflare 边缘（通常 5-30 秒）… | Connecting to Cloudflare edge…";
      } else if (phase === "ready") {
        tunnelState.detail = "隧道就绪 | Tunnel ready";
      }
    };

    const p = (async () => {
      await null;
      try {
        const activeProxy = await startProxy();
        const currentCfg = settingsStore.get();
        let handle;
        let resolvedUrl = "";

        if (currentCfg.tunnelMode === "named") {
          if (!currentCfg.tunnelToken || !currentCfg.tunnelHostname) {
            throw new Error(
              "固定域名模式未配置完整：请先填写 Tunnel Token 和固定域名 | Named tunnel requires both Tunnel Token and fixed hostname"
            );
          }
          handle = await startNamedImpl({
            token: currentCfg.tunnelToken,
            dataDir,
            customPath: currentCfg.cloudflaredPath,
            signal: controller.signal,
            onPhase,
          });
          resolvedUrl = `https://${currentCfg.tunnelHostname}`;
        } else {
          handle = await startQuickImpl({
            port: activeProxy.port,
            dataDir,
            customPath: currentCfg.cloudflaredPath,
            signal: controller.signal,
            onPhase,
          });
          resolvedUrl = handle.url;
        }

        if (controller.signal.aborted || disposed) {
          try {
            handle?.kill?.({ fast: true });
          } catch {
            // ignore
          }
          throw new Error("已取消 | cancelled");
        }

        tunnel = handle;
        tunnelReadyAt = Date.now();
        firstHealthyAt = 0;
        lastReadyConnections = 0;
        tunnelState.phase = "ready";
        tunnelState.mode = currentCfg.tunnelMode;
        tunnelState.url = resolvedUrl;
        tunnelState.error = "";
        tunnelState.detail = "隧道就绪 | Tunnel ready";

        // Quick Tunnel rotates auto-generated Public PIN on each fresh start (unless custom)
        if (currentCfg.tunnelMode === "quick" && !currentCfg.publicPinCustom) {
          await settingsStore.refreshPin("public").catch(() => {});
        }

        tunnelExitUnsub = handle.onExit((code) => {
          if (tunnel !== handle) return;
          if (!tunnelWanted || disposed) return;
          triggerSelfHeal(`cloudflared 进程异常退出（code=${code}）| cloudflared exited (code=${code})`);
        });

        startHealthLoop(handle);
        logInfo(`public tunnel ready (${currentCfg.tunnelMode}): ${resolvedUrl}`);
        return resolvedUrl;
      } catch (err) {
        if (!controller.signal.aborted) {
          tunnelState.phase = "error";
          tunnelState.url = "";
          tunnelState.error = String(err?.message ?? err);
          tunnelState.detail = "";
        }
        throw err;
      } finally {
        if (tunnelAbort === controller) tunnelAbort = null;
        if (tunnelPromise === p) tunnelPromise = null;
      }
    })();

    tunnelPromise = p;
    return p;
  }

  async function startTunnel({ persist = true } = {}) {
    settingsStore.reloadIfChangedSync?.();
    const cfg = settingsStore.get();
    if (cfg.tunnelMode === "named" && (!cfg.tunnelToken || !cfg.tunnelHostname)) {
      const msg =
        "固定域名模式未配置完整：请先填写 Tunnel Token 和固定域名 | Named tunnel requires both Tunnel Token and fixed hostname";
      tunnelState.phase = "error";
      tunnelState.url = "";
      tunnelState.error = msg;
      tunnelState.detail = "";
      throw new Error(msg);
    }

    tunnelWanted = true;
    restartGeneration += 1;
    interruptRestartSleep();
    resetRestartBudget();
    if (persist) {
      await settingsStore.update({ publicEnabled: true });
    }
    await startProxy();
    return ensureTunnel();
  }

  async function stopTunnel({ persist = true, fast = false } = {}) {
    tunnelWanted = false;
    restartGeneration += 1;
    interruptRestartSleep();
    resetRestartBudget();
    if (tunnelAbort) {
      try {
        tunnelAbort.abort();
      } catch {
        // ignore
      }
      tunnelAbort = null;
    }
    teardownTunnelHandle({ fast });
    tunnelState.phase = "idle";
    tunnelState.url = "";
    tunnelState.detail = "";
    tunnelState.error = "";
    tunnelState.readyConnections = 0;
    if (persist) {
      await settingsStore.update({ publicEnabled: false }).catch(() => {});
    }
  }

  async function autoRestoreIfNeeded() {
    if (disposed || tunnel || tunnelPromise || tunnelWanted) return;
    settingsStore.reloadIfChangedSync?.();
    const cfg = settingsStore.get();
    if (!cfg.publicEnabled) return;
    if (cfg.tunnelMode === "named" && (!cfg.tunnelToken || !cfg.tunnelHostname)) {
      logWarn("skipping tunnel auto-restore: named tunnel config incomplete");
      return;
    }
    logInfo(`auto-restoring ${cfg.tunnelMode} tunnel from previous session`);
    try {
      await startTunnel({ persist: false });
    } catch (err) {
      logWarn("tunnel auto-restore failed:", err?.message ?? err);
    }
  }

  function appendPairFragment(url, pairCode) {
    if (!url) return "";
    const code = String(pairCode ?? "").trim();
    if (!PAIR_CODE_RE.test(code)) return url;
    return `${url}/#pair=${code}`;
  }

  async function getSnapshot({ probeUpstream = false, pairCode = "" } = {}) {
    settingsStore.reloadIfChangedSync?.();
    const cfg = settingsStore.get();
    const interfaces = getInterfacesImpl();
    const lanCandidates = listLanCandidates(interfaces, cfg.lanBlacklist);
    const autoIp = selectLanIPv4(interfaces, cfg.lanBlacklist);
    const lanIp = isValidIpv4(cfg.lanIpOverride) ? cfg.lanIpOverride : autoIp || "";
    const activePort = proxy?.port ?? cfg.proxyPort;
    const lanBaseUrl = cfg.lanEnabled && proxy && lanIp ? `http://${lanIp}:${activePort}` : "";
    const publicBaseUrl = tunnelState.phase === "ready" ? tunnelState.url : "";

    const validPair = PAIR_CODE_RE.test(String(pairCode ?? "").trim())
      ? String(pairCode).trim()
      : "";

    const lanUrl = appendPairFragment(lanBaseUrl, validPair);
    const publicUrl = appendPairFragment(publicBaseUrl, validPair);

    const upstream = probeUpstream
      ? await upstreamWatcher.probe()
      : { ...upstreamWatcher.resolve(), reachable: null };

    const binary = detectBinaryImpl(cfg.cloudflaredPath);
    let dcStatus = desktopTurnDispatcher.getStatus();
    if (!dcStatus.granted) {
      dcStatus = await desktopTurnDispatcher
        .probeDesktopControl({ force: true })
        .catch(() => desktopTurnDispatcher.getStatus());
    }
    if (
      cfg.inheritDesktopPermissions &&
      !cfg.upstreamOverride &&
      dcStatus.granted &&
      dcStatus.queuedCount > 0
    ) {
      desktopTurnDispatcher.kickDrain?.();
    }
    return {
      proxy: {
        running: Boolean(proxy),
        port: activePort,
        configuredPort: cfg.proxyPort,
        localTarget: `http://127.0.0.1:${activePort}`,
        error: proxyError,
      },
      upstream,
      lan: {
        enabled: cfg.lanEnabled,
        ip: lanIp,
        autoIp: autoIp || "",
        ipOverride: cfg.lanIpOverride,
        blacklist: cfg.lanBlacklist,
        candidates: lanCandidates,
        baseUrl: lanBaseUrl,
        url: lanUrl,
        qrDataUrl: lanUrl ? cachedQr(lanUrl) : "",
        pinEnabled: cfg.lanPinEnabled,
        pin: cfg.lanPin,
        pinCustom: cfg.lanPinCustom,
      },
      public: {
        wanted: tunnelWanted,
        phase: tunnelState.phase,
        mode: cfg.tunnelMode,
        hostname: cfg.tunnelHostname,
        hasTunnelToken: Boolean(cfg.tunnelToken),
        baseUrl: publicBaseUrl,
        url: publicUrl,
        qrDataUrl: publicUrl ? cachedQr(publicUrl) : "",
        detail: tunnelState.detail,
        error: tunnelState.error,
        readyConnections: tunnelState.readyConnections,
        healthSupported: tunnelState.healthSupported && !healthUnsupported,
        lastHealthyAt,
        restartCount: tunnelState.restartCount,
        maxRestarts: healthMaxRestarts,
        pin: cfg.publicPin,
        pinCustom: cfg.publicPinCustom,
      },
      cloudflared: {
        found: binary.found,
        path: binary.path,
        source: binary.source,
        customPath: cfg.cloudflaredPath,
      },
      advanced: {
        compressionEnabled: cfg.compressionEnabled,
        upstreamOverride: cfg.upstreamOverride,
        inheritDesktopPermissions: cfg.inheritDesktopPermissions,
        pairCodeApplied: Boolean(validPair),
      },
      desktopDispatch: {
        enabled: Boolean(cfg.inheritDesktopPermissions),
        permissionGranted: Boolean(dcStatus.granted),
        active: Boolean(cfg.inheritDesktopPermissions && !cfg.upstreamOverride && dcStatus.granted),
        pausedReason: !cfg.inheritDesktopPermissions
          ? "disabled"
          : cfg.upstreamOverride
            ? "upstream_override"
            : !dcStatus.granted
              ? dcStatus.errorCode || "permission_required"
              : "",
        queuedCount: Number(dcStatus.queuedCount ?? 0),
      },
    };
  }

  async function updateSettings(patch) {
    const updated = await settingsStore.update(patch);
    if (
      patch &&
      typeof patch === "object" &&
      ("inheritDesktopPermissions" in patch || "upstreamOverride" in patch) &&
      updated.inheritDesktopPermissions &&
      !updated.upstreamOverride &&
      desktopTurnDispatcher.getStatus().queuedCount > 0
    ) {
      desktopTurnDispatcher.kickDrain?.();
    }
    return updated;
  }

  async function dispose({ fast = true } = {}) {
    disposed = true;
    if (unsubSettings) {
      try {
        unsubSettings();
      } catch {
        // ignore
      }
    }
    await stopTunnel({ persist: false, fast });
    const oldProxy = proxy;
    proxy = null;
    if (oldProxy) {
      await oldProxy.close().catch(() => {});
    }
    await Promise.resolve(desktopTurnDispatcher?.dispose?.()).catch(() => {});
    upstreamWatcher.close();
  }

  return {
    startProxy,
    restartProxy,
    startTunnel,
    stopTunnel,
    autoRestoreIfNeeded,
    updateSettings,
    getSnapshot,
    dispose,
    kickDesktopDispatchDrain: () => desktopTurnDispatcher.kickDrain?.(),
    getProxyPort: () => proxy?.port ?? settingsStore.get().proxyPort,
    isTunnelActive: () => tunnelWanted || tunnelState.phase === "ready" || tunnelState.phase === "reconnecting",
  };
}

module.exports = {
  createPocketService,
};
