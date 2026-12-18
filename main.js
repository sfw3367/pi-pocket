"use strict";

/**
 * PI Pocket — PI-Desktop plugin entry point.
 *
 * Exposes:
 *   - onLoad(): registers commands & background service, starts local gateway proxy,
 *     and asynchronously restores the public Cloudflare tunnel if previously enabled.
 *   - onUnload(): gracefully tears down cloudflared + proxy within PI-Desktop's 1.5s quit budget.
 *   - onPanelInvoke(channel, payload): handles validated RPC commands from renderer/index.html.
 */

const os = require("node:os");
const path = require("node:path");
const { SettingsStore } = require("./lib/settings");
const { UpstreamWatcher, parseUpstreamOverride } = require("./lib/upstream");
const { createPocketService } = require("./lib/service");

let settingsStore = null;
let upstreamWatcher = null;
let service = null;
let initialized = false;

async function resolveDataDir() {
  try {
    const p = await globalThis.pi?.plugin?.getDataPath?.();
    if (typeof p === "string" && p.trim()) return p.trim();
  } catch {
    // fallback below
  }
  return path.join(os.homedir(), ".pi-desktop", "plugins", "data", "local.pi-pocket");
}

function getLogger() {
  const hostLog = globalThis.pi?.log;
  if (hostLog && typeof hostLog.info === "function") return hostLog;
  return console;
}

async function ensureInitialized() {
  if (initialized && service) return service;

  const dataDir = await resolveDataDir();
  settingsStore = new SettingsStore(dataDir);
  settingsStore.loadSync();

  // Sync initial manifest default port if user has never customized settings yet
  try {
    const hostSettings = await globalThis.pi?.plugin?.getSettings?.();
    if (
      hostSettings &&
      Number.isInteger(Number(hostSettings.proxyPort)) &&
      Number(hostSettings.proxyPort) >= 1024 &&
      Number(hostSettings.proxyPort) <= 65535 &&
      settingsStore.get().proxyPort === 37181 &&
      Number(hostSettings.proxyPort) !== 37181
    ) {
      await settingsStore.update({ proxyPort: Number(hostSettings.proxyPort) }).catch(() => {});
    }
  } catch {
    // ignore if getSettings unavailable
  }

  upstreamWatcher = new UpstreamWatcher({
    getOverride: () => settingsStore.get().upstreamOverride,
  });
  upstreamWatcher.start();

  service = createPocketService({
    settingsStore,
    upstreamWatcher,
    dataDir,
    desktopApi: globalThis.pi?.desktop ?? null,
    eventsApi: globalThis.pi?.events ?? null,
    desktopDataDir: path.join(os.homedir(), ".pi-desktop"),
    log: getLogger(),
  });

  initialized = true;
  return service;
}

async function startGateway() {
  const svc = await ensureInitialized();
  await svc.startProxy();
  // Restore tunnel asynchronously so onLoad / service.start never blocks on network
  svc.autoRestoreIfNeeded().catch(() => {});
}

async function stopGateway({ fast = false } = {}) {
  if (!service) return;
  const active = service;
  service = null;
  initialized = false;
  await active.dispose({ fast });
}

async function onLoad() {
  const log = getLogger();
  await ensureInitialized();

  await pi.commands.register({
    id: "pi-pocket.open",
    title: "PI Pocket: Open Phone Access Panel",
    keywords: ["pocket", "phone", "mobile", "remote", "tunnel", "qr", "手机", "远程", "扫码", "公网", "隧道"],
    category: "PI Pocket",
    run: async () => {
      await pi.ui.openPanel({ title: "PI Pocket" });
    },
  });

  await pi.commands.register({
    id: "pi-pocket.tunnel.toggle",
    title: "PI Pocket: Toggle Public Tunnel",
    keywords: ["pocket", "tunnel", "public", "cloudflared", "公网", "隧道"],
    category: "PI Pocket",
    run: async () => {
      const svc = await ensureInitialized();
      if (svc.isTunnelActive()) {
        await svc.stopTunnel({ persist: true });
        await pi.ui.showToast("PI Pocket: 公网隧道已关闭 | Public tunnel stopped");
      } else {
        await pi.ui.showToast("PI Pocket: 正在开启公网隧道… | Starting public tunnel…");
        try {
          const url = await svc.startTunnel({ persist: true });
          await pi.ui.showToast(`PI Pocket: 公网已就绪 ${url}`);
        } catch (err) {
          await pi.ui.showToast(`PI Pocket 启动失败: ${err?.message ?? err}`);
        }
      }
    },
  });

  if (pi.services && typeof pi.services.register === "function") {
    pi.services.register({
      id: "pocket-gateway",
      start: async () => {
        await startGateway();
      },
      stop: async () => {
        await stopGateway({ fast: true });
      },
    });
  }

  let autoStartProxy = true;
  try {
    const hs = await pi.plugin?.getSettings?.();
    if (hs && typeof hs.autoStartProxy === "boolean") autoStartProxy = hs.autoStartProxy;
  } catch {
    // default true
  }

  if (autoStartProxy) {
    try {
      await startGateway();
    } catch (err) {
      log.warn?.("[pi-pocket] auto-start proxy failed:", err?.message ?? err);
    }
  }
}

async function onUnload() {
  try {
    await pi.commands.unregister("pi-pocket.open");
  } catch {
    // ignore
  }
  try {
    await pi.commands.unregister("pi-pocket.tunnel.toggle");
  } catch {
    // ignore
  }
  try {
    await pi.services?.unregister?.("pocket-gateway");
  } catch {
    // ignore
  }
  await stopGateway({ fast: true });
}

async function onPanelInvoke(channel, payload = {}) {
  const svc = await ensureInitialized();
  const data = payload && typeof payload === "object" ? payload : {};

  switch (channel) {
    case "pocket.status": {
      return svc.getSnapshot({
        probeUpstream: Boolean(data.probeUpstream),
        pairCode: typeof data.pairCode === "string" ? data.pairCode : "",
      });
    }

    case "pocket.probeUpstream": {
      const upstream = await upstreamWatcher.probe({ timeoutMs: 2000 });
      return { upstream, snapshot: await svc.getSnapshot({ probeUpstream: false, pairCode: data.pairCode || "" }) };
    }

    case "pocket.proxy.restart": {
      await svc.restartProxy();
      return svc.getSnapshot({ probeUpstream: true, pairCode: data.pairCode || "" });
    }

    case "pocket.tunnel.start": {
      await svc.startTunnel({ persist: true });
      return svc.getSnapshot({ probeUpstream: false, pairCode: data.pairCode || "" });
    }

    case "pocket.tunnel.stop": {
      await svc.stopTunnel({ persist: true });
      return svc.getSnapshot({ probeUpstream: false, pairCode: data.pairCode || "" });
    }

    case "pocket.tunnel.config": {
      const patch = {};
      if ("mode" in data) patch.tunnelMode = data.mode === "named" ? "named" : "quick";
      if ("hostname" in data) patch.tunnelHostname = String(data.hostname ?? "");
      if (data.clearToken === true) {
        patch.tunnelToken = "";
      } else if (typeof data.token === "string" && data.token.trim()) {
        patch.tunnelToken = data.token.trim();
      }
      if ("cloudflaredPath" in data) {
        patch.cloudflaredPath = String(data.cloudflaredPath ?? "").trim();
      }

      settingsStore.reloadIfChangedSync?.();
      const prev = settingsStore.get();
      await settingsStore.update(patch);
      // If tunnel is running and tunnel config changed, restart tunnel to apply cleanly
      const next = settingsStore.get();
      const changedActiveTunnel =
        svc.isTunnelActive() &&
        (prev.tunnelMode !== next.tunnelMode ||
          prev.tunnelHostname !== next.tunnelHostname ||
          prev.tunnelToken !== next.tunnelToken ||
          prev.cloudflaredPath !== next.cloudflaredPath);

      if (changedActiveTunnel) {
        await svc.stopTunnel({ persist: false });
        if (next.tunnelMode === "quick" || (next.tunnelToken && next.tunnelHostname)) {
          await svc.startTunnel({ persist: true });
        } else {
          await settingsStore.update({ publicEnabled: false });
        }
      }

      return svc.getSnapshot({ probeUpstream: false, pairCode: data.pairCode || "" });
    }

    case "pocket.lan.setEnabled": {
      await settingsStore.update({ lanEnabled: Boolean(data.enabled) });
      return svc.getSnapshot({ probeUpstream: false, pairCode: data.pairCode || "" });
    }

    case "pocket.lan.setIpOverride": {
      await settingsStore.update({ lanIpOverride: String(data.ip ?? "").trim() });
      return svc.getSnapshot({ probeUpstream: false, pairCode: data.pairCode || "" });
    }

    case "pocket.lan.setBlacklist": {
      const list = Array.isArray(data.blacklist)
        ? data.blacklist
        : String(data.blacklist ?? "")
            .split(/[\r\n,;]+/)
            .map((s) => s.trim())
            .filter(Boolean);
      await settingsStore.update({ lanBlacklist: list });
      return svc.getSnapshot({ probeUpstream: false, pairCode: data.pairCode || "" });
    }

    case "pocket.pin.refresh": {
      const scope = data.scope === "lan" ? "lan" : "public";
      await settingsStore.refreshPin(scope);
      return svc.getSnapshot({ probeUpstream: false, pairCode: data.pairCode || "" });
    }

    case "pocket.pin.setCustom": {
      const scope = data.scope === "lan" ? "lan" : "public";
      await settingsStore.setCustomPin(scope, String(data.pin ?? ""));
      return svc.getSnapshot({ probeUpstream: false, pairCode: data.pairCode || "" });
    }

    case "pocket.pin.setLanEnabled": {
      await settingsStore.update({ lanPinEnabled: Boolean(data.enabled) });
      return svc.getSnapshot({ probeUpstream: false, pairCode: data.pairCode || "" });
    }

    case "pocket.dispatch.setInherit": {
      const enabled =
        "enabled" in data
          ? Boolean(data.enabled)
          : Boolean(data.inheritDesktopPermissions);
      await settingsStore.update({ inheritDesktopPermissions: enabled });
      return svc.getSnapshot({ probeUpstream: false, pairCode: data.pairCode || "" });
    }

    case "pocket.settings.update": {
      const patch = {};
      let needProxyRestart = false;
      if ("proxyPort" in data) {
        const nextPort = Number(data.proxyPort);
        if (nextPort !== settingsStore.get().proxyPort) needProxyRestart = true;
        patch.proxyPort = nextPort;
      }
      if ("compressionEnabled" in data) {
        patch.compressionEnabled = Boolean(data.compressionEnabled);
      }
      if ("inheritDesktopPermissions" in data) {
        patch.inheritDesktopPermissions = Boolean(data.inheritDesktopPermissions);
      }
      if ("upstreamOverride" in data) {
        const raw = String(data.upstreamOverride ?? "").trim();
        if (raw && !parseUpstreamOverride(raw)) {
          throw new Error(
            "上游覆盖地址格式无效（示例：http://192.168.1.10:37180） | Invalid upstream override URL"
          );
        }
        patch.upstreamOverride = raw;
      }

      await settingsStore.update(patch);
      if (needProxyRestart) {
        await svc.restartProxy();
      }
      const shouldProbe =
        needProxyRestart || "proxyPort" in data || "upstreamOverride" in data;
      return svc.getSnapshot({ probeUpstream: shouldProbe, pairCode: data.pairCode || "" });
    }

    case "pocket.reset": {
      await svc.stopTunnel({ persist: false });
      await settingsStore.reset();
      await svc.restartProxy();
      return svc.getSnapshot({ probeUpstream: true });
    }

    default:
      throw new Error(`Unknown PI Pocket channel: ${String(channel)}`);
  }
}

module.exports = {
  onLoad,
  onUnload,
  onPanelInvoke,
};
