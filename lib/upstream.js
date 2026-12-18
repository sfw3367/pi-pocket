"use strict";

/**
 * Upstream discovery & live watcher for PI-Desktop's native LAN WebUI.
 *
 * Reads ONLY `{ enabled, binding: { address, port } }` from
 * `~/.pi-desktop/lan-webui.json` (never inspects device tokens/secrets),
 * or parses an explicit `upstreamOverride` (`http://host:port` or `host:port`).
 */

const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");

function defaultLanWebUiConfigPath() {
  return path.join(os.homedir(), ".pi-desktop", "lan-webui.json");
}

function parseUpstreamOverride(raw) {
  const text = String(raw ?? "").trim();
  if (!text) return null;
  let normalized = text;
  if (!/^https?:\/\//i.test(normalized)) {
    normalized = `http://${normalized}`;
  }
  let url;
  try {
    url = new URL(normalized);
  } catch {
    return null;
  }
  if (url.protocol !== "http:") return null;
  const host = url.hostname;
  const port = Number(url.port || 80);
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) return null;
  return {
    enabled: true,
    host,
    port,
    origin: `http://${host}:${port}`,
    source: "override",
    configPath: "",
    error: "",
  };
}

function readLanWebUiConfig(configPath = defaultLanWebUiConfigPath()) {
  try {
    const raw = JSON.parse(fs.readFileSync(configPath, "utf8"));
    const enabled = Boolean(raw?.enabled);
    const host = String(raw?.binding?.address ?? "").trim();
    const port = Number(raw?.binding?.port ?? 0);
    if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
      return {
        enabled: false,
        host: "",
        port: 0,
        origin: "",
        source: "lan-webui.json",
        configPath,
        error: "LAN WebUI binding is not configured in lan-webui.json | lan-webui.json 中未配置有效监听地址",
      };
    }
    return {
      enabled,
      host,
      port,
      origin: `http://${host}:${port}`,
      source: "lan-webui.json",
      configPath,
      error: enabled
        ? ""
        : "PI-Desktop LAN WebUI is currently disabled | PI-Desktop 局域网 WebUI 当前未开启",
    };
  } catch (err) {
    return {
      enabled: false,
      host: "",
      port: 0,
      origin: "",
      source: "lan-webui.json",
      configPath,
      error:
        err?.code === "ENOENT"
          ? "PI-Desktop LAN WebUI has not been enabled yet (lan-webui.json not found) | 尚未在 PI-Desktop 设置中开启局域网 WebUI"
          : `Failed to read lan-webui.json: ${err?.message ?? err}`,
    };
  }
}

function probeHttpEndpoint(target, { timeoutMs = 1500 } = {}) {
  if (!target || !target.host || !target.port) {
    return Promise.resolve({
      reachable: false,
      statusCode: null,
      error: target?.error || "No upstream configured",
    });
  }

  return new Promise((resolve) => {
    let settled = false;
    const finish = (res) => {
      if (settled) return;
      settled = true;
      resolve(res);
    };

    const req = http.request(
      {
        host: target.host,
        port: target.port,
        path: "/",
        method: "GET",
        headers: {
          host: `${target.host}:${target.port}`,
          accept: "text/html,*/*",
        },
        agent: false,
      },
      (res) => {
        res.resume();
        const ok = res.statusCode >= 200 && res.statusCode < 500;
        finish({
          reachable: ok,
          statusCode: res.statusCode,
          error: ok ? "" : `Upstream returned HTTP ${res.statusCode}`,
        });
      }
    );

    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error("timeout"));
      finish({ reachable: false, statusCode: null, error: "Upstream probe timed out | 上游连接超时" });
    });

    req.on("error", (err) => {
      finish({
        reachable: false,
        statusCode: null,
        error: `Cannot reach ${target.host}:${target.port} (${err?.code || err?.message || err})`,
      });
    });

    req.end();
  });
}

class UpstreamWatcher {
  constructor({ configPath = defaultLanWebUiConfigPath(), getOverride = () => "", onChange = () => {} } = {}) {
    this.configPath = configPath;
    this.getOverride = getOverride;
    this.onChange = onChange;
    this._watcher = null;
    this._debounce = null;
    this._cached = null;
    this._lastReadAt = 0;
  }

  resolve({ force = false } = {}) {
    const override = parseUpstreamOverride(this.getOverride());
    if (override) return override;

    const now = Date.now();
    if (!force && this._cached && now - this._lastReadAt < 2000) {
      return this._cached;
    }
    this._cached = readLanWebUiConfig(this.configPath);
    this._lastReadAt = now;
    return this._cached;
  }

  async probe({ timeoutMs = 1500 } = {}) {
    const target = this.resolve({ force: true });
    if (!target.enabled || !target.host || !target.port) {
      return {
        ...target,
        reachable: false,
        statusCode: null,
      };
    }
    const probe = await probeHttpEndpoint(target, { timeoutMs });
    return {
      ...target,
      reachable: probe.reachable,
      statusCode: probe.statusCode,
      error: probe.reachable ? "" : probe.error,
    };
  }

  start() {
    if (this._watcher) return;
    const dir = path.dirname(this.configPath);
    const base = path.basename(this.configPath).toLowerCase();
    try {
      this._watcher = fs.watch(dir, (_eventType, filename) => {
        if (filename && String(filename).toLowerCase() !== base) return;
        clearTimeout(this._debounce);
        this._debounce = setTimeout(() => {
          const prev = this._cached;
          const next = this.resolve({ force: true });
          if (
            !prev ||
            prev.enabled !== next.enabled ||
            prev.host !== next.host ||
            prev.port !== next.port
          ) {
            this.onChange(next);
          }
        }, 120);
        this._debounce.unref?.();
      });
      this._watcher.on("error", () => {});
    } catch {
      // Directory might not exist yet; resolve() still re-reads periodically.
    }
  }

  close() {
    clearTimeout(this._debounce);
    this._debounce = null;
    if (this._watcher) {
      try {
        this._watcher.close();
      } catch {
        // Ignore close errors.
      }
      this._watcher = null;
    }
  }
}

module.exports = {
  defaultLanWebUiConfigPath,
  parseUpstreamOverride,
  readLanWebUiConfig,
  probeHttpEndpoint,
  UpstreamWatcher,
};
