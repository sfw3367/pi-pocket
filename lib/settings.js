"use strict";

/**
 * Persistent settings & CSPRNG PIN management for local.pi-pocket.
 *
 * Stored atomically in `<dataDir>/pocket-config.json` with restrictive file mode (0o600),
 * isolated from PI-Desktop's host-managed `settings.json` (with one-time migration).
 * Sensitive values (`tunnelToken`) are never returned directly to the renderer;
 * instead the status snapshot reports `hasTunnelToken: boolean`.
 */

const fs = require("node:fs");
const fsp = require("node:fs/promises");
const path = require("node:path");
const crypto = require("node:crypto");
const { isValidIpv4, normalizeHostname, isValidHostname } = require("./ip");

const CONFIG_FILENAME = "pocket-config.json";
const LEGACY_CONFIG_FILENAME = "settings.json";
const DEFAULT_PROXY_PORT = 37181;
const PIN_RE = /^[A-Za-z0-9!@#$%^&*._-]{8,64}$/;

function generateNumericPin(length = 8) {
  let out = "";
  for (let i = 0; i < length; i++) {
    out += String(crypto.randomInt(0, 10));
  }
  return out;
}

function isValidCustomPin(pin) {
  return typeof pin === "string" && PIN_RE.test(pin);
}

function isValidPort(port) {
  return Number.isInteger(port) && port >= 1024 && port <= 65535;
}

function sanitizeBlacklist(list) {
  if (!Array.isArray(list)) return [];
  const seen = new Set();
  const out = [];
  for (const item of list) {
    const s = String(item ?? "").trim();
    if (!s || s.length > 128) continue;
    const key = s.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(s);
    if (out.length >= 64) break;
  }
  return out;
}

function createDefaultSettings() {
  return {
    version: 1,
    proxyPort: DEFAULT_PROXY_PORT,
    lanEnabled: true,
    lanIpOverride: "",
    lanBlacklist: [],
    lanPinEnabled: false,
    lanPin: generateNumericPin(8),
    lanPinCustom: false,
    publicPin: generateNumericPin(8),
    publicPinCustom: false,
    publicEnabled: false,
    tunnelMode: "quick", // "quick" | "named"
    tunnelToken: "",
    tunnelHostname: "",
    cloudflaredPath: "",
    upstreamOverride: "",
    compressionEnabled: true,
    inheritDesktopPermissions: true,
  };
}

function normalizeSettings(raw) {
  const def = createDefaultSettings();
  if (!raw || typeof raw !== "object") return def;

  const port = Number(raw.proxyPort);
  const lanIpOverride = String(raw.lanIpOverride ?? "").trim();
  const tunnelHostname = normalizeHostname(raw.tunnelHostname ?? "");
  const publicPin = typeof raw.publicPin === "string" && PIN_RE.test(raw.publicPin)
    ? raw.publicPin
    : def.publicPin;
  const lanPin = typeof raw.lanPin === "string" && PIN_RE.test(raw.lanPin)
    ? raw.lanPin
    : def.lanPin;

  return {
    version: 1,
    proxyPort: isValidPort(port) ? port : def.proxyPort,
    lanEnabled: typeof raw.lanEnabled === "boolean" ? raw.lanEnabled : true,
    lanIpOverride: isValidIpv4(lanIpOverride) ? lanIpOverride : "",
    lanBlacklist: sanitizeBlacklist(raw.lanBlacklist),
    lanPinEnabled: Boolean(raw.lanPinEnabled),
    lanPin,
    lanPinCustom: Boolean(raw.lanPinCustom),
    publicPin,
    publicPinCustom: Boolean(raw.publicPinCustom),
    publicEnabled: Boolean(raw.publicEnabled),
    tunnelMode: raw.tunnelMode === "named" ? "named" : "quick",
    tunnelToken: typeof raw.tunnelToken === "string" ? raw.tunnelToken.trim() : "",
    tunnelHostname: isValidHostname(tunnelHostname) ? tunnelHostname : "",
    cloudflaredPath: typeof raw.cloudflaredPath === "string" ? raw.cloudflaredPath.trim() : "",
    upstreamOverride: typeof raw.upstreamOverride === "string" ? raw.upstreamOverride.trim() : "",
    compressionEnabled: typeof raw.compressionEnabled === "boolean" ? raw.compressionEnabled : true,
    inheritDesktopPermissions:
      typeof raw.inheritDesktopPermissions === "boolean"
        ? raw.inheritDesktopPermissions
        : def.inheritDesktopPermissions,
  };
}

class SettingsStore {
  constructor(dataDir) {
    this.dataDir = dataDir;
    this.filePath = path.join(dataDir, CONFIG_FILENAME);
    this.legacyFilePath = path.join(dataDir, LEGACY_CONFIG_FILENAME);
    this.state = createDefaultSettings();
    this._writeChain = Promise.resolve();
    this._fileSig = null;
    this._listeners = new Set();
  }

  onChange(fn) {
    if (typeof fn !== "function") return () => {};
    this._listeners.add(fn);
    return () => this._listeners.delete(fn);
  }

  _emitChange(next, prev) {
    for (const fn of Array.from(this._listeners)) {
      try {
        fn(next, prev);
      } catch {
        // ignore listener errors
      }
    }
  }

  _statSigSync(filePath = this.filePath) {
    try {
      const st = fs.statSync(filePath);
      return `${st.mtimeMs}:${st.size}:${st.ino}`;
    } catch {
      return null;
    }
  }

  loadSync() {
    try {
      const text = fs.readFileSync(this.filePath, "utf8");
      const parsed = JSON.parse(text);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("Invalid pocket-config.json");
      }
      this.state = normalizeSettings(parsed);
      this._fileSig = this._statSigSync();
      return this.get();
    } catch {
      // Fall through to one-time legacy settings.json migration or fresh defaults
    }

    try {
      const legacyText = fs.readFileSync(this.legacyFilePath, "utf8");
      const legacyParsed = JSON.parse(legacyText);
      if (legacyParsed && typeof legacyParsed === "object" && !Array.isArray(legacyParsed)) {
        this.state = normalizeSettings(legacyParsed);
        this._persistSyncBestEffort();
        return this.get();
      }
    } catch {
      // No readable legacy file
    }

    this.state = createDefaultSettings();
    this._persistSyncBestEffort();
    return this.get();
  }

  reloadIfChangedSync() {
    const sig = this._statSigSync();
    if (!sig || sig === this._fileSig) return false;
    try {
      const text = fs.readFileSync(this.filePath, "utf8");
      const parsed = JSON.parse(text);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        this.state = normalizeSettings(parsed);
        this._fileSig = sig;
        return true;
      }
    } catch {
      // File may be mid-rename; keep in-memory state until next check
    }
    return false;
  }

  get() {
    return { ...this.state, lanBlacklist: [...this.state.lanBlacklist] };
  }

  _persistSyncBestEffort() {
    try {
      fs.mkdirSync(this.dataDir, { recursive: true });
      const tmp = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2) + "\n", {
        encoding: "utf8",
        mode: 0o600,
      });
      fs.renameSync(tmp, this.filePath);
      this._fileSig = this._statSigSync();
    } catch {
      // Best-effort sync bootstrap; subsequent async saves will report errors.
    }
  }

  async save() {
    const payload = JSON.stringify(this.state, null, 2) + "\n";
    const op = this._writeChain.catch(() => {}).then(async () => {
      await fsp.mkdir(this.dataDir, { recursive: true });
      const tmp = `${this.filePath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
      try {
        await fsp.writeFile(tmp, payload, { encoding: "utf8", mode: 0o600 });
        await fsp.rename(tmp, this.filePath);
        const st = await fsp.stat(this.filePath).catch(() => null);
        if (st) this._fileSig = `${st.mtimeMs}:${st.size}:${st.ino}`;
      } catch (err) {
        await fsp.rm(tmp, { force: true }).catch(() => {});
        throw err;
      }
    });
    this._writeChain = op.catch(() => {});
    return op;
  }

  async update(patch) {
    if (!patch || typeof patch !== "object") return this.get();
    this.reloadIfChangedSync();
    const prev = this.get();
    const next = { ...this.state };

    if ("proxyPort" in patch) {
      const port = Number(patch.proxyPort);
      if (!isValidPort(port)) {
        throw new Error("Port must be an integer between 1024 and 65535 | 端口必须为 1024-65535 的整数");
      }
      next.proxyPort = port;
    }
    if ("lanEnabled" in patch) next.lanEnabled = Boolean(patch.lanEnabled);
    if ("lanIpOverride" in patch) {
      const ip = String(patch.lanIpOverride ?? "").trim();
      if (ip && !isValidIpv4(ip)) {
        throw new Error("Invalid IPv4 address | IPv4 地址格式无效");
      }
      next.lanIpOverride = ip;
    }
    if ("lanBlacklist" in patch) next.lanBlacklist = sanitizeBlacklist(patch.lanBlacklist);
    if ("lanPinEnabled" in patch) next.lanPinEnabled = Boolean(patch.lanPinEnabled);
    if ("lanPin" in patch) {
      if (!isValidCustomPin(patch.lanPin)) {
        throw new Error("PIN must be 8-64 ASCII letters/digits/symbols | 密码需为 8-64 位字母、数字或常用符号");
      }
      next.lanPin = patch.lanPin;
    }
    if ("lanPinCustom" in patch) next.lanPinCustom = Boolean(patch.lanPinCustom);
    if ("publicPin" in patch) {
      if (!isValidCustomPin(patch.publicPin)) {
        throw new Error("PIN must be 8-64 ASCII letters/digits/symbols | 密码需为 8-64 位字母、数字或常用符号");
      }
      next.publicPin = patch.publicPin;
    }
    if ("publicPinCustom" in patch) next.publicPinCustom = Boolean(patch.publicPinCustom);
    if ("publicEnabled" in patch) next.publicEnabled = Boolean(patch.publicEnabled);
    if ("tunnelMode" in patch) {
      if (patch.tunnelMode !== "quick" && patch.tunnelMode !== "named") {
        throw new Error("tunnelMode must be 'quick' or 'named'");
      }
      next.tunnelMode = patch.tunnelMode;
    }
    if ("tunnelToken" in patch) {
      next.tunnelToken = String(patch.tunnelToken ?? "").trim();
    }
    if ("tunnelHostname" in patch) {
      const raw = String(patch.tunnelHostname ?? "").trim();
      if (!raw) {
        next.tunnelHostname = "";
      } else {
        const host = normalizeHostname(raw);
        if (!isValidHostname(host)) {
          throw new Error("Invalid fixed domain hostname (e.g. pi.example.com) | 固定域名格式无效（例如 pi.example.com）");
        }
        next.tunnelHostname = host;
      }
    }
    if ("cloudflaredPath" in patch) {
      next.cloudflaredPath = String(patch.cloudflaredPath ?? "").trim();
    }
    if ("upstreamOverride" in patch) {
      next.upstreamOverride = String(patch.upstreamOverride ?? "").trim();
    }
    if ("compressionEnabled" in patch) {
      next.compressionEnabled = Boolean(patch.compressionEnabled);
    }
    if ("inheritDesktopPermissions" in patch) {
      next.inheritDesktopPermissions = Boolean(patch.inheritDesktopPermissions);
    }
    this.state = next;
    await this.save();
    const snapshot = this.get();
    this._emitChange(snapshot, prev);
    return snapshot;
  }

  async refreshPin(scope) {
    const fresh = generateNumericPin(8);
    if (scope === "lan") {
      return this.update({ lanPin: fresh, lanPinCustom: false });
    }
    return this.update({ publicPin: fresh, publicPinCustom: false });
  }

  async setCustomPin(scope, pin) {
    if (!isValidCustomPin(pin)) {
      throw new Error("PIN must be 8-64 ASCII characters (A-Z, a-z, 0-9, !@#$%^&*._-) | 密码需为 8-64 位英文/数字/常用符号");
    }
    if (scope === "lan") {
      return this.update({ lanPin: pin, lanPinCustom: true });
    }
    return this.update({ publicPin: pin, publicPinCustom: true });
  }

  async reset() {
    const prev = this.get();
    this.state = createDefaultSettings();
    await this.save();
    const snapshot = this.get();
    this._emitChange(snapshot, prev);
    return snapshot;
  }
}

module.exports = {
  CONFIG_FILENAME,
  LEGACY_CONFIG_FILENAME,
  DEFAULT_PROXY_PORT,
  PIN_RE,
  generateNumericPin,
  isValidCustomPin,
  isValidPort,
  createDefaultSettings,
  normalizeSettings,
  SettingsStore,
};
