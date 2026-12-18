"use strict";

/**
 * Cloudflare Tunnel runner (Quick Tunnel + Named Tunnel) with:
 *   - automatic cloudflared discovery (custom path -> PATH -> Windows Program Files -> plugin cache -> download)
 *   - proxy environment stripping (so Clash/VPN env proxies never break tunnel edge connections)
 *   - HTTP/2 transport (`--protocol http2`) for China/enterprise networks that block QUIC UDP 7844
 *   - explicit loopback metrics port (`--metrics 127.0.0.1:<freePort>`) + `/ready` readiness probing
 *   - TUNNEL_TOKEN passed via environment variable (never argv)
 *   - `windowsHide: true` to prevent console window flash on Windows
 */

const { spawn, execFileSync } = require("node:child_process");
const net = require("node:net");
const fs = require("node:fs");
const fsp = require("node:fs/promises");
const path = require("node:path");
const { Readable } = require("node:stream");
const { pipeline } = require("node:stream/promises");

// Exclude reserved `api.trycloudflare.com` (dsh-pocket issue #32)
const QUICK_TUNNEL_URL_RE = /https:\/\/(?!api\.)[a-z0-9-]+\.trycloudflare\.com/i;
const METRICS_HOST = "127.0.0.1";

const PROXY_ENV_KEYS = [
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "ALL_PROXY",
  "http_proxy",
  "https_proxy",
  "all_proxy",
  "NO_PROXY",
  "no_proxy",
];

function cloudflaredEnv(extra = {}) {
  const env = { ...process.env, ...extra };
  for (const k of PROXY_ENV_KEYS) delete env[k];
  return env;
}

function firstMeaningfulErrorLine(buf) {
  const lines = String(buf ?? "").trim().split(/\r?\n/);
  const usageIdx = lines.findIndex((l) =>
    /^(?:Incorrect Usage|flag provided but not defined|unknown flag|unknown command)/i.test(l.trim())
  );
  if (usageIdx >= 0) return lines[usageIdx].trim().slice(0, 500);
  return lines.slice(-4).join("\n").trim().slice(0, 500);
}

function pickFreePort({ host = METRICS_HOST } = {}) {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once("error", reject);
    server.listen(0, host, () => {
      const addr = server.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      server.close(() =>
        port ? resolve(port) : reject(new Error("Failed to allocate free loopback port"))
      );
    });
  });
}

async function probeTunnelReady({ port, timeoutMs = 2000, fetchImpl = globalThis.fetch } = {}) {
  if (!port) {
    return { ok: false, readyConnections: 0, status: null, unsupported: false, error: "no-metrics-port" };
  }
  try {
    const res = await fetchImpl(`http://${METRICS_HOST}:${port}/ready`, {
      signal: AbortSignal.timeout(timeoutMs),
    });
    const body = await res.json().catch(() => null);
    const readyConnections = Number(body?.readyConnections ?? 0);
    return {
      ok: Boolean(res.ok) && readyConnections > 0,
      readyConnections: Number.isFinite(readyConnections) ? readyConnections : 0,
      status: res.status,
      unsupported: res.status === 404,
      error: "",
    };
  } catch (err) {
    return {
      ok: false,
      readyConnections: 0,
      status: null,
      unsupported: false,
      error: String(err?.message ?? err),
    };
  }
}

function platformBinary() {
  const archMap = { x64: "amd64", arm64: "arm64", ia32: "386", arm: "arm" };
  const arch = archMap[process.arch] ?? process.arch;
  const osName =
    process.platform === "darwin" ? "darwin" : process.platform === "win32" ? "windows" : "linux";
  return { osName, arch, ext: osName === "windows" ? ".exe" : "" };
}

function platformAssets() {
  const { osName, arch } = platformBinary();
  if (osName === "windows") return [`cloudflared-windows-${arch}.exe`];
  if (osName === "darwin") return [`cloudflared-darwin-${arch}.tgz`];
  return [`cloudflared-linux-${arch}`, `cloudflared-linux-${arch}.tgz`];
}

function downloadMirrorsForAsset(asset) {
  const upstream = `https://github.com/cloudflare/cloudflared/releases/latest/download/${asset}`;
  return [
    upstream,
    `https://gh-proxy.com/${upstream}`,
    `https://mirror.ghproxy.com/${upstream}`,
  ];
}

function isExecutableFile(filePath) {
  if (!filePath) return false;
  try {
    const st = fs.statSync(filePath);
    if (!st.isFile() || st.size < 1024 * 100) return false;
    return true;
  } catch {
    return false;
  }
}

function findInSystemPath() {
  const cmd = process.platform === "win32" ? "where.exe" : "which";
  try {
    const out = execFileSync(cmd, ["cloudflared"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 3000,
      windowsHide: true,
    });
    const first = out
      .split(/\r?\n/)
      .map((s) => s.trim())
      .find((p) => isExecutableFile(p));
    if (first) return first;
  } catch {
    // not in PATH
  }

  if (process.platform === "win32") {
    const commonWin = [
      path.join(process.env["ProgramFiles(x86)"] || "C:\\Program Files (x86)", "cloudflared", "cloudflared.exe"),
      path.join(process.env.ProgramFiles || "C:\\Program Files", "cloudflared", "cloudflared.exe"),
      path.join(process.env.LOCALAPPDATA || "", "cloudflared", "cloudflared.exe"),
    ];
    for (const candidate of commonWin) {
      if (isExecutableFile(candidate)) return candidate;
    }
  } else {
    for (const candidate of ["/opt/homebrew/bin/cloudflared", "/usr/local/bin/cloudflared", "/usr/bin/cloudflared"]) {
      if (isExecutableFile(candidate)) return candidate;
    }
  }
  return null;
}

function detectCloudflaredSync({ dataDir, customPath = "" } = {}) {
  const trimmed = String(customPath ?? "").trim();
  if (trimmed && isExecutableFile(trimmed)) {
    return { found: true, path: trimmed, source: "custom" };
  }
  const sys = findInSystemPath();
  if (sys) return { found: true, path: sys, source: "system" };
  if (dataDir) {
    const { ext } = platformBinary();
    const cached = path.join(dataDir, "bin", `cloudflared${ext}`);
    if (isExecutableFile(cached)) {
      return { found: true, path: cached, source: "cache" };
    }
  }
  return { found: false, path: "", source: "none" };
}

async function downloadFile(url, destPath, signal) {
  const res = await fetch(url, { redirect: "follow", signal });
  if (!res.ok || !res.body) {
    throw new Error(`HTTP ${res.status}`);
  }
  await fsp.mkdir(path.dirname(destPath), { recursive: true });
  const tmp = `${destPath}.part.${Date.now()}`;
  try {
    await pipeline(Readable.fromWeb(res.body), fs.createWriteStream(tmp));
    const st = await fsp.stat(tmp);
    if (st.size < 1024 * 500) {
      throw new Error(`Downloaded binary too small (${st.size} bytes)`);
    }
    await fsp.rename(tmp, destPath);
  } catch (err) {
    await fsp.rm(tmp, { force: true }).catch(() => {});
    throw err;
  }
}

async function resolveCloudflared({ dataDir, customPath = "", onPhase = () => {}, signal } = {}) {
  const trimmed = String(customPath ?? "").trim();
  if (trimmed) {
    if (isExecutableFile(trimmed)) return trimmed;
    throw new Error(
      `指定的 cloudflared 路径不存在或不可用：${trimmed} | Configured cloudflared binary not found: ${trimmed}`
    );
  }

  const detected = detectCloudflaredSync({ dataDir });
  if (detected.found) return detected.path;

  if (!dataDir) {
    throw new Error("cloudflared not found and no plugin dataDir available for download");
  }

  onPhase("downloading");
  const { ext } = platformBinary();
  const binDir = path.join(dataDir, "bin");
  const targetBin = path.join(binDir, `cloudflared${ext}`);
  const assets = platformAssets();
  const errors = [];

  for (const asset of assets) {
    const mirrors = downloadMirrorsForAsset(asset);
    for (const url of mirrors) {
      if (signal?.aborted) throw new Error("已取消 | cancelled");
      try {
        if (asset.endsWith(".tgz")) {
          const tgzPath = path.join(binDir, asset);
          await downloadFile(url, tgzPath, signal);
          execFileSync("tar", ["-xzf", tgzPath, "-C", binDir], {
            stdio: "ignore",
            timeout: 30_000,
          });
          await fsp.rm(tgzPath, { force: true }).catch(() => {});
        } else {
          await downloadFile(url, targetBin, signal);
        }
        if (process.platform !== "win32") {
          await fsp.chmod(targetBin, 0o755).catch(() => {});
        }
        if (isExecutableFile(targetBin)) return targetBin;
      } catch (err) {
        errors.push(`${url}: ${err?.message ?? err}`);
      }
    }
  }

  throw new Error(
    `无法自动下载 cloudflared（请手动安装 cloudflared 或在高级设置中指定路径）。错误：${errors.slice(0, 2).join("; ")}`
  );
}

function killChild(child, { fast = false } = {}) {
  if (!child || child.killed || child.exitCode !== null) return;
  try {
    child.kill();
  } catch {
    // ignore
  }
  const timer = setTimeout(() => {
    try {
      child.kill("SIGKILL");
    } catch {
      // ignore
    }
  }, fast ? 400 : 2500);
  timer.unref?.();
  child.once("exit", () => clearTimeout(timer));
}

async function startQuickTunnel({
  port,
  dataDir,
  customPath = "",
  signal,
  onPhase = () => {},
} = {}) {
  const bin = await resolveCloudflared({ dataDir, customPath, onPhase, signal });
  onPhase("starting");
  const metricsPort = await pickFreePort();

  const child = spawn(
    bin,
    [
      "--no-autoupdate",
      "tunnel",
      "--url",
      `http://127.0.0.1:${port}`,
      "--protocol",
      "http2",
      "--metrics",
      `${METRICS_HOST}:${metricsPort}`,
    ],
    {
      stdio: ["ignore", "pipe", "pipe"],
      env: cloudflaredEnv(),
      windowsHide: true,
    }
  );

  let cleanup = null;
  let rejectErr = null;
  child.on("error", (err) => {
    cleanup?.();
    onPhase("error");
    rejectErr?.(
      new Error(`cloudflared 启动失败：${err?.message ?? err} | Failed to spawn cloudflared`)
    );
  });

  onPhase("registering");

  const url = await new Promise((resolve, reject) => {
    let buf = "";
    const onData = (chunk) => {
      buf += String(chunk);
      const match = buf.match(QUICK_TUNNEL_URL_RE);
      if (match) {
        cleanup();
        onPhase("ready");
        resolve(match[0]);
      }
    };
    const onExit = (code) => {
      cleanup();
      const tail = firstMeaningfulErrorLine(buf);
      reject(new Error(`cloudflared 退出（code=${code}）${tail ? "：" + tail : ""}`));
    };
    const onAbort = () => {
      cleanup();
      killChild(child, { fast: true });
      reject(new Error("已取消 | cancelled"));
    };
    const timer = setTimeout(() => {
      cleanup();
      killChild(child, { fast: true });
      reject(
        new Error(
          "cloudflared 启动超时（30s）——请检查网络或代理/VPN（TUN 模式可能阻断隧道连接） | tunnel startup timed out (30s)"
        )
      );
    }, 30_000);

    cleanup = () => {
      child.stdout?.off("data", onData);
      child.stderr?.off("data", onData);
      child.off("exit", onExit);
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      child.stdout?.resume();
      child.stderr?.resume();
    };

    child.stdout?.on("data", onData);
    child.stderr?.on("data", onData);
    child.once("exit", onExit);
    signal?.addEventListener("abort", onAbort, { once: true });
    rejectErr = reject;
  });

  const exitListeners = new Set();
  child.on("exit", (code) => {
    for (const cb of exitListeners) cb(code);
  });

  return {
    url,
    metricsPort,
    kill: (opts) => killChild(child, opts),
    onExit: (cb) => {
      exitListeners.add(cb);
      return () => exitListeners.delete(cb);
    },
  };
}

async function startNamedTunnel({
  token,
  dataDir,
  customPath = "",
  signal,
  onPhase = () => {},
} = {}) {
  const bin = await resolveCloudflared({ dataDir, customPath, onPhase, signal });
  onPhase("starting");
  const metricsPort = await pickFreePort();

  // `--no-autoupdate` and `--metrics` MUST appear before `run` subcommand
  const child = spawn(
    bin,
    [
      "--no-autoupdate",
      "tunnel",
      "--protocol",
      "http2",
      "--metrics",
      `${METRICS_HOST}:${metricsPort}`,
      "run",
    ],
    {
      stdio: ["ignore", "pipe", "pipe"],
      env: cloudflaredEnv({ TUNNEL_TOKEN: String(token ?? "") }),
      windowsHide: true,
    }
  );

  let cleanup = null;
  let rejectErr = null;
  child.on("error", (err) => {
    cleanup?.();
    onPhase("error");
    rejectErr?.(
      new Error(`cloudflared 启动失败：${err?.message ?? err} | Failed to spawn cloudflared`)
    );
  });

  onPhase("registering");

  await new Promise((resolve, reject) => {
    let buf = "";
    const onData = (chunk) => {
      buf += String(chunk);
      if (/Registered tunnel connection/i.test(buf)) {
        cleanup();
        onPhase("ready");
        resolve();
      }
    };
    const onExit = (code) => {
      cleanup();
      const tail = firstMeaningfulErrorLine(buf);
      reject(
        new Error(
          `cloudflared 退出（code=${code}）${tail ? "：" + tail : ""}——请检查 Tunnel Token 是否有效、域名 Service 是否指向本机代理端口`
        )
      );
    };
    const onAbort = () => {
      cleanup();
      killChild(child, { fast: true });
      reject(new Error("已取消 | cancelled"));
    };
    const timer = setTimeout(() => {
      cleanup();
      killChild(child, { fast: true });
      reject(
        new Error(
          "命名隧道启动超时（30s）——请检查 Tunnel Token、固定域名与网络环境（Clash TUN 模式可能阻断连接）"
        )
      );
    }, 30_000);

    cleanup = () => {
      child.stdout?.off("data", onData);
      child.stderr?.off("data", onData);
      child.off("exit", onExit);
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      child.stdout?.resume();
      child.stderr?.resume();
    };

    child.stdout?.on("data", onData);
    child.stderr?.on("data", onData);
    child.once("exit", onExit);
    signal?.addEventListener("abort", onAbort, { once: true });
    rejectErr = reject;
  });

  const exitListeners = new Set();
  child.on("exit", (code) => {
    for (const cb of exitListeners) cb(code);
  });

  return {
    url: null,
    metricsPort,
    kill: (opts) => killChild(child, opts),
    onExit: (cb) => {
      exitListeners.add(cb);
      return () => exitListeners.delete(cb);
    },
  };
}

module.exports = {
  QUICK_TUNNEL_URL_RE,
  cloudflaredEnv,
  firstMeaningfulErrorLine,
  pickFreePort,
  probeTunnelReady,
  platformAssets,
  detectCloudflaredSync,
  resolveCloudflared,
  startQuickTunnel,
  startNamedTunnel,
};
