"use strict";

/**
 * Host/Origin rewriting reverse proxy for PI-Desktop's native LAN WebUI.
 *
 * Key responsibilities:
 *   1. Fail-closed trust boundary (`effectiveHostClass` combining Host + socket remoteAddress)
 *   2. Independent LAN master switch + dual-layer PIN gatekeeper (`pi_pocket_auth` cookie)
 *   3. Three-layer brute-force rate limiter (per-IP + global; trusts `cf-connecting-ip`, never `x-forwarded-for`)
 *   4. External same-origin verification before rewriting `Host` / `Origin` / `Referer` to LAN WebUI binding
 *   5. SSE (`text/event-stream`) zero-buffer passthrough + immediate upstream teardown on client close
 *   6. Brotli (q=6) / Gzip compression for compressible non-SSE responses (>= 1 KiB)
 *   7. `#pair=XXXXXX` hash preservation across outer PIN login & HTTPS `Secure` flag upgrade on `pi_lan` cookie
 *   8. Fast socket/request cleanup so `onUnload` completes well under PI-Desktop's 1.5s quit timeout
 */

const http = require("node:http");
const crypto = require("node:crypto");
const zlib = require("node:zlib");
const { effectiveHostClass } = require("./ip");

const POCKET_COOKIE = "pi_pocket_auth";
const COOKIE_MAX_AGE = 30 * 24 * 60 * 60; // 30 days
const COMPRESS_MIN_BYTES = 1024;

const DEFAULT_RATE_LIMIT = {
  windowMs: 60_000,
  maxFailures: 5,
  lockMs: 60_000,
  globalMaxFailures: 50,
  globalLockMs: 30_000,
};

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailers",
  "upgrade",
]);

function parseCookies(header) {
  const out = Object.create(null);
  const raw = String(header ?? "");
  if (!raw) return out;
  for (const part of raw.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    if (k && !(k in out)) out[k] = v;
  }
  return out;
}

function stripCookieName(header, nameToStrip) {
  const raw = String(header ?? "");
  if (!raw) return "";
  const kept = [];
  for (const part of raw.split(";")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eq = trimmed.indexOf("=");
    const k = eq > 0 ? trimmed.slice(0, eq).trim() : trimmed;
    if (k === nameToStrip) continue;
    kept.push(trimmed);
  }
  return kept.join("; ");
}

function timingSafeStrEqual(a, b) {
  const bufA = Buffer.from(String(a ?? ""), "utf8");
  const bufB = Buffer.from(String(b ?? ""), "utf8");
  if (bufA.length === 0 || bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function computeAuthCookie(scope, pin, sessionKey) {
  return crypto
    .createHmac("sha256", String(sessionKey || "pi-pocket"))
    .update(`${scope}:${pin}`)
    .digest("hex");
}

function clientIpFromReq(req) {
  const cfIp = String(req.headers["cf-connecting-ip"] ?? "").trim();
  if (cfIp) return cfIp;
  let addr = String(req.socket?.remoteAddress ?? "").trim();
  if (addr.startsWith("::ffff:")) addr = addr.slice(7);
  return addr || "unknown";
}

function isRequestHttps(req, cls) {
  const proto = String(req.headers["x-forwarded-proto"] ?? "").split(",")[0].trim().toLowerCase();
  if (proto === "https") return true;
  if (req.headers["cf-visitor"]) {
    try {
      const parsed = JSON.parse(String(req.headers["cf-visitor"]));
      if (parsed?.scheme === "https") return true;
    } catch {
      // ignore malformed cf-visitor
    }
  }
  // Cloudflare tunnels terminate HTTPS at the edge
  if (cls === "public" && req.headers["cf-connecting-ip"]) return true;
  return false;
}

function createRateLimiter(cfg = {}) {
  const c = { ...DEFAULT_RATE_LIMIT, ...cfg };
  const failCounts = new Map();
  const ipLocks = new Map();
  const globalState = { count: 0, windowStart: 0, lockedUntil: 0 };

  function pruneStale(now) {
    if (failCounts.size > 512) {
      for (const [k, v] of failCounts) {
        if (now - v.windowStart > c.windowMs) failCounts.delete(k);
      }
    }
    if (ipLocks.size > 512) {
      for (const [k, until] of ipLocks) {
        if (until <= now) ipLocks.delete(k);
      }
    }
  }

  return {
    status(ip) {
      const now = Date.now();
      if (globalState.lockedUntil > now) {
        return {
          locked: true,
          scope: "global",
          retryAfter: Math.max(1, Math.ceil((globalState.lockedUntil - now) / 1000)),
        };
      }
      const until = ipLocks.get(ip) ?? 0;
      if (until > now) {
        return {
          locked: true,
          scope: "ip",
          retryAfter: Math.max(1, Math.ceil((until - now) / 1000)),
        };
      }
      return { locked: false, scope: null, retryAfter: 0 };
    },
    recordFailure(ip) {
      const now = Date.now();
      pruneStale(now);
      let rec = failCounts.get(ip);
      if (!rec || now - rec.windowStart > c.windowMs) {
        rec = { count: 0, windowStart: now };
      }
      rec.count += 1;
      failCounts.set(ip, rec);

      if (now - globalState.windowStart > c.windowMs) {
        globalState.count = 0;
        globalState.windowStart = now;
      }
      globalState.count += 1;

      if (rec.count >= c.maxFailures) {
        ipLocks.set(ip, now + c.lockMs);
      }
      if (globalState.count >= c.globalMaxFailures) {
        globalState.lockedUntil = now + c.globalLockMs;
      }
    },
    clear(ip) {
      failCounts.delete(ip);
      ipLocks.delete(ip);
    },
  };
}

function isCompressibleContentType(ct) {
  const lower = String(ct ?? "").toLowerCase();
  if (!lower || lower.includes("text/event-stream")) return false;
  return (
    lower.startsWith("text/") ||
    lower.includes("application/javascript") ||
    lower.includes("application/json") ||
    lower.includes("application/xml") ||
    lower.includes("image/svg+xml")
  );
}

function pickEncoding(acceptEncoding) {
  const raw = String(acceptEncoding ?? "").toLowerCase();
  if (!raw) return null;
  if (/\bbr\b/.test(raw) && typeof zlib.createBrotliCompress === "function") return "br";
  if (/\bgzip\b/.test(raw)) return "gzip";
  return null;
}

function escapeHtml(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function renderPinLoginHtml({ scope = "public", error = "", retryAfter = 0 } = {}) {
  const scopeLabelZh = scope === "lan" ? "局域网访问密码" : "公网访问密码";
  const scopeLabelEn = scope === "lan" ? "LAN Access PIN" : "Public Access PIN";
  const errBlock = error
    ? `<div class="err" id="errBox">${escapeHtml(error)}</div>`
    : `<div class="err hidden" id="errBox"></div>`;

  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover" />
<meta name="robots" content="noindex,nofollow" />
<title>PI Pocket — ${scopeLabelZh}</title>
<style>
  :root {
    color-scheme: light dark;
    --bg: #f5f6f8;
    --card: #ffffff;
    --fg: #111827;
    --muted: #6b7280;
    --border: rgba(17,24,39,0.12);
    --accent: #2563eb;
    --accent-hover: #1d4ed8;
    --err-bg: rgba(239,68,68,0.10);
    --err-fg: #dc2626;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #121417;
      --card: #1b1f26;
      --fg: #f3f4f6;
      --muted: #9ca3af;
      --border: rgba(255,255,255,0.12);
      --accent: #3b82f6;
      --accent-hover: #2563eb;
      --err-bg: rgba(239,68,68,0.16);
      --err-fg: #fca5a5;
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    min-height: 100dvh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 20px;
    background: var(--bg);
    color: var(--fg);
    font: 15px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
  }
  .card {
    width: 100%;
    max-width: 390px;
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 18px;
    padding: 26px 22px;
    box-shadow: 0 14px 40px rgba(0,0,0,0.10);
  }
  .badge {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 12px;
    font-weight: 600;
    color: var(--accent);
    background: color-mix(in srgb, var(--accent) 12%, transparent);
    padding: 4px 10px;
    border-radius: 999px;
    margin-bottom: 12px;
  }
  h1 { margin: 0 0 6px; font-size: 20px; font-weight: 650; letter-spacing: -0.02em; }
  .sub { margin: 0 0 18px; font-size: 13px; color: var(--muted); }
  .field { position: relative; margin-bottom: 12px; }
  input[type="password"], input[type="text"] {
    width: 100%;
    height: 48px;
    border-radius: 12px;
    border: 1px solid var(--border);
    background: transparent;
    color: var(--fg);
    padding: 0 46px 0 14px;
    font-size: 16px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    letter-spacing: 0.06em;
    outline: none;
  }
  input:focus { border-color: var(--accent); box-shadow: 0 0 0 3px color-mix(in srgb, var(--accent) 22%, transparent); }
  .eye {
    position: absolute;
    right: 6px;
    top: 50%;
    transform: translateY(-50%);
    width: 36px;
    height: 36px;
    border: none;
    background: transparent;
    color: var(--muted);
    cursor: pointer;
    border-radius: 8px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
  }
  .eye:hover { color: var(--fg); }
  button.submit {
    width: 100%;
    height: 46px;
    border: none;
    border-radius: 12px;
    background: var(--accent);
    color: #fff;
    font: inherit;
    font-weight: 600;
    cursor: pointer;
  }
  button.submit:hover { background: var(--accent-hover); }
  button.submit:disabled { opacity: 0.55; cursor: not-allowed; }
  .err {
    margin: 0 0 12px;
    padding: 10px 12px;
    border-radius: 10px;
    background: var(--err-bg);
    color: var(--err-fg);
    font-size: 13px;
  }
  .hidden { display: none; }
  .hint { margin: 14px 0 0; font-size: 12px; color: var(--muted); }
</style>
</head>
<body>
<div class="card">
  <div class="badge">PI Pocket · ${scopeLabelZh}</div>
  <h1>请输入访问密码</h1>
  <p class="sub">${scopeLabelEn} — 请查看电脑上 PI-Desktop 的 PI Pocket 控制面板获取密码。</p>
  ${errBlock}
  <form id="pinForm" method="POST" action="/__pi_pocket__/auth">
    <div class="field">
      <input id="pinInput" name="pin" type="password" inputmode="text" autocomplete="current-password" placeholder="输入访问密码 / Enter PIN" required autofocus />
      <button type="button" class="eye" id="toggleEye" aria-label="显示或隐藏密码" title="显示/隐藏">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z"/>
          <circle cx="12" cy="12" r="3"/>
          <line id="eyeSlash" x1="3" y1="3" x2="21" y2="21"/>
        </svg>
      </button>
    </div>
    <button type="submit" class="submit" id="submitBtn" ${retryAfter > 0 ? "disabled" : ""}>进入 PI-Desktop / Unlock</button>
  </form>
  <p class="hint">解锁后若首次连接此设备，系统将继续引导完成 6 位设备配对码校验（扫码携带的配对码会自动保留）。</p>
</div>
<script>
(function () {
  var form = document.getElementById("pinForm");
  var input = document.getElementById("pinInput");
  var btn = document.getElementById("submitBtn");
  var errBox = document.getElementById("errBox");
  var eye = document.getElementById("toggleEye");
  var slash = document.getElementById("eyeSlash");

  eye.addEventListener("pointerdown", function (e) { e.preventDefault(); });
  eye.addEventListener("click", function () {
    var show = input.type === "password";
    input.type = show ? "text" : "password";
    slash.style.display = show ? "none" : "";
    input.focus();
  });

  function showErr(msg) {
    errBox.textContent = msg;
    errBox.classList.remove("hidden");
  }

  form.addEventListener("submit", function (e) {
    e.preventDefault();
    var pin = input.value.trim();
    if (!pin) return;
    btn.disabled = true;
    errBox.classList.add("hidden");
    fetch("/__pi_pocket__/auth", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Accept": "application/json" },
      credentials: "same-origin",
      body: JSON.stringify({ pin: pin })
    }).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (data) {
        return { status: res.status, data: data };
      });
    }).then(function (r) {
      if (r.status >= 200 && r.status < 300 && r.data && r.data.ok) {
        // Preserve location.hash (e.g. #pair=123456) for seamless native device pairing
        var target = window.location.pathname + window.location.search + window.location.hash;
        window.location.replace(target || "/");
        return;
      }
      btn.disabled = false;
      if (r.status === 429) {
        var sec = (r.data && r.data.retryAfter) || 60;
        showErr("尝试次数过多，请 " + sec + " 秒后重试 | Too many attempts, retry in " + sec + "s.");
      } else {
        showErr((r.data && r.data.error) || "密码不正确，请重试 | Incorrect PIN.");
      }
      input.select();
      input.focus();
    }).catch(function () {
      btn.disabled = false;
      showErr("网络异常，请重试 | Network error, please retry.");
    });
  });
})();
</script>
</body>
</html>`;
}

function renderInfoHtml({ title, subtitle, detail, statusCode = 503 }) {
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>${escapeHtml(title)}</title>
<style>
  :root { color-scheme: light dark; }
  body {
    margin: 0; min-height: 100dvh; display: flex; align-items: center; justify-content: center;
    padding: 20px; font: 15px/1.6 -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", sans-serif;
    background: #121417; color: #f3f4f6;
  }
  @media (prefers-color-scheme: light) { body { background: #f5f6f8; color: #111827; } }
  .box {
    max-width: 460px; width: 100%; padding: 24px; border-radius: 16px;
    border: 1px solid rgba(128,128,128,0.22); background: rgba(128,128,128,0.06);
  }
  h1 { margin: 0 0 8px; font-size: 19px; }
  p { margin: 0 0 10px; opacity: 0.85; font-size: 14px; }
  code { font-family: ui-monospace, Consolas, monospace; font-size: 12px; opacity: 0.8; }
</style>
</head>
<body>
<div class="box">
  <h1>${escapeHtml(title)} (${statusCode})</h1>
  <p>${escapeHtml(subtitle)}</p>
  ${detail ? `<p><code>${escapeHtml(detail)}</code></p>` : ""}
</div>
</body>
</html>`;
}

function readSmallBody(req, maxBytes = 8192) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error("BODY_TOO_LARGE"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function isApiOrEventRequest(req) {
  const url = String(req.url ?? "/");
  if (url.startsWith("/v1/")) return true;
  const accept = String(req.headers.accept ?? "").toLowerCase();
  if (accept.includes("text/event-stream")) return true;
  if (accept.includes("application/json") && !accept.includes("text/html")) return true;
  return false;
}

function createPocketProxy({
  port = 37181,
  host = "0.0.0.0",
  getUpstream,
  lanAccessEnabled = () => true,
  compressionEnabled = () => true,
  auth = null,
  rateLimit = {},
  desktopTurnDispatcher = null,
} = {}) {
  if (typeof getUpstream !== "function") {
    throw new Error("createPocketProxy requires getUpstream()");
  }

  const limiter = createRateLimiter(rateLimit);
  const clientSockets = new Set();
  const activeUpstreamReqs = new Set();

  function resolveAuthRequirement(cls) {
    if (!auth || cls === "loopback") return { required: false, scope: cls, pin: "" };
    if (cls === "public") {
      const pin = String(auth.getPublicPin?.() ?? "");
      return { required: Boolean(pin), scope: "public", pin };
    }
    if (cls === "lan") {
      const enabled = Boolean(auth.isLanPinEnabled?.());
      const pin = String(auth.getLanPin?.() ?? "");
      return { required: enabled && Boolean(pin), scope: "lan", pin };
    }
    return { required: false, scope: cls, pin: "" };
  }

  function hasValidAuthCookie(req, reqInfo) {
    if (!reqInfo.required) return true;
    const cookies = parseCookies(req.headers.cookie);
    const actual = cookies[POCKET_COOKIE];
    if (!actual) return false;
    const expected = computeAuthCookie(reqInfo.scope, reqInfo.pin, auth?.getSessionKey?.());
    return timingSafeStrEqual(actual, expected);
  }

  async function handleBuiltInAuth(req, res, cls) {
    const reqInfo = resolveAuthRequirement(cls);
    const ip = clientIpFromReq(req);

    if (req.method === "POST" && req.url === "/__pi_pocket__/logout") {
      const secureFlag = isRequestHttps(req, cls) ? "; Secure" : "";
      res.writeHead(200, {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "Set-Cookie": `${POCKET_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secureFlag}`,
      });
      res.end(JSON.stringify({ ok: true }));
      return;
    }

    if (req.method !== "POST") {
      res.writeHead(405, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ ok: false, error: "Method Not Allowed" }));
      return;
    }

    const lock = limiter.status(ip);
    if (lock.locked) {
      res.writeHead(429, {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "Retry-After": String(lock.retryAfter),
      });
      res.end(
        JSON.stringify({
          ok: false,
          error: `尝试次数过多，请 ${lock.retryAfter} 秒后重试 | Too many attempts, retry in ${lock.retryAfter}s`,
          retryAfter: lock.retryAfter,
        })
      );
      return;
    }

    let rawBody = "";
    try {
      rawBody = await readSmallBody(req, 4096);
    } catch {
      res.writeHead(413, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ ok: false, error: "Payload too large" }));
      return;
    }

    const ct = String(req.headers["content-type"] ?? "").toLowerCase();
    let submittedPin = "";
    if (ct.includes("application/json")) {
      try {
        const parsed = JSON.parse(rawBody || "{}");
        submittedPin = String(parsed?.pin ?? "").trim();
      } catch {
        submittedPin = "";
      }
    } else {
      const params = new URLSearchParams(rawBody);
      submittedPin = String(params.get("pin") ?? "").trim();
    }

    if (!reqInfo.required) {
      res.writeHead(200, {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
      });
      res.end(JSON.stringify({ ok: true }));
      return;
    }

    if (!timingSafeStrEqual(submittedPin, reqInfo.pin)) {
      limiter.recordFailure(ip);
      const after = limiter.status(ip);
      if (after.locked) {
        res.writeHead(429, {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
          "Retry-After": String(after.retryAfter),
        });
        res.end(
          JSON.stringify({
            ok: false,
            error: `密码错误次数过多，已锁定 ${after.retryAfter} 秒 | Locked for ${after.retryAfter}s`,
            retryAfter: after.retryAfter,
          })
        );
        return;
      }
      if (ct.includes("application/x-www-form-urlencoded")) {
        res.writeHead(401, {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
        });
        res.end(
          renderPinLoginHtml({
            scope: reqInfo.scope,
            error: "密码不正确，请重试 | Incorrect PIN",
          })
        );
        return;
      }
      res.writeHead(401, {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
      });
      res.end(JSON.stringify({ ok: false, error: "密码不正确，请重试 | Incorrect PIN" }));
      return;
    }

    limiter.clear(ip);
    const token = computeAuthCookie(reqInfo.scope, reqInfo.pin, auth?.getSessionKey?.());
    const secureFlag = isRequestHttps(req, cls) ? "; Secure" : "";
    const cookie = `${POCKET_COOKIE}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${COOKIE_MAX_AGE}${secureFlag}`;

    if (ct.includes("application/x-www-form-urlencoded")) {
      res.writeHead(303, {
        Location: "/",
        "Cache-Control": "no-store",
        "Set-Cookie": cookie,
      });
      res.end();
      return;
    }

    res.writeHead(200, {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "Set-Cookie": cookie,
    });
    res.end(JSON.stringify({ ok: true }));
  }

  function verifyExternalOrigin(req) {
    const originHeader = req.headers.origin;
    if (!originHeader) return true;
    const reqHost = String(req.headers.host ?? "").trim().toLowerCase();
    if (!reqHost) return false;
    try {
      const parsed = new URL(String(originHeader));
      return parsed.host.toLowerCase() === reqHost;
    } catch {
      return false;
    }
  }

  function upgradeSetCookieForHttps(setCookieHeader, https) {
    if (!https || !setCookieHeader) return setCookieHeader;
    const list = Array.isArray(setCookieHeader) ? setCookieHeader : [setCookieHeader];
    return list.map((cookie) => {
      if (/;\s*secure\b/i.test(cookie)) return cookie;
      return `${cookie}; Secure`;
    });
  }

  const server = http.createServer((req, res) => {
    const urlPath = String(req.url ?? "/");

    if (urlPath === "/__pi_pocket__/health") {
      res.writeHead(200, {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
      });
      res.end(JSON.stringify({ ok: true, service: "pi-pocket" }));
      return;
    }

    const cls = effectiveHostClass(req.headers.host, req.socket?.remoteAddress);

    // 1. Master LAN access switch
    if (cls === "lan" && !lanAccessEnabled()) {
      if (isApiOrEventRequest(req)) {
        res.writeHead(403, {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
        });
        res.end(JSON.stringify({ error: "LAN_ACCESS_DISABLED" }));
      } else {
        res.writeHead(403, {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
        });
        res.end(
          renderInfoHtml({
            statusCode: 403,
            title: "局域网访问已关闭 / LAN Access Disabled",
            subtitle: "请在电脑上的 PI Pocket 控制面板重新开启局域网访问。",
          })
        );
      }
      return;
    }

    // 2. Built-in PIN auth routes
    if (urlPath === "/__pi_pocket__/auth" || urlPath === "/__pi_pocket__/logout") {
      handleBuiltInAuth(req, res, cls).catch(() => {
        if (!res.headersSent) {
          res.writeHead(500, { "Content-Type": "application/json; charset=utf-8" });
          res.end(JSON.stringify({ ok: false, error: "Internal error" }));
        }
      });
      return;
    }

    // 3. Outer PIN gatekeeper
    const reqInfo = resolveAuthRequirement(cls);
    if (reqInfo.required && !hasValidAuthCookie(req, reqInfo)) {
      if (isApiOrEventRequest(req)) {
        res.writeHead(401, {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
        });
        res.end(JSON.stringify({ error: "POCKET_AUTH_REQUIRED" }));
      } else {
        const ip = clientIpFromReq(req);
        const lock = limiter.status(ip);
        res.writeHead(lock.locked ? 429 : 401, {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
          ...(lock.locked ? { "Retry-After": String(lock.retryAfter) } : {}),
        });
        res.end(
          renderPinLoginHtml({
            scope: reqInfo.scope,
            retryAfter: lock.retryAfter,
            error: lock.locked
              ? `尝试次数过多，请 ${lock.retryAfter} 秒后重试 | Too many attempts, retry in ${lock.retryAfter}s`
              : "",
          })
        );
      }
      return;
    }

    // 4. Reject cross-origin requests at outer boundary before rewriting Origin
    if (!verifyExternalOrigin(req)) {
      res.writeHead(403, {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
      });
      res.end(JSON.stringify({ error: "FORBIDDEN_ORIGIN" }));
      return;
    }

    // 5. Resolve live upstream (PI-Desktop native LAN WebUI)
    const upstream = getUpstream();
    if (!upstream || !upstream.enabled || !upstream.host || !upstream.port) {
      if (isApiOrEventRequest(req)) {
        res.writeHead(503, {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
        });
        res.end(
          JSON.stringify({
            error: "UPSTREAM_UNAVAILABLE",
            message: upstream?.error || "PI-Desktop LAN WebUI is not enabled",
          })
        );
      } else {
        res.writeHead(503, {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
        });
        res.end(
          renderInfoHtml({
            statusCode: 503,
            title: "PI-Desktop 局域网 WebUI 未开启",
            subtitle:
              "请先在电脑上的 PI-Desktop「设置 → 系统 → 局域网 WebUI」中开启服务，然后刷新此页面。",
            detail: upstream?.error || "",
          })
        );
      }
      return;
    }
    function forwardToUpstream() {
    const upstreamAuthority = `${upstream.host}:${upstream.port}`;
    const upstreamOrigin = `http://${upstreamAuthority}`;
    const httpsInbound = isRequestHttps(req, cls);
    const clientAcceptEncoding = req.headers["accept-encoding"];

    // 6. Build rewritten upstream headers
    const forwardHeaders = {};
    for (const [key, value] of Object.entries(req.headers)) {
      const lower = key.toLowerCase();
      if (HOP_BY_HOP_HEADERS.has(lower)) continue;
      if (lower === "accept-encoding") continue; // proxy handles compression cleanly
      if (lower === "cookie") {
        const cleaned = stripCookieName(value, POCKET_COOKIE);
        if (cleaned) forwardHeaders.cookie = cleaned;
        continue;
      }
      if (lower === "host" || lower === "origin" || lower === "referer") continue;
      forwardHeaders[lower] = value;
    }

    forwardHeaders.host = upstreamAuthority;
    if (req.headers.origin) {
      forwardHeaders.origin = upstreamOrigin;
    }
    if (req.headers.referer) {
      try {
        const ref = new URL(String(req.headers.referer));
        forwardHeaders.referer = `${upstreamOrigin}${ref.pathname}${ref.search}`;
      } catch {
        forwardHeaders.referer = `${upstreamOrigin}/`;
      }
    }
    // Request uncompressed from loopback/LAN upstream so proxy can compress deterministically
    // and never touch SSE streams.
    forwardHeaders["accept-encoding"] = "identity";

    const proxyReq = http.request(
      {
        host: upstream.host,
        port: upstream.port,
        method: req.method,
        path: urlPath,
        headers: forwardHeaders,
        agent: false,
      },
      (proxyRes) => {
        const respHeaders = {};
        for (const [key, value] of Object.entries(proxyRes.headers)) {
          const lower = key.toLowerCase();
          if (HOP_BY_HOP_HEADERS.has(lower)) continue;
          respHeaders[lower] = value;
        }

        if (respHeaders["set-cookie"]) {
          respHeaders["set-cookie"] = upgradeSetCookieForHttps(
            respHeaders["set-cookie"],
            httpsInbound
          );
        }

        const contentType = String(respHeaders["content-type"] ?? "");
        const isSse = contentType.toLowerCase().includes("text/event-stream");

        if (isSse) {
          delete respHeaders["content-length"];
          delete respHeaders["content-encoding"];
          respHeaders["cache-control"] = "no-cache, no-transform";
          respHeaders["x-accel-buffering"] = "no";
          res.socket?.setNoDelay?.(true);
          res.writeHead(proxyRes.statusCode || 200, respHeaders);
          res.flushHeaders?.();
          proxyRes.pipe(res);
          return;
        }

        const alreadyEncoded = Boolean(respHeaders["content-encoding"]);
        const contentLen = Number(respHeaders["content-length"]);
        const bigEnough = !Number.isFinite(contentLen) || contentLen >= COMPRESS_MIN_BYTES;
        const canCompress =
          Boolean(compressionEnabled()) &&
          req.method !== "HEAD" &&
          !alreadyEncoded &&
          bigEnough &&
          isCompressibleContentType(contentType);

        const encoding = canCompress ? pickEncoding(clientAcceptEncoding) : null;
        if (encoding) {
          delete respHeaders["content-length"];
          respHeaders["content-encoding"] = encoding;
          const prevVary = respHeaders.vary ? String(respHeaders.vary) : "";
          respHeaders.vary = prevVary
            ? prevVary.toLowerCase().includes("accept-encoding")
              ? prevVary
              : `${prevVary}, Accept-Encoding`
            : "Accept-Encoding";

          res.writeHead(proxyRes.statusCode || 200, respHeaders);
          const compressor =
            encoding === "br"
              ? zlib.createBrotliCompress({
                  params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 6 },
                })
              : zlib.createGzip({ level: 6 });

          compressor.on("error", () => {
            try {
              res.destroy();
            } catch {
              // ignore
            }
          });
          proxyRes.pipe(compressor).pipe(res);
          return;
        }

        res.writeHead(proxyRes.statusCode || 200, respHeaders);
        proxyRes.pipe(res);
      }
    );

    activeUpstreamReqs.add(proxyReq);
    const cleanupUpstream = () => activeUpstreamReqs.delete(proxyReq);
    proxyReq.on("close", cleanupUpstream);

    proxyReq.on("error", (err) => {
      cleanupUpstream();
      if (res.headersSent) {
        try {
          res.end();
        } catch {
          // ignore
        }
        return;
      }
      if (isApiOrEventRequest(req)) {
        res.writeHead(502, {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
        });
        res.end(
          JSON.stringify({
            error: "UPSTREAM_CONNECT_FAILED",
            message: err?.message || String(err),
          })
        );
      } else {
        res.writeHead(502, {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
        });
        res.end(
          renderInfoHtml({
            statusCode: 502,
            title: "无法连接到 PI-Desktop 局域网 WebUI",
            subtitle:
              "请确认电脑上的 PI-Desktop 正在运行且「设置 → 系统 → 局域网 WebUI」处于开启状态。",
            detail: `${upstreamAuthority} (${err?.code || err?.message || err})`,
          })
        );
      }
    });

    // Critical for SSE: when the phone disconnects or switches network, immediately
    // destroy the upstream request so PI-Desktop releases its SSE stream handle.
    const abortUpstream = () => {
      if (!proxyReq.destroyed) {
        try {
          proxyReq.destroy();
        } catch {
          // ignore
        }
      }
    };
    res.on("close", () => {
      if (!res.writableEnded) abortUpstream();
    });
    req.on("aborted", abortUpstream);

    req.pipe(proxyReq);
    }

    // 5.5 Optional desktop turn dispatch interception (only after PIN auth, origin check & live upstream)
    if (desktopTurnDispatcher && typeof desktopTurnDispatcher.handleRequest === "function") {
      Promise.resolve()
        .then(() => desktopTurnDispatcher.handleRequest(req, res, upstream))
        .then((handled) => {
          if (handled === true) return;
          if (!res.headersSent && !res.writableEnded && !res.destroyed && !req.destroyed && !req.aborted) {
            forwardToUpstream();
          }
        })
        .catch(() => {
          if (!res.headersSent && !res.writableEnded && !res.destroyed) {
            res.writeHead(500, {
              "Content-Type": "application/json; charset=utf-8",
              "Cache-Control": "no-store",
            });
            res.end(JSON.stringify({ code: "FAILED" }));
          }
        });
      return;
    }

    forwardToUpstream();
  });

  server.requestTimeout = 0; // Do not kill long-lived SSE streams
  server.keepAliveTimeout = 65_000;

  server.on("connection", (sock) => {
    clientSockets.add(sock);
    sock.on("close", () => clientSockets.delete(sock));
    sock.on("error", () => {});
  });

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => {
      const address = server.address();
      const actualPort = typeof address === "object" && address ? address.port : port;
      resolve({
        server,
        port: actualPort,
        close: () =>
          new Promise((done) => {
            for (const req of activeUpstreamReqs) {
              try {
                req.destroy();
              } catch {
                // ignore
              }
            }
            activeUpstreamReqs.clear();
            for (const s of clientSockets) {
              try {
                s.destroy();
              } catch {
                // ignore
              }
            }
            clientSockets.clear();
            server.close(() => done());
          }),
      });
    });
  });
}

module.exports = {
  POCKET_COOKIE,
  DEFAULT_RATE_LIMIT,
  computeAuthCookie,
  createRateLimiter,
  createPocketProxy,
  renderPinLoginHtml,
};
