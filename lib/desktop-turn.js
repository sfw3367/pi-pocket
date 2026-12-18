"use strict";

/**
 * Desktop turn dispatch interceptor for PI Pocket.
 *
 * When enabled (and PI-Desktop grants `desktop-control`), intercepts mobile turn
 * submission (`POST /v1/sessions/:id/turns`), local queue cancellation
 * (`POST /v1/turns/pocket-q-*:cancel`), and session queue merging
 * (`GET /v1/sessions/:id` when local queue is non-empty) so mobile turns execute
 * through PI-Desktop's native `agent/prompt` without forcing `permissionMode: "read-only"`,
 * inheriting desktop permission settings while preserving 100% of PI-Desktop LAN WebUI
 * authentication, CSRF, device chat-access, and read-only/archived session checks.
 */

const crypto = require("node:crypto");
const fsp = require("node:fs/promises");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");

const POCKET_COOKIE = "pi_pocket_auth";
const JSON_MAX_BODY_BYTES = 300 * 1024;
const CANCEL_MAX_BODY_BYTES = 32 * 1024;
const TEXT_MAX_UTF8_BYTES = 256 * 1024;
const MULTIPART_MAX_BODY_BYTES = 20 * 1024 * 1024 + 512 * 1024;
const MAX_ATTACHMENT_COUNT = 5;
const MAX_SINGLE_ATTACHMENT_BYTES = 10 * 1024 * 1024;
const MAX_TOTAL_ATTACHMENT_BYTES = 20 * 1024 * 1024;
const MAX_CONCURRENT_UPLOADS = 2;
const MAX_IDEMPOTENCY_ENTRIES = 200;
const UPSTREAM_TIMEOUT_MS = 5000;
const UPSTREAM_MAX_RESP_BYTES = 16 * 1024 * 1024;
const DEFAULT_JSON_BODY_TIMEOUT_MS = 15_000;
const DEFAULT_MULTIPART_BODY_TIMEOUT_MS = 60_000;

const JSON_IDEM_KEY_RE = /^[A-Za-z0-9_-]{8,80}$/;
const MULTIPART_UUIDV4_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const UNSAFE_FILENAME_RE = /[\/\\:\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/;
const UNSAFE_SESSION_ID_RE = /[\/\\:\x00-\x1f\x7f]/;
const WINDOWS_RESERVED_RE = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])$/i;
const SAFE_EXT_RE = /^\.[A-Za-z0-9]{1,16}$/;

const HEADER_SEP_CRLF = Buffer.from("\r\n\r\n", "latin1");
const HEADER_SEP_LF = Buffer.from("\n\n", "latin1");

const KNOWN_DESKTOP_ERROR_CODES = [
  "AGENT_BUSY",
  "MODEL_NOT_CONFIGURED",
  "NOT_FOUND",
  "PERMISSION_DENIED",
  "FORBIDDEN",
  "INVALID_ARGUMENT",
  "INVALID_PARAMS",
  "IDEMPOTENCY_CONFLICT",
  "CONFLICT",
  "HOST_UNAVAILABLE",
  "AGENT_UNAVAILABLE",
  "NATIVE_PI_UNSUPPORTED",
  "UNSUPPORTED",
];
const KNOWN_ERROR_CODE_RE = new RegExp(`\\b(${KNOWN_DESKTOP_ERROR_CODES.join("|")})\\b`);
const GENERIC_ERROR_CODES = new Set(["", "UNKNOWN", "PLUGIN_API_FAILED", "ERROR", "ERR_GENERIC"]);

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "trailers",
  "transfer-encoding",
  "upgrade",
]);

const MERGE_STRIP_RESPONSE_HEADERS = new Set([
  ...HOP_BY_HOP_HEADERS,
  "content-length",
  "content-encoding",
  "etag",
  "last-modified",
]);

const EXT_MIME_MAP = {
  ".txt": "text/plain",
  ".md": "text/markdown",
  ".json": "application/json",
  ".csv": "text/csv",
  ".pdf": "application/pdf",
  ".html": "text/html",
  ".htm": "text/html",
  ".xml": "application/xml",
  ".yaml": "application/yaml",
  ".yml": "application/yaml",
  ".zip": "application/zip",
  ".svg": "image/svg+xml",
  ".js": "text/javascript",
  ".ts": "text/plain",
  ".py": "text/plain",
  ".log": "text/plain",
};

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

function sha256Hex(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

function clipText(text, maxChars) {
  const s = String(text ?? "");
  if (s.length <= maxChars) return s;
  return s.slice(0, maxChars);
}

function isValidSessionId(sessionId) {
  if (typeof sessionId !== "string" || !sessionId) return false;
  if (sessionId === "." || sessionId === "..") return false;
  if (Buffer.byteLength(sessionId, "utf8") > 128) return false;
  if (UNSAFE_SESSION_ID_RE.test(sessionId)) return false;
  return true;
}

function unwrapDesktopResult(res) {
  if (res && typeof res === "object" && res.ok === false) {
    const code =
      res.error?.errorCode ??
      res.error?.code ??
      res.errorCode ??
      res.code ??
      "FAILED";
    const msg =
      res.error?.message ??
      res.message ??
      "Desktop invocation failed";
    throw Object.assign(new Error(String(msg)), { code: String(code) });
  }
  if (
    res &&
    typeof res === "object" &&
    ("result" in res || "data" in res) &&
    ("ok" in res || "operation" in res)
  ) {
    return res.result !== undefined ? res.result : res.data;
  }
  return res;
}

function isAgentStatusRunning(rawStatus, sessionId) {
  const obj = unwrapDesktopResult(rawStatus);
  if (obj && typeof obj === "object" && typeof obj.status === "object" && obj.status !== null) {
    return (
      Boolean(obj.status.isRunning) &&
      (!sessionId || !obj.status.sessionId || obj.status.sessionId === sessionId)
    );
  }
  if (obj && typeof obj === "object" && typeof obj.isRunning === "boolean") {
    return obj.isRunning && (!sessionId || !obj.sessionId || obj.sessionId === sessionId);
  }
  return false;
}

function extractErrorCode(err) {
  if (!err) return "";
  const candidates = [
    err.data?.errorCode,
    err.data?.code,
    err.errorCode,
    err.code,
    err.error?.errorCode,
    err.error?.code,
    err.cause?.errorCode,
    err.cause?.code,
  ];
  let fallbackCode = "";
  for (const cand of candidates) {
    if (cand === undefined || cand === null) continue;
    const norm = String(cand).trim().toUpperCase();
    if (!norm) continue;
    if (!GENERIC_ERROR_CODES.has(norm)) return norm;
    if (!fallbackCode) fallbackCode = norm;
  }
  const msg = String(err.message ?? "");
  if (msg) {
    const match = msg.match(KNOWN_ERROR_CODE_RE);
    if (match) return match[1];
  }
  return fallbackCode;
}

function mapDesktopErrorToLanError(err) {
  const code = extractErrorCode(err);
  switch (code) {
    case "AGENT_BUSY":
      return { status: 409, code: "BUSY" };
    case "MODEL_NOT_CONFIGURED":
      return { status: 409, code: "MODEL_NOT_CONFIGURED" };
    case "NOT_FOUND":
      return { status: 404, code: "NOT_FOUND" };
    case "PERMISSION_DENIED":
    case "FORBIDDEN":
      return { status: 403, code: "FORBIDDEN" };
    case "INVALID_ARGUMENT":
    case "INVALID_PARAMS":
      return { status: 400, code: "INVALID_ARGUMENT" };
    case "IDEMPOTENCY_CONFLICT":
    case "CONFLICT":
      return { status: 409, code: "CONFLICT" };
    case "HOST_UNAVAILABLE":
    case "AGENT_UNAVAILABLE":
      return { status: 503, code: "DESKTOP_UNAVAILABLE" };
    default:
      return { status: 500, code: "FAILED" };
  }
}

function validateAttachmentFilename(name) {
  if (typeof name !== "string" || !name) return false;
  if (name === "." || name === "..") return false;
  if (Buffer.byteLength(name, "utf8") > 255) return false;
  if (UNSAFE_FILENAME_RE.test(name)) return false;
  return true;
}

function probeImageMagic(buf) {
  if (!buf || typeof buf.length !== "number") return null;
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    b.length >= 8 &&
    b[0] === 0x89 &&
    b[1] === 0x50 &&
    b[2] === 0x4e &&
    b[3] === 0x47 &&
    b[4] === 0x0d &&
    b[5] === 0x0a &&
    b[6] === 0x1a &&
    b[7] === 0x0a
  ) {
    return { kind: "image", ext: ".png", mimeType: "image/png" };
  }
  // JPEG: FF D8 FF
  if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) {
    return { kind: "image", ext: ".jpg", mimeType: "image/jpeg" };
  }
  // GIF: GIF87a / GIF89a
  if (b.length >= 6) {
    const head6 = b.subarray(0, 6).toString("ascii");
    if (head6 === "GIF87a" || head6 === "GIF89a") {
      return { kind: "image", ext: ".gif", mimeType: "image/gif" };
    }
  }
  // WebP: RIFF....WEBP
  if (
    b.length >= 12 &&
    b.subarray(0, 4).toString("ascii") === "RIFF" &&
    b.subarray(8, 12).toString("ascii") === "WEBP"
  ) {
    return { kind: "image", ext: ".webp", mimeType: "image/webp" };
  }
  return null;
}

function sanitizeAttachmentFilename(name) {
  const raw = String(name ?? "");
  // Strip any accidental path segments before sanitizing
  const baseOnly = raw.split(/[\/\\]/).pop() || "";
  const cleaned = baseOnly.replace(/[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/g, "");

  const rawExt = path.extname(cleaned);
  const safeExt = SAFE_EXT_RE.test(rawExt) ? rawExt.toLowerCase() : "";
  const rawBase = safeExt ? cleaned.slice(0, cleaned.length - rawExt.length) : cleaned;

  let safeBase = rawBase
    .replace(/[^A-Za-z0-9._-]+/g, "_")
    .replace(/\.{2,}/g, ".")
    .replace(/_+/g, "_")
    .replace(/^[._-]+|[._-]+$/g, "")
    .slice(0, 64);

  if (!safeBase || WINDOWS_RESERVED_RE.test(safeBase)) {
    safeBase = "file";
  }

  return `${safeBase}${safeExt}`;
}

function inferFileMimeType(filename, partContentType) {
  const ct = String(partContentType ?? "")
    .split(";")[0]
    .trim()
    .toLowerCase();
  if (ct && /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/.test(ct) && ct !== "application/octet-stream") {
    return ct;
  }
  const ext = path.extname(String(filename ?? "")).toLowerCase();
  return EXT_MIME_MAP[ext] || "application/octet-stream";
}

function extractMultipartBoundary(contentTypeHeader) {
  const ct = String(contentTypeHeader ?? "");
  if (!/^multipart\/form-data(?:\s*;|$)/i.test(ct)) return null;
  const m = ct.match(/(?:^|;)\s*boundary=(?:"([^"]+)"|([^\s;]+))/i);
  if (!m) return null;
  const boundary = (m[1] ?? m[2] ?? "").trim();
  if (!boundary || boundary.length > 200 || /[\r\n]/.test(boundary)) return null;
  return boundary;
}

function parseContentDisposition(headerValue) {
  const raw = String(headerValue ?? "").trim();
  if (!/^form-data(?:\s*;|$)/i.test(raw)) return null;

  let name = null;
  let filename = null;
  let filenameStar = null;

  // Match parameters: key="quoted" | key=token
  const paramRe = /;\s*([A-Za-z0-9!#$%&'*+.^_`|~-]+)\s*=\s*(?:"((?:\\.|[^"\\])*)"|([^;\r\n]*))/g;
  let m;
  while ((m = paramRe.exec(raw)) !== null) {
    const key = m[1].toLowerCase();
    const isQuoted = m[2] !== undefined;
    const val = isQuoted ? m[2].replace(/\\(.)/g, "$1") : String(m[3] ?? "").trim();
    if (key === "name") {
      name = val;
    } else if (key === "filename") {
      filename = val;
    } else if (key === "filename*") {
      // RFC 5987: charset'lang'percent-encoded
      const starMatch = val.match(/^([^']*)'[^']*'(.*)$/);
      if (starMatch) {
        try {
          filenameStar = decodeURIComponent(starMatch[2]);
        } catch {
          filenameStar = null;
        }
      }
    }
  }

  if (name === null) return null;
  return {
    name,
    filename: filenameStar !== null ? filenameStar : filename,
  };
}

/**
 * Locate the next valid RFC 2046 / RFC 7578 boundary delimiter line.
 * Guards against boundary-prefix collisions inside part payloads (e.g. "\r\n--boundaryfoo")
 * and allows optional RFC 2046 trailing linear whitespace `[ \t]*` before CRLF/LF.
 */
function findDelimiter(buf, dashBoundary, startIdx, requireLeadingNewline) {
  let searchPos = startIdx;
  while (searchPos <= buf.length - dashBoundary.length) {
    const found = buf.indexOf(dashBoundary, searchPos);
    if (found === -1) return null;

    let bodyEnd = found;
    if (requireLeadingNewline || found > startIdx) {
      if (found >= startIdx + 2 && buf[found - 2] === 0x0d && buf[found - 1] === 0x0a) {
        bodyEnd = found - 2;
      } else if (found >= startIdx + 1 && buf[found - 1] === 0x0a) {
        bodyEnd = found - 1;
      } else {
        searchPos = found + 1;
        continue;
      }
    }

    const after = found + dashBoundary.length;

    // Closing boundary: "--" followed by optional [ \t]* and EOF / CRLF / LF
    if (after + 2 <= buf.length && buf[after] === 0x2d && buf[after + 1] === 0x2d) {
      let cur = after + 2;
      while (cur < buf.length && (buf[cur] === 0x20 || buf[cur] === 0x09)) cur += 1;
      if (
        cur === buf.length ||
        (cur + 1 < buf.length && buf[cur] === 0x0d && buf[cur + 1] === 0x0a) ||
        buf[cur] === 0x0a
      ) {
        return { bodyEnd, nextPos: cur, isClosing: true };
      }
      searchPos = found + 1;
      continue;
    }

    // Non-closing boundary: optional [ \t]* followed by CRLF or LF
    let cur = after;
    while (cur < buf.length && (buf[cur] === 0x20 || buf[cur] === 0x09)) cur += 1;
    if (cur + 1 < buf.length && buf[cur] === 0x0d && buf[cur + 1] === 0x0a) {
      return { bodyEnd, nextPos: cur + 2, isClosing: false };
    }
    if (cur < buf.length && buf[cur] === 0x0a) {
      return { bodyEnd, nextPos: cur + 1, isClosing: false };
    }

    // Boundary-prefix collision inside payload data — skip and keep scanning
    searchPos = found + 1;
  }
  return null;
}

function parseMultipartFormData(bodyBuffer, contentTypeHeader) {
  const boundary = extractMultipartBoundary(contentTypeHeader);
  if (!boundary) {
    throw Object.assign(new Error("Missing or invalid multipart boundary"), {
      code: "INVALID_ARGUMENT",
    });
  }

  const buf = Buffer.isBuffer(bodyBuffer) ? bodyBuffer : Buffer.from(bodyBuffer ?? "");
  const dashBoundary = Buffer.from(`--${boundary}`, "latin1");

  const first = findDelimiter(buf, dashBoundary, 0, false);
  if (!first) {
    throw Object.assign(new Error("Multipart start boundary not found"), {
      code: "INVALID_ARGUMENT",
    });
  }

  const parts = [];
  let sawClosing = first.isClosing;
  let pos = first.nextPos;

  while (!sawClosing && pos < buf.length) {
    // Locate end of part headers
    const crlfHeaderEnd = buf.indexOf(HEADER_SEP_CRLF, pos);
    const lfHeaderEnd = buf.indexOf(HEADER_SEP_LF, pos);
    let headerEnd = -1;
    let headerSepLen = 0;
    if (crlfHeaderEnd !== -1 && (lfHeaderEnd === -1 || crlfHeaderEnd <= lfHeaderEnd)) {
      headerEnd = crlfHeaderEnd;
      headerSepLen = 4;
    } else if (lfHeaderEnd !== -1) {
      headerEnd = lfHeaderEnd;
      headerSepLen = 2;
    } else {
      throw Object.assign(new Error("Malformed multipart part headers"), {
        code: "INVALID_ARGUMENT",
      });
    }

    const headerText = buf.subarray(pos, headerEnd).toString("utf8");
    const bodyStart = headerEnd + headerSepLen;

    const nextDelim = findDelimiter(buf, dashBoundary, bodyStart, true);
    if (!nextDelim) {
      throw Object.assign(new Error("Truncated multipart payload"), {
        code: "INVALID_ARGUMENT",
      });
    }

    const headers = Object.create(null);
    for (const line of headerText.split(/\r?\n/)) {
      const colon = line.indexOf(":");
      if (colon <= 0) continue;
      const k = line.slice(0, colon).trim().toLowerCase();
      const v = line.slice(colon + 1).trim();
      if (k) headers[k] = v;
    }

    const disp = parseContentDisposition(headers["content-disposition"]);
    if (!disp) {
      throw Object.assign(new Error("Missing or invalid Content-Disposition header"), {
        code: "INVALID_ARGUMENT",
      });
    }

    // Copy slice to a standalone Buffer so large multipart buffers can be GC'd cleanly
    const data = Buffer.from(buf.subarray(bodyStart, nextDelim.bodyEnd));
    parts.push({
      name: disp.name,
      filename: disp.filename,
      contentType: headers["content-type"] || "",
      data,
    });

    if (nextDelim.isClosing) {
      sawClosing = true;
      break;
    }
    pos = nextDelim.nextPos;
  }

  if (!sawClosing) {
    throw Object.assign(new Error("Missing multipart closing boundary"), {
      code: "INVALID_ARGUMENT",
    });
  }

  return parts;
}

function isClientRequestHttps(req) {
  if (req.socket?.encrypted) return true;
  const proto = String(req.headers["x-forwarded-proto"] ?? "")
    .split(",")[0]
    .trim()
    .toLowerCase();
  if (proto === "https") return true;
  if (req.headers["cf-visitor"]) {
    try {
      const parsed = JSON.parse(String(req.headers["cf-visitor"]));
      if (parsed?.scheme === "https") return true;
    } catch {
      // ignore malformed cf-visitor
    }
  }
  return false;
}

function upgradeSetCookieForHttps(setCookieHeader, https) {
  if (!https || !setCookieHeader) return setCookieHeader;
  const list = Array.isArray(setCookieHeader) ? setCookieHeader : [setCookieHeader];
  return list.map((cookie) => {
    if (/;\s*secure\b/i.test(cookie)) return cookie;
    return `${cookie}; Secure`;
  });
}

function collectConnectionHeaderNames(connectionHeader) {
  const names = new Set();
  if (!connectionHeader) return names;
  for (const token of String(connectionHeader).split(",")) {
    const t = token.trim().toLowerCase();
    if (t) names.add(t);
  }
  return names;
}

function sendJson(res, status, payload, extraHeaders = null) {
  if (res.headersSent || res.writableEnded || res.destroyed) return;
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Content-Length": Buffer.byteLength(body, "utf8"),
    ...(extraHeaders || {}),
  });
  res.end(body);
}

function handleBodyReadError(req, res, err) {
  const code = err?.code || "";
  if (code === "PAYLOAD_TOO_LARGE") {
    if (!res.headersSent && !res.writableEnded && !res.destroyed) {
      const body = JSON.stringify({ code: "PAYLOAD_TOO_LARGE" });
      res.writeHead(413, {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "Content-Length": Buffer.byteLength(body, "utf8"),
        Connection: "close",
      });
      res.end(body, () => {
        if (!req.complete) {
          try {
            req.destroy();
          } catch {
            // ignore
          }
        }
      });
    }
    return;
  }
  if (code === "ETIMEDOUT") {
    if (!res.headersSent && !res.writableEnded && !res.destroyed) {
      const body = JSON.stringify({ code: "REQUEST_TIMEOUT" });
      res.writeHead(408, {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "Content-Length": Buffer.byteLength(body, "utf8"),
        Connection: "close",
      });
      res.end(body, () => {
        try {
          req.destroy();
        } catch {
          // ignore
        }
      });
    } else {
      try {
        req.destroy();
      } catch {
        // ignore
      }
    }
    return;
  }
  if (code === "ECONNRESET" || code === "ABORTED") {
    if (!res.writableEnded && !res.destroyed) {
      try {
        res.destroy();
      } catch {
        // ignore
      }
    }
    return;
  }
  if (!res.headersSent && !res.writableEnded && !res.destroyed) {
    sendJson(res, 400, { code: "INVALID_ARGUMENT" });
  }
}

function readBodyBuffer(req, maxBytes, timeoutMs = DEFAULT_JSON_BODY_TIMEOUT_MS) {
  return new Promise((resolve, reject) => {
    if (req.aborted || req.destroyed || req.readableAborted) {
      reject(Object.assign(new Error("Client request aborted"), { code: "ECONNRESET" }));
      return;
    }
    if (req.readableEnded && req.complete) {
      resolve(Buffer.alloc(0));
      return;
    }

    const chunks = [];
    let total = 0;
    let settled = false;
    let overflowed = false;
    let timer = null;

    const cleanup = () => {
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      req.off("data", onData);
      req.off("end", onEnd);
      req.off("error", onError);
      req.off("aborted", onAborted);
      req.off("close", onClose);
    };

    const onData = (chunk) => {
      if (overflowed || settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        overflowed = true;
        chunks.length = 0;
        cleanup();
        try {
          req.pause?.();
        } catch {
          // ignore
        }
        if (!settled) {
          settled = true;
          reject(
            Object.assign(new Error("Payload too large"), {
              code: "PAYLOAD_TOO_LARGE",
            })
          );
        }
        return;
      }
      chunks.push(chunk);
    };

    const onEnd = () => {
      cleanup();
      if (!settled) {
        settled = true;
        resolve(Buffer.concat(chunks, total));
      }
    };

    const onError = (err) => {
      cleanup();
      if (!settled) {
        settled = true;
        reject(err);
      }
    };

    const onAborted = () => {
      cleanup();
      if (!settled) {
        settled = true;
        reject(Object.assign(new Error("Request aborted"), { code: "ECONNRESET" }));
      }
    };

    const onClose = () => {
      if (!settled && !req.complete) {
        cleanup();
        settled = true;
        reject(Object.assign(new Error("Client request closed prematurely"), { code: "ECONNRESET" }));
      }
    };

    if (Number.isFinite(timeoutMs) && timeoutMs > 0) {
      timer = setTimeout(() => {
        cleanup();
        try {
          req.pause?.();
        } catch {
          // ignore
        }
        if (!settled) {
          settled = true;
          reject(Object.assign(new Error("Request body timeout"), { code: "ETIMEDOUT" }));
        }
      }, timeoutMs);
      timer.unref?.();
    }

    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onError);
    req.on("aborted", onAborted);
    req.on("close", onClose);
  });
}

function upstreamRequest({
  host,
  port,
  method = "GET",
  reqPath = "/",
  headers = {},
  timeoutMs = UPSTREAM_TIMEOUT_MS,
}) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (err, value) => {
      if (settled) return;
      settled = true;
      if (err) reject(err);
      else resolve(value);
    };

    const reqHeaders = {
      ...headers,
      host: `${host}:${port}`,
      "accept-encoding": "identity",
    };

    const req = http.request(
      {
        host,
        port,
        method,
        path: reqPath,
        headers: reqHeaders,
        agent: false,
      },
      (res) => {
        const chunks = [];
        let total = 0;
        res.on("data", (chunk) => {
          total += chunk.length;
          if (total > UPSTREAM_MAX_RESP_BYTES) {
            req.destroy();
            finish(Object.assign(new Error("Upstream response too large"), { code: "UPSTREAM_TOO_LARGE" }));
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => {
          finish(null, {
            statusCode: res.statusCode || 502,
            headers: res.headers,
            body: Buffer.concat(chunks, total),
          });
        });
        res.on("error", (err) => finish(err));
      }
    );

    req.setTimeout(timeoutMs, () => {
      req.destroy(Object.assign(new Error("Upstream request timed out"), { code: "ETIMEDOUT" }));
    });
    req.on("error", (err) => finish(err));
    req.end();
  });
}

function tryParseJsonObject(buf) {
  try {
    const parsed = JSON.parse(Buffer.isBuffer(buf) ? buf.toString("utf8") : String(buf ?? ""));
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed;
    }
  } catch {
    // ignore parse failure
  }
  return null;
}

function safeDecodeURIComponent(str) {
  try {
    return decodeURIComponent(str);
  } catch {
    return null;
  }
}

function createDesktopTurnDispatcher({
  getUpstream,
  isEnabled = () => true,
  desktopApi = null,
  eventsApi = null,
  desktopDataDir = path.join(os.homedir(), ".pi-desktop"),
  log = console,
  pollIntervalMs = 1500,
  jsonBodyTimeoutMs = DEFAULT_JSON_BODY_TIMEOUT_MS,
  multipartBodyTimeoutMs = DEFAULT_MULTIPART_BODY_TIMEOUT_MS,
} = {}) {
  const logWarn = (...args) => (log?.warn ?? log?.log ?? (() => {})).call(log, "[pi-pocket:dispatch]", ...args);

  const hasInvoke = Boolean(desktopApi && typeof desktopApi.invoke === "function");
  const hasListOps = Boolean(hasInvoke && typeof desktopApi.listOperations === "function");

  let desktopControlGranted = Boolean(hasInvoke && !hasListOps);
  let desktopControlProbed = Boolean(!hasInvoke || !hasListOps);
  let desktopControlErrorCode = hasInvoke ? "" : "UNSUPPORTED";
  let probePromise = null;

  let activeUploads = 0;
  let disposed = false;
  let pollTimer = null;

  const localQueues = new Map(); // sessionId -> Array<QueuedEntry>
  const sessionLocks = new Map(); // sessionId -> Promise<void>
  const drainingSessions = new Set(); // sessionId currently draining
  const idempotencyCache = new Map(); // `${deviceId}:${sessionId}:${key}` -> { fingerprint, status, body }

  async function cleanupDir(dirPath) {
    if (!dirPath) return;
    try {
      await fsp.rm(dirPath, { recursive: true, force: true });
    } catch {
      // ignore cleanup failures
    }
  }

  function totalQueuedCount() {
    let total = 0;
    for (const q of localQueues.values()) {
      total += q.length;
    }
    return total;
  }

  function hasQueuedTurns(sessionId) {
    const q = localQueues.get(sessionId);
    return Boolean(q && q.length > 0);
  }

  function hasQueuedTurnById(turnId) {
    if (!turnId) return false;
    for (const q of localQueues.values()) {
      if (q.some((item) => item.id === turnId)) return true;
    }
    return false;
  }

  function getStatus() {
    return {
      granted: desktopControlGranted,
      probed: desktopControlProbed,
      errorCode: desktopControlErrorCode,
      queuedCount: totalQueuedCount(),
    };
  }

  function canIntercept() {
    return Boolean(!disposed && isEnabled() && desktopControlGranted);
  }

  async function probeDesktopControl({ force = false } = {}) {
    if (!hasInvoke) {
      desktopControlGranted = false;
      desktopControlProbed = true;
      desktopControlErrorCode = "UNSUPPORTED";
      return getStatus();
    }

    if (!hasListOps) {
      desktopControlGranted = true;
      desktopControlProbed = true;
      desktopControlErrorCode = "";
      return getStatus();
    }

    if (!force && (desktopControlGranted || desktopControlProbed)) {
      return getStatus();
    }

    if (probePromise) return probePromise;

    const run = (async () => {
      try {
        const res = await desktopApi.listOperations();
        const list = Array.isArray(res)
          ? res
          : Array.isArray(res?.operations)
            ? res.operations
            : [];
        const supportsPrompt = list.some((item) => {
          if (typeof item === "string") return item === "agent/prompt";
          if (item && typeof item === "object") {
            return (
              item.operation === "agent/prompt" ||
              item.name === "agent/prompt" ||
              item.id === "agent/prompt"
            );
          }
          return false;
        });

        desktopControlProbed = true;
        if (supportsPrompt) {
          desktopControlGranted = true;
          desktopControlErrorCode = "";
        } else {
          desktopControlGranted = false;
          desktopControlErrorCode = "UNSUPPORTED";
        }
      } catch (err) {
        desktopControlProbed = true;
        desktopControlGranted = false;
        const code = extractErrorCode(err);
        if (code) {
          desktopControlErrorCode = code;
        } else if (/permission|denied|forbid/i.test(String(err?.message ?? ""))) {
          desktopControlErrorCode = "PERMISSION_DENIED";
        } else {
          desktopControlErrorCode = "UNSUPPORTED";
        }
      }
      return getStatus();
    })();

    probePromise = run;
    try {
      return await run;
    } finally {
      if (probePromise === run) probePromise = null;
    }
  }

  function withSessionLock(sessionId, fn) {
    const prev = sessionLocks.get(sessionId) || Promise.resolve();
    const next = prev.catch(() => {}).then(fn);
    const tail = next.then(
      () => {
        if (sessionLocks.get(sessionId) === tail) sessionLocks.delete(sessionId);
      },
      () => {
        if (sessionLocks.get(sessionId) === tail) sessionLocks.delete(sessionId);
      }
    );
    sessionLocks.set(sessionId, tail);
    return next;
  }

  function saveIdempotency(cacheKey, fingerprint, status, body) {
    if (!cacheKey) return;
    if (idempotencyCache.has(cacheKey)) {
      idempotencyCache.delete(cacheKey);
    } else if (idempotencyCache.size >= MAX_IDEMPOTENCY_ENTRIES) {
      const oldestKey = idempotencyCache.keys().next().value;
      if (oldestKey !== undefined) idempotencyCache.delete(oldestKey);
    }
    idempotencyCache.set(cacheKey, { fingerprint, status, body });
  }

  function checkIdempotency(cacheKey, fingerprint) {
    if (!cacheKey) return null;
    const hit = idempotencyCache.get(cacheKey);
    if (!hit) return null;
    if (hit.fingerprint === fingerprint) {
      return { status: hit.status, body: hit.body };
    }
    return { status: 409, body: { code: "CONFLICT" } };
  }

  function enqueueLocalItem(sessionId, entry) {
    let q = localQueues.get(sessionId);
    if (!q) {
      q = [];
      localQueues.set(sessionId, q);
    }
    q.push(entry);
    ensurePollTimer();
  }

  function maybeStopPollTimer() {
    if (totalQueuedCount() === 0 && pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  function ensurePollTimer() {
    if (disposed || pollTimer || totalQueuedCount() === 0) return;
    const ms = Math.max(50, Number(pollIntervalMs) || 1500);
    pollTimer = setInterval(() => {
      if (disposed || totalQueuedCount() === 0) {
        maybeStopPollTimer();
        return;
      }
      if (!isEnabled()) return;
      for (const sid of Array.from(localQueues.keys())) {
        drainSession(sid).catch(() => {});
      }
    }, ms);
    pollTimer.unref?.();
  }

  function kickDrain() {
    if (disposed || !isEnabled() || !desktopControlGranted) return;
    if (totalQueuedCount() === 0) return;
    ensurePollTimer();
    for (const sid of Array.from(localQueues.keys())) {
      drainSession(sid).catch(() => {});
    }
  }

  async function drainSession(sessionId) {
    if (disposed || !isEnabled() || !sessionId || !hasQueuedTurns(sessionId)) return;
    if (drainingSessions.has(sessionId)) return;
    drainingSessions.add(sessionId);

    try {
      await withSessionLock(sessionId, async () => {
        while (!disposed && isEnabled()) {
          const q = localQueues.get(sessionId);
          if (!q || q.length === 0) {
            localQueues.delete(sessionId);
            break;
          }

          // Check if session agent is still running (best-effort)
          try {
            const rawSt = await desktopApi.invoke({
              operation: "agent/getStatus",
              args: [sessionId],
            });
            if (isAgentStatusRunning(rawSt, sessionId)) {
              break;
            }
          } catch {
            // Best-effort check; fall through to agent/prompt
          }

          if (disposed || !isEnabled()) break;

          const head = q[0];
          const promptArg = {
            sessionId: head.sessionId,
            content: head.text,
            ...(head.attachments && head.attachments.length ? { attachments: head.attachments } : {}),
            ...(head.messageId ? { messageId: head.messageId } : {}),
          };

          try {
            const rawResult = await desktopApi.invoke({
              operation: "agent/prompt",
              args: [promptArg],
            });
            const unwrapped = unwrapDesktopResult(rawResult);
            if (unwrapped && typeof unwrapped === "object" && unwrapped.accepted === false) {
              const rejCode = extractErrorCode(unwrapped) || "AGENT_BUSY";
              throw Object.assign(new Error("Prompt rejected by desktop host"), { code: rejCode });
            }
            q.shift();
            if (q.length === 0) localQueues.delete(sessionId);
            // Turn is now running; wait for next turnEnded / poll to drain subsequent entries
            break;
          } catch (err) {
            const code = extractErrorCode(err);
            if (code === "AGENT_BUSY") {
              // Keep head in queue and retry on next turnEnded / poll
              break;
            }
            logWarn(
              `dropping queued turn ${head.id} for session ${sessionId}: ${code || err?.message || err}`
            );
            q.shift();
            if (q.length === 0) localQueues.delete(sessionId);
            await cleanupDir(head.batchDir);
          }
        }
      });
    } finally {
      drainingSessions.delete(sessionId);
      maybeStopPollTimer();
    }
  }

  const onTurnEnded = (payload) => {
    if (disposed || !isEnabled()) return;
    const sid = typeof payload === "string" ? payload : payload?.sessionId;
    if (sid && hasQueuedTurns(sid)) {
      drainSession(sid).catch(() => {});
    }
  };

  let unsubTurnEnded = null;
  if (eventsApi && typeof eventsApi.on === "function") {
    try {
      const maybeUnsub = eventsApi.on("session:turnEnded", onTurnEnded);
      if (typeof maybeUnsub === "function") {
        unsubTurnEnded = maybeUnsub;
      }
    } catch (err) {
      logWarn("failed to subscribe to session:turnEnded:", err?.message ?? err);
    }
  }

  async function verifyLanDeviceAndCsrf(req, upstream) {
    const cookie = stripCookieName(req.headers.cookie, POCKET_COOKIE);
    let resp;
    try {
      resp = await upstreamRequest({
        host: upstream.host,
        port: upstream.port,
        method: "GET",
        reqPath: "/v1/me",
        headers: {
          accept: "application/json",
          ...(cookie ? { cookie } : {}),
        },
      });
    } catch {
      return { ok: false, status: 502, body: { code: "UPSTREAM_UNAVAILABLE" } };
    }

    if (resp.statusCode !== 200) {
      const parsedErr = tryParseJsonObject(resp.body);
      const status = resp.statusCode || 401;
      return {
        ok: false,
        status,
        body: parsedErr || { code: status === 401 ? "UNAUTHORIZED" : "FAILED" },
      };
    }

    const me = tryParseJsonObject(resp.body);
    if (!me) {
      return { ok: false, status: 401, body: { code: "UNAUTHORIZED" } };
    }

    const clientCsrf =
      typeof req.headers["x-csrf-token"] === "string" ? req.headers["x-csrf-token"].trim() : "";
    const serverCsrf = typeof me.csrf === "string" ? me.csrf : "";
    if (!timingSafeStrEqual(clientCsrf, serverCsrf)) {
      return { ok: false, status: 403, body: { code: "CSRF" } };
    }

    if (me.access?.chat !== true) {
      return { ok: false, status: 403, body: { code: "FORBIDDEN" } };
    }

    return {
      ok: true,
      deviceId: String(me.access?.deviceId || "unknown"),
      me,
    };
  }

  async function verifyLanSession(req, upstream, sessionId) {
    const cookie = stripCookieName(req.headers.cookie, POCKET_COOKIE);
    let resp;
    try {
      resp = await upstreamRequest({
        host: upstream.host,
        port: upstream.port,
        method: "GET",
        reqPath: `/v1/sessions/${encodeURIComponent(sessionId)}`,
        headers: {
          accept: "application/json",
          ...(cookie ? { cookie } : {}),
        },
      });
    } catch {
      return { ok: false, status: 502, body: { code: "UPSTREAM_UNAVAILABLE" } };
    }

    if (resp.statusCode !== 200) {
      const parsedErr = tryParseJsonObject(resp.body);
      const status = resp.statusCode || 502;
      const defaultCode =
        status === 404 ? "NOT_FOUND" : status === 401 ? "UNAUTHORIZED" : "FAILED";
      return {
        ok: false,
        status,
        body: parsedErr || { code: defaultCode },
      };
    }

    const conv = tryParseJsonObject(resp.body);
    if (!conv) {
      return { ok: false, status: 502, body: { code: "UPSTREAM_UNAVAILABLE" } };
    }

    if (conv.session?.readOnly === true) {
      return { ok: false, status: 409, body: { code: "READ_ONLY" } };
    }
    if (conv.session?.archived === true) {
      return { ok: false, status: 409, body: { code: "ARCHIVED" } };
    }
    if (conv.canSelectModel === false) {
      return { ok: false, status: 409, body: { code: "READ_ONLY" } };
    }

    return { ok: true, conversation: conv };
  }

  function matchRoute(req) {
    if (disposed) return null;
    const rawUrl = String(req.url ?? "/");
    const qIdx = rawUrl.indexOf("?");
    const pathname = qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;
    const method = String(req.method ?? "GET").toUpperCase();

    if (method === "POST") {
      // Turn submission strictly requires desktop dispatch to be enabled + granted
      if (canIntercept()) {
        const mTurns = pathname.match(/^\/v1\/sessions\/([^/]+)\/turns$/);
        if (mTurns) {
          const decoded = safeDecodeURIComponent(mTurns[1]);
          return { type: "sendTurn", sessionId: decoded ?? "" };
        }
      }

      // Local queued turn cancellation stays active whenever local queues exist or dispatch is active
      const mCancel = pathname.match(/^\/v1\/turns\/([^/]+):cancel$/);
      if (mCancel) {
        const turnId = safeDecodeURIComponent(mCancel[1]);
        if (
          turnId &&
          turnId.startsWith("pocket-q-") &&
          (canIntercept() || hasQueuedTurnById(turnId) || totalQueuedCount() > 0)
        ) {
          return { type: "cancelQueuedTurn", turnId };
        }
        return null;
      }
      return null;
    }

    if (method === "GET") {
      // Session queue merge stays active whenever local queued turns exist for this session
      const mSession = pathname.match(/^\/v1\/sessions\/([^/]+)$/);
      if (mSession) {
        const sessionId = safeDecodeURIComponent(mSession[1]);
        if (sessionId && isValidSessionId(sessionId) && hasQueuedTurns(sessionId)) {
          return { type: "mergeSessionQueue", sessionId };
        }
      }
    }

    return null;
  }

  async function resolveScratchRoot(sessionId) {
    if (!isValidSessionId(sessionId)) {
      throw Object.assign(new Error("Invalid sessionId"), { code: "INVALID_ARGUMENT" });
    }
    try {
      const rawRes = await desktopApi.invoke({
        operation: "session/getScratchPath",
        args: [{ sessionId }],
      });
      const res = unwrapDesktopResult(rawRes);
      if (res && typeof res.path === "string" && res.path.trim()) {
        return res.path.trim();
      }
      if (typeof res === "string" && res.trim()) {
        return res.trim();
      }
    } catch {
      // Fallback to desktopDataDir/scratch/<sessionId>
    }
    const scratchBase = path.resolve(desktopDataDir, "scratch");
    const candidate = path.resolve(scratchBase, sessionId);
    const rel = path.relative(scratchBase, candidate);
    if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) {
      throw Object.assign(new Error("Invalid scratch path containment"), {
        code: "INVALID_ARGUMENT",
      });
    }
    return candidate;
  }

  async function handleSendTurn(req, res, upstream, sessionId) {
    if (!upstream || !upstream.enabled || !upstream.host || !upstream.port) {
      sendJson(res, 503, { code: "UPSTREAM_UNAVAILABLE" });
      return;
    }

    const authCheck = await verifyLanDeviceAndCsrf(req, upstream);
    if (!authCheck.ok) {
      sendJson(res, authCheck.status, authCheck.body);
      return;
    }

    if (!isValidSessionId(sessionId)) {
      sendJson(res, 400, { code: "INVALID_ARGUMENT" });
      return;
    }

    const sessionCheck = await verifyLanSession(req, upstream, sessionId);
    if (!sessionCheck.ok) {
      sendJson(res, sessionCheck.status, sessionCheck.body);
      return;
    }

    const contentType = String(req.headers["content-type"] ?? "");
    const isJson = /^application\/json(?:\s*;|$)/i.test(contentType);
    const isMultipart = /^multipart\/form-data(?:\s*;|$)/i.test(contentType);

    if (!isJson && !isMultipart) {
      sendJson(res, 415, { code: "UNSUPPORTED_MEDIA_TYPE" });
      return;
    }

    let text = "";
    let queue = false;
    let idempotencyKey = "";
    let fingerprint = "";
    let attachments = [];
    let messageId = "";
    let batchDir = "";
    let idemCacheKey = "";

    if (isJson) {
      let rawBuf;
      try {
        rawBuf = await readBodyBuffer(req, JSON_MAX_BODY_BYTES, jsonBodyTimeoutMs);
      } catch (err) {
        handleBodyReadError(req, res, err);
        return;
      }

      const body = tryParseJsonObject(rawBuf);
      if (!body) {
        sendJson(res, 400, { code: "INVALID_ARGUMENT" });
        return;
      }

      if (body.attachments !== undefined) {
        sendJson(res, 400, { code: "INVALID_ARGUMENT" });
        return;
      }

      text = typeof body.text === "string" ? body.text.trim() : "";
      if (!text) {
        sendJson(res, 400, { code: "INVALID_ARGUMENT" });
        return;
      }
      if (Buffer.byteLength(text, "utf8") > TEXT_MAX_UTF8_BYTES) {
        sendJson(res, 413, { code: "PAYLOAD_TOO_LARGE" }, { Connection: "close" });
        return;
      }

      queue = body.queue === true;
      idempotencyKey =
        typeof req.headers["idempotency-key"] === "string"
          ? req.headers["idempotency-key"].trim()
          : "";
      if (idempotencyKey && !JSON_IDEM_KEY_RE.test(idempotencyKey)) {
        sendJson(res, 400, { code: "INVALID_ARGUMENT" });
        return;
      }

      fingerprint = sha256Hex("json:" + JSON.stringify({ text, queue }));
      idemCacheKey = idempotencyKey ? `${authCheck.deviceId}:${sessionId}:${idempotencyKey}` : "";

      const earlyHit = checkIdempotency(idemCacheKey, fingerprint);
      if (earlyHit) {
        sendJson(res, earlyHit.status, earlyHit.body);
        return;
      }
    } else {
      // Multipart upload path
      if (activeUploads >= MAX_CONCURRENT_UPLOADS) {
        sendJson(res, 429, { code: "UPLOAD_BUSY" });
        return;
      }

      activeUploads += 1;
      try {
        idempotencyKey =
          typeof req.headers["idempotency-key"] === "string"
            ? req.headers["idempotency-key"].trim()
            : "";
        if (!MULTIPART_UUIDV4_RE.test(idempotencyKey)) {
          sendJson(res, 400, { code: "INVALID_ARGUMENT" });
          return;
        }

        let rawBuf;
        try {
          rawBuf = await readBodyBuffer(req, MULTIPART_MAX_BODY_BYTES, multipartBodyTimeoutMs);
        } catch (err) {
          handleBodyReadError(req, res, err);
          return;
        }

        let parts;
        try {
          parts = parseMultipartFormData(rawBuf, contentType);
        } catch {
          sendJson(res, 400, { code: "INVALID_ARGUMENT" });
          return;
        }

        const textParts = [];
        const queueParts = [];
        const fileParts = [];

        for (const part of parts) {
          if (part.name === "text") {
            if (part.filename !== null) {
              sendJson(res, 400, { code: "INVALID_ARGUMENT" });
              return;
            }
            textParts.push(part);
          } else if (part.name === "queue") {
            if (part.filename !== null) {
              sendJson(res, 400, { code: "INVALID_ARGUMENT" });
              return;
            }
            queueParts.push(part);
          } else if (part.name === "files") {
            if (part.filename === null) {
              sendJson(res, 400, { code: "INVALID_ARGUMENT" });
              return;
            }
            fileParts.push(part);
          } else {
            sendJson(res, 400, { code: "INVALID_ARGUMENT" });
            return;
          }
        }

        if (textParts.length !== 1 || queueParts.length !== 1 || fileParts.length < 1) {
          sendJson(res, 400, { code: "INVALID_ARGUMENT" });
          return;
        }

        text = textParts[0].data.toString("utf8").trim();
        if (Buffer.byteLength(text, "utf8") > TEXT_MAX_UTF8_BYTES) {
          sendJson(res, 413, { code: "PAYLOAD_TOO_LARGE" }, { Connection: "close" });
          return;
        }

        const queueRaw = queueParts[0].data.toString("utf8").trim();
        if (queueRaw !== "0" && queueRaw !== "1") {
          sendJson(res, 400, { code: "INVALID_ARGUMENT" });
          return;
        }
        queue = queueRaw === "1";

        if (fileParts.length > MAX_ATTACHMENT_COUNT) {
          sendJson(res, 413, { code: "ATTACHMENT_LIMIT" });
          return;
        }

        let totalFileBytes = 0;
        for (const f of fileParts) {
          if (f.data.length > MAX_SINGLE_ATTACHMENT_BYTES) {
            sendJson(res, 413, { code: "ATTACHMENT_LIMIT" });
            return;
          }
          totalFileBytes += f.data.length;
          if (totalFileBytes > MAX_TOTAL_ATTACHMENT_BYTES) {
            sendJson(res, 413, { code: "ATTACHMENT_LIMIT" });
            return;
          }
        }

        for (const f of fileParts) {
          if (!validateAttachmentFilename(f.filename)) {
            sendJson(res, 400, { code: "ATTACHMENT_NAME" });
            return;
          }
        }

        const fileFingerprints = fileParts.map((f) => ({
          name: f.filename,
          size: f.data.length,
          sha256: sha256Hex(f.data),
        }));
        fingerprint = sha256Hex(
          "multipart:" + JSON.stringify({ text, queue, files: fileFingerprints })
        );
        idemCacheKey = `${authCheck.deviceId}:${sessionId}:${idempotencyKey}`;

        // Check idempotency cache BEFORE staging any files to disk
        const earlyHit = checkIdempotency(idemCacheKey, fingerprint);
        if (earlyHit) {
          sendJson(res, earlyHit.status, earlyHit.body);
          return;
        }

        if (disposed) {
          sendJson(res, 503, { code: "DESKTOP_UNAVAILABLE" });
          return;
        }

        // Stage files inside the session's scratch directory
        try {
          const scratchRoot = await resolveScratchRoot(sessionId);
          batchDir = path.join(scratchRoot, `pocket-${crypto.randomBytes(6).toString("hex")}`);
          await fsp.mkdir(batchDir, { recursive: true });
          const staged = [];
          for (let i = 0; i < fileParts.length; i++) {
            const f = fileParts[i];
            const img = probeImageMagic(f.data);
            const kind = img ? "image" : "file";
            const sanitized = sanitizeAttachmentFilename(f.filename);
            const sanitizedExt = path.extname(sanitized);
            const sanitizedBase =
              sanitized.slice(0, sanitized.length - sanitizedExt.length) ||
              (img ? "image" : "file");
            const ext = img ? img.ext : sanitizedExt;
            const mimeType = img ? img.mimeType : inferFileMimeType(f.filename, f.contentType);
            const savedAbsPath = path.join(batchDir, `${i + 1}-${sanitizedBase}${ext}`);
            await fsp.writeFile(savedAbsPath, f.data);
            staged.push({
              path: savedAbsPath,
              name: f.filename,
              size: f.data.length,
              kind,
              mimeType,
            });
          }
          attachments = staged;
          messageId = idempotencyKey;
        } catch (err) {
          await cleanupDir(batchDir);
          batchDir = "";
          if (err?.code === "INVALID_ARGUMENT") {
            sendJson(res, 400, { code: "INVALID_ARGUMENT" });
            return;
          }
          logWarn("failed to stage multipart attachments:", err?.message ?? err);
          sendJson(res, 500, { code: "FAILED" });
          return;
        }
      } finally {
        activeUploads = Math.max(0, activeUploads - 1);
      }
    }

    // Per-session serialized dispatch
    const conv = sessionCheck.conversation;
    let outcome;
    try {
      outcome = await withSessionLock(sessionId, async () => {
        if (disposed) {
          await cleanupDir(batchDir);
          return { status: 503, body: { code: "DESKTOP_UNAVAILABLE" } };
        }

        // Re-check idempotency inside lock to prevent concurrent duplicate races
        const lockedHit = checkIdempotency(idemCacheKey, fingerprint);
        if (lockedHit) {
          await cleanupDir(batchDir);
          return lockedHit;
        }

        let busy = false;
        if (hasQueuedTurns(sessionId)) {
          busy = true;
        } else {
          let statusKnown = false;
          try {
            const rawSt = await desktopApi.invoke({
              operation: "agent/getStatus",
              args: [sessionId],
            });
            busy = isAgentStatusRunning(rawSt, sessionId);
            statusKnown = true;
          } catch {
            // Fall back to conversation snapshot only if agent/getStatus is unavailable
          }
          if (!statusKnown) {
            busy = Boolean(
              conv?.activeTurnId || (Array.isArray(conv?.queue) && conv.queue.length > 0)
            );
          }
        }

        if (busy) {
          if (!queue) {
            await cleanupDir(batchDir);
            return { status: 409, body: { code: "BUSY" } };
          }
          const entry = {
            id: `pocket-q-${crypto.randomUUID()}`,
            sessionId,
            text,
            attachments,
            messageId,
            batchDir,
            createdAt: Date.now(),
          };
          enqueueLocalItem(sessionId, entry);
          const body = { id: entry.id };
          saveIdempotency(idemCacheKey, fingerprint, 200, body);
          return { status: 200, body };
        }

        // Idle: dispatch directly via PI-Desktop `agent/prompt` WITHOUT overriding permissionMode
        const promptArg = {
          sessionId,
          content: text,
          ...(attachments.length ? { attachments } : {}),
          ...(messageId ? { messageId } : {}),
        };

        try {
          const rawResult = await desktopApi.invoke({
            operation: "agent/prompt",
            args: [promptArg],
          });
          const unwrapped = unwrapDesktopResult(rawResult);
          if (unwrapped && typeof unwrapped === "object" && unwrapped.accepted === false) {
            const rejCode = extractErrorCode(unwrapped) || "AGENT_BUSY";
            throw Object.assign(new Error("Prompt rejected by desktop host"), { code: rejCode });
          }
          const rawTurnId =
            unwrapped && typeof unwrapped === "object"
              ? unwrapped.turnId || unwrapped.id
              : typeof unwrapped === "string" && unwrapped.trim()
                ? unwrapped.trim()
                : "";
          let finalTurnId = rawTurnId ? String(rawTurnId) : "";
          if (!finalTurnId) {
            finalTurnId = `pocket-turn-${crypto.randomUUID()}`;
            logWarn(
              `agent/prompt resolved without turnId for session ${sessionId}; synthesized ${finalTurnId}`
            );
          }
          const body = { id: finalTurnId };
          saveIdempotency(idemCacheKey, fingerprint, 200, body);
          return { status: 200, body };
        } catch (err) {
          const code = extractErrorCode(err);
          if (code === "AGENT_BUSY" && queue === true) {
            const entry = {
              id: `pocket-q-${crypto.randomUUID()}`,
              sessionId,
              text,
              attachments,
              messageId,
              batchDir,
              createdAt: Date.now(),
            };
            enqueueLocalItem(sessionId, entry);
            const body = { id: entry.id };
            saveIdempotency(idemCacheKey, fingerprint, 200, body);
            return { status: 200, body };
          }
          await cleanupDir(batchDir);
          const mapped = mapDesktopErrorToLanError(err);
          return { status: mapped.status, body: { code: mapped.code } };
        }
      });
    } catch (err) {
      await cleanupDir(batchDir);
      const mapped = mapDesktopErrorToLanError(err);
      outcome = { status: mapped.status, body: { code: mapped.code } };
    }

    sendJson(res, outcome.status, outcome.body);
  }

  async function handleCancelQueuedTurn(req, res, upstream, turnId) {
    if (!upstream || !upstream.enabled || !upstream.host || !upstream.port) {
      sendJson(res, 503, { code: "UPSTREAM_UNAVAILABLE" });
      return;
    }

    const authCheck = await verifyLanDeviceAndCsrf(req, upstream);
    if (!authCheck.ok) {
      sendJson(res, authCheck.status, authCheck.body);
      return;
    }

    let rawBuf;
    try {
      rawBuf = await readBodyBuffer(req, CANCEL_MAX_BODY_BYTES, jsonBodyTimeoutMs);
    } catch (err) {
      handleBodyReadError(req, res, err);
      return;
    }

    let requestedSessionId = "";
    if (rawBuf.length > 0) {
      const parsed = tryParseJsonObject(rawBuf);
      if (!parsed) {
        sendJson(res, 400, { code: "INVALID_ARGUMENT" });
        return;
      }
      if (parsed.sessionId !== undefined) {
        if (typeof parsed.sessionId !== "string") {
          sendJson(res, 400, { code: "INVALID_ARGUMENT" });
          return;
        }
        requestedSessionId = parsed.sessionId.trim();
        if (requestedSessionId && !isValidSessionId(requestedSessionId)) {
          sendJson(res, 400, { code: "INVALID_ARGUMENT" });
          return;
        }
      }
    }

    // Locate target session owning this turnId
    let targetSessionId = "";
    if (requestedSessionId) {
      targetSessionId = requestedSessionId;
    } else {
      for (const [sid, q] of localQueues.entries()) {
        if (q.some((item) => item.id === turnId)) {
          targetSessionId = sid;
          break;
        }
      }
    }

    if (!targetSessionId || !localQueues.has(targetSessionId)) {
      sendJson(res, 200, { ok: true, canceled: false });
      return;
    }

    let canceled = false;
    await withSessionLock(targetSessionId, async () => {
      const q = localQueues.get(targetSessionId);
      if (!q) return;
      const idx = q.findIndex((item) => item.id === turnId);
      if (idx === -1) return;
      const [removed] = q.splice(idx, 1);
      if (q.length === 0) localQueues.delete(targetSessionId);
      canceled = true;
      await cleanupDir(removed?.batchDir);
    });

    maybeStopPollTimer();
    sendJson(res, 200, { ok: true, canceled });
  }

  async function handleMergeSessionQueue(req, res, upstream, sessionId) {
    if (!upstream || !upstream.enabled || !upstream.host || !upstream.port) {
      sendJson(res, 503, { code: "UPSTREAM_UNAVAILABLE" });
      return;
    }

    if (!isValidSessionId(sessionId)) {
      sendJson(res, 400, { code: "INVALID_ARGUMENT" });
      return;
    }

    const forwardHeaders = {};
    for (const [key, value] of Object.entries(req.headers)) {
      const lower = key.toLowerCase();
      if (HOP_BY_HOP_HEADERS.has(lower)) continue;
      if (
        lower === "accept-encoding" ||
        lower === "if-none-match" ||
        lower === "if-modified-since" ||
        lower === "host" ||
        lower === "origin" ||
        lower === "referer"
      ) {
        continue;
      }
      if (lower === "cookie") {
        const cleaned = stripCookieName(value, POCKET_COOKIE);
        if (cleaned) forwardHeaders.cookie = cleaned;
        continue;
      }
      forwardHeaders[lower] = value;
    }

    let resp;
    try {
      resp = await upstreamRequest({
        host: upstream.host,
        port: upstream.port,
        method: "GET",
        reqPath: String(req.url ?? `/v1/sessions/${encodeURIComponent(sessionId)}`),
        headers: forwardHeaders,
      });
    } catch {
      sendJson(res, 502, { code: "UPSTREAM_UNAVAILABLE" });
      return;
    }

    const isHttps = isClientRequestHttps(req);
    const connTokens = collectConnectionHeaderNames(resp.headers?.connection);

    if (resp.statusCode === 200) {
      const data = tryParseJsonObject(resp.body);
      if (data) {
        const baseQueue = Array.isArray(data.queue) ? data.queue.slice() : [];
        const seenIds = new Set(baseQueue.map((item) => item?.id).filter(Boolean));
        const localItems = localQueues.get(sessionId) || [];
        for (const item of localItems) {
          if (seenIds.has(item.id)) continue;
          seenIds.add(item.id);
          baseQueue.push({
            id: item.id,
            text: clipText(item.text, 2000),
            ...(item.attachments && item.attachments.length
              ? {
                  attachments: item.attachments.map((a) => ({
                    name: a.name,
                    kind: a.kind,
                    mimeType: a.mimeType,
                    size: a.size,
                  })),
                }
              : {}),
          });
        }
        data.queue = baseQueue;

        if (!res.headersSent && !res.writableEnded && !res.destroyed) {
          const mergedBody = JSON.stringify(data);
          const mergedHeaders = {};
          for (const [k, v] of Object.entries(resp.headers || {})) {
            const lower = k.toLowerCase();
            if (MERGE_STRIP_RESPONSE_HEADERS.has(lower) || connTokens.has(lower)) continue;
            if (lower === "set-cookie") {
              mergedHeaders["set-cookie"] = upgradeSetCookieForHttps(v, isHttps);
              continue;
            }
            mergedHeaders[lower] = v;
          }
          if (!mergedHeaders["cache-control"]) {
            mergedHeaders["cache-control"] = "no-store";
          }
          mergedHeaders["content-type"] = "application/json; charset=utf-8";
          mergedHeaders["content-length"] = Buffer.byteLength(mergedBody, "utf8");
          res.writeHead(200, mergedHeaders);
          res.end(mergedBody);
        }
        return;
      }
    }

    // Pass non-200 or non-JSON upstream responses back preserving headers cleanly
    if (!res.headersSent && !res.writableEnded && !res.destroyed) {
      const status = resp.statusCode || 502;
      const noBodyStatus = status === 204 || status === 304 || (status >= 100 && status < 200);
      const passthroughHeaders = {};
      for (const [k, v] of Object.entries(resp.headers || {})) {
        const lower = k.toLowerCase();
        if (HOP_BY_HOP_HEADERS.has(lower) || connTokens.has(lower)) continue;
        if (lower === "content-length") continue;
        if (lower === "set-cookie") {
          passthroughHeaders["set-cookie"] = upgradeSetCookieForHttps(v, isHttps);
          continue;
        }
        passthroughHeaders[lower] = v;
      }
      if (!noBodyStatus) {
        passthroughHeaders["content-length"] = resp.body.length;
      }
      res.writeHead(status, passthroughHeaders);
      res.end(noBodyStatus ? undefined : resp.body);
    }
  }

  async function handleRequest(req, res, upstreamArg) {
    if (disposed) return false;

    // Lazy one-time probe ONLY when enabled and a candidate sendTurn arrives
    if (isEnabled() && !desktopControlProbed && hasInvoke) {
      const rawUrl = String(req.url ?? "/");
      const qIdx = rawUrl.indexOf("?");
      const pathname = qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;
      const method = String(req.method ?? "GET").toUpperCase();
      if (method === "POST" && /^\/v1\/sessions\/[^/]+\/turns$/.test(pathname)) {
        await probeDesktopControl();
      }
    }

    const route = matchRoute(req);
    if (!route) return false;

    const upstream = upstreamArg || getUpstream?.();

    if (route.type === "sendTurn") {
      await handleSendTurn(req, res, upstream, route.sessionId);
      return true;
    }
    if (route.type === "cancelQueuedTurn") {
      await handleCancelQueuedTurn(req, res, upstream, route.turnId);
      return true;
    }
    if (route.type === "mergeSessionQueue") {
      await handleMergeSessionQueue(req, res, upstream, route.sessionId);
      return true;
    }

    return false;
  }

  async function dispose() {
    if (disposed) return;
    disposed = true;

    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }

    if (unsubTurnEnded) {
      try {
        unsubTurnEnded();
      } catch {
        // ignore
      }
      unsubTurnEnded = null;
    } else if (eventsApi && typeof eventsApi.off === "function") {
      try {
        eventsApi.off("session:turnEnded", onTurnEnded);
      } catch {
        // ignore
      }
    }

    const dirsToClean = [];
    for (const q of localQueues.values()) {
      for (const item of q) {
        if (item.batchDir) dirsToClean.push(item.batchDir);
      }
    }
    localQueues.clear();
    idempotencyCache.clear();

    if (dirsToClean.length > 0) {
      await Promise.allSettled(dirsToClean.map((dir) => cleanupDir(dir)));
    }
  }

  return {
    probeDesktopControl,
    getStatus,
    canIntercept,
    matchRoute,
    handleRequest,
    hasQueuedTurns,
    drainSession,
    kickDrain,
    dispose,
  };
}

module.exports = {
  createDesktopTurnDispatcher,
  parseMultipartFormData,
  validateAttachmentFilename,
  probeImageMagic,
  sanitizeAttachmentFilename,
  mapDesktopErrorToLanError,
  unwrapDesktopResult,
  isAgentStatusRunning,
  extractErrorCode,
  isValidSessionId,
};
