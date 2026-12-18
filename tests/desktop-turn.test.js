"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const net = require("node:net");
const fs = require("node:fs");
const fsp = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { EventEmitter } = require("node:events");

const {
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
} = require("../lib/desktop-turn");
const { createPocketProxy, computeAuthCookie, POCKET_COOKIE } = require("../lib/proxy");
const { SettingsStore } = require("../lib/settings");
const { UpstreamWatcher } = require("../lib/upstream");
const { createPocketService } = require("../lib/service");

const SILENT_LOG = { info: () => {}, log: () => {}, warn: () => {}, error: () => {} };

const PNG_BYTES = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
  0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
  0xff, 0xfe, 0x00, 0x01,
]);
const JPEG_BYTES = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10]);
const GIF_BYTES = Buffer.from("GIF89a\x01\x00\x01\x00", "latin1");
const WEBP_BYTES = Buffer.concat([
  Buffer.from("RIFF", "ascii"),
  Buffer.from([0x10, 0x00, 0x00, 0x00]),
  Buffer.from("WEBP", "ascii"),
  Buffer.from("VP8 ", "ascii"),
]);

function httpReq({ port, method = "GET", reqPath = "/", headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: "127.0.0.1", port, method, path: reqPath, headers, agent: false },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const buf = Buffer.concat(chunks);
          let json = null;
          try {
            json = JSON.parse(buf.toString("utf8"));
          } catch {
            // non-JSON response
          }
          resolve({ status: res.statusCode, headers: res.headers, body: buf, json });
        });
      }
    );
    req.on("error", reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

function buildMultipart(boundary, parts, { trailingLws = "" } = {}) {
  const chunks = [];
  for (const p of parts) {
    chunks.push(Buffer.from(`--${boundary}${trailingLws}\r\n`, "latin1"));
    let disp = `Content-Disposition: form-data; name="${p.name}"`;
    if (p.filename !== undefined) disp += `; filename="${p.filename}"`;
    chunks.push(Buffer.from(`${disp}\r\n`, "utf8"));
    if (p.contentType) {
      chunks.push(Buffer.from(`Content-Type: ${p.contentType}\r\n`, "latin1"));
    }
    chunks.push(Buffer.from("\r\n", "latin1"));
    chunks.push(Buffer.isBuffer(p.data) ? p.data : Buffer.from(String(p.data), "utf8"));
    chunks.push(Buffer.from("\r\n", "latin1"));
  }
  chunks.push(Buffer.from(`--${boundary}--${trailingLws}\r\n`, "latin1"));
  return Buffer.concat(chunks);
}

async function waitFor(predicate, { timeoutMs = 1500, intervalMs = 15 } = {}) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  assert.ok(predicate(), "Timed out waiting for condition");
}

async function setupHarness(t, opts = {}) {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "pi-pocket-dt-test-"));
  const events = new EventEmitter();

  const state = {
    meStatus: 200,
    meBody: {
      csrf: "csrf-secret-token-42",
      access: { chat: true, deviceId: "dev-phone-1" },
      label: "Test Phone",
    },
    requireLanCookie: true,
    sessionRespStatus: 200,
    sessionRespHeaders: {},
    sessionBody: {
      session: { id: "s1", readOnly: false, archived: false },
      canSelectModel: true,
      activeTurnId: null,
      queue: [],
    },
    upstreamSessionGets: [],
    upstreamTurnHits: 0,
    upstreamNativeCancels: 0,
    enabled: true,
    listOpsAllowed: true,
    promptCalls: [],
    scratchCalls: 0,
    getStatusHandler: async (sessionId) => ({
      status: { sessionId, isRunning: false, currentTurnId: null },
    }),
    promptHandler: async (arg) => {
      state.promptCalls.push(arg);
      return { turnId: `desk-turn-${state.promptCalls.length}` };
    },
    scratchHandler: async (arg) => {
      state.scratchCalls += 1;
      return { path: path.join(tmpDir, "scratch", arg.sessionId) };
    },
  };

  const upstreamServer = http.createServer((req, res) => {
    // pi_pocket_auth must never leak to upstream
    assert.equal(String(req.headers.cookie || "").includes(POCKET_COOKIE), false);

    if (req.url === "/v1/me") {
      if (state.requireLanCookie && !String(req.headers.cookie || "").includes("pi_lan=valid")) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ code: "UNAUTHORIZED" }));
        return;
      }
      res.writeHead(state.meStatus, { "Content-Type": "application/json" });
      res.end(JSON.stringify(state.meBody));
      return;
    }

    if (req.method === "GET" && /^\/v1\/sessions\/[^/]+(?:\?|$)/.test(req.url)) {
      state.upstreamSessionGets.push({ url: req.url, headers: { ...req.headers } });
      if (state.sessionRespStatus === 204 || state.sessionRespStatus === 304) {
        res.writeHead(state.sessionRespStatus, { ...state.sessionRespHeaders });
        res.end();
        return;
      }
      if (state.sessionRespStatus !== 200) {
        res.writeHead(state.sessionRespStatus, {
          "Content-Type": "application/json",
          ...state.sessionRespHeaders,
        });
        res.end(JSON.stringify({ code: "FAILED" }));
        return;
      }
      // Simulate real upstream returning 304 if conditional headers were NOT stripped
      if (req.headers["if-none-match"] || req.headers["if-modified-since"]) {
        res.writeHead(304, { etag: '"v1"', ...state.sessionRespHeaders });
        res.end();
        return;
      }
      res.writeHead(200, {
        "Content-Type": "application/json",
        etag: '"v1"',
        "last-modified": "Fri, 18 Dec 2026 00:00:00 GMT",
        ...state.sessionRespHeaders,
      });
      res.end(JSON.stringify(state.sessionBody));
      return;
    }

    if (req.method === "POST" && /^\/v1\/sessions\/[^/]+\/turns$/.test(req.url)) {
      state.upstreamTurnHits += 1;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ id: "upstream-native-turn" }));
      return;
    }

    if (req.method === "POST" && req.url === "/v1/turns/native-123:cancel") {
      state.upstreamNativeCancels += 1;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, canceled: true, source: "upstream" }));
      return;
    }

    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ code: "NOT_FOUND" }));
  });

  await new Promise((resolve) => upstreamServer.listen(0, "127.0.0.1", resolve));
  const upstreamPort = upstreamServer.address().port;

  const desktopApi = {
    listOperations: async () => {
      if (!state.listOpsAllowed) {
        throw Object.assign(new Error("Desktop control not granted"), {
          code: "PERMISSION_DENIED",
        });
      }
      return ["agent/prompt", "agent/getStatus", "session/getScratchPath"];
    },
    invoke: async ({ operation, args }) => {
      if (operation === "agent/getStatus") {
        return state.getStatusHandler(args[0]);
      }
      if (operation === "agent/prompt") {
        return state.promptHandler(args[0]);
      }
      if (operation === "session/getScratchPath") {
        return state.scratchHandler(args[0]);
      }
      throw Object.assign(new Error(`Unknown operation ${operation}`), { code: "UNSUPPORTED" });
    },
  };

  const dispatcher = createDesktopTurnDispatcher({
    getUpstream: () => ({ enabled: true, host: "127.0.0.1", port: upstreamPort }),
    isEnabled: () => state.enabled,
    desktopApi,
    eventsApi: events,
    desktopDataDir: tmpDir,
    pollIntervalMs: opts.pollIntervalMs ?? 80,
    jsonBodyTimeoutMs: opts.jsonBodyTimeoutMs ?? 5000,
    multipartBodyTimeoutMs: opts.multipartBodyTimeoutMs ?? 5000,
    log: SILENT_LOG,
  });

  const sessionKey = "unit-test-session-key";
  const publicPin = "12345678";
  const proxy = await createPocketProxy({
    port: 0,
    host: "127.0.0.1",
    getUpstream: () => ({ enabled: true, host: "127.0.0.1", port: upstreamPort }),
    auth: {
      getPublicPin: () => publicPin,
      getLanPin: () => "87654321",
      isLanPinEnabled: () => false,
      getSessionKey: () => sessionKey,
    },
    desktopTurnDispatcher: dispatcher,
  });

  t.after(async () => {
    await dispatcher.dispose();
    await proxy.close();
    await new Promise((resolve) => upstreamServer.close(resolve));
    await fsp.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
  });

  const pubCookie = `${POCKET_COOKIE}=${computeAuthCookie("public", publicPin, sessionKey)}`;
  const authHeaders = {
    host: "pi.example.com",
    cookie: `${pubCookie}; pi_lan=valid`,
    "x-csrf-token": state.meBody.csrf,
  };

  return {
    tmpDir,
    events,
    state,
    upstreamPort,
    dispatcher,
    proxy,
    pubCookie,
    authHeaders,
  };
}

describe("desktop-turn pure helpers & host result adapters", () => {
  it("validates sessionId, filenames, image magic, error extraction & host result unwrapping", () => {
    assert.equal(isValidSessionId("sess-123_abc"), true);
    assert.equal(isValidSessionId(""), false);
    assert.equal(isValidSessionId("."), false);
    assert.equal(isValidSessionId(".."), false);
    assert.equal(isValidSessionId("a/b"), false);
    assert.equal(isValidSessionId("a\\b"), false);
    assert.equal(isValidSessionId("C:drive"), false);
    assert.equal(isValidSessionId("bad\x00id"), false);
    assert.equal(isValidSessionId("x".repeat(129)), false);
    assert.equal(isValidSessionId("x".repeat(128)), true);

    assert.equal(validateAttachmentFilename("photo.png"), true);
    assert.equal(validateAttachmentFilename("报表.pdf"), true);
    assert.equal(validateAttachmentFilename("../evil.txt"), false);
    assert.equal(validateAttachmentFilename("a:b.txt"), false);
    assert.equal(validateAttachmentFilename("bidi\u202ename.txt"), false);
    assert.equal(sanitizeAttachmentFilename("CON.txt"), "file.txt");
    assert.equal(sanitizeAttachmentFilename("my photo (1).PNG"), "my_photo_1.png");

    assert.deepEqual(probeImageMagic(PNG_BYTES), { kind: "image", ext: ".png", mimeType: "image/png" });
    assert.deepEqual(probeImageMagic(JPEG_BYTES), { kind: "image", ext: ".jpg", mimeType: "image/jpeg" });
    assert.deepEqual(probeImageMagic(GIF_BYTES), { kind: "image", ext: ".gif", mimeType: "image/gif" });
    assert.deepEqual(probeImageMagic(WEBP_BYTES), { kind: "image", ext: ".webp", mimeType: "image/webp" });
    assert.equal(probeImageMagic(Buffer.from("plain text")), null);

    // Real nested PI-Desktop agent/getStatus shapes + wrapped envelopes
    assert.equal(isAgentStatusRunning({ status: { sessionId: "s1", isRunning: true } }, "s1"), true);
    assert.equal(isAgentStatusRunning({ status: { sessionId: "s2", isRunning: true } }, "s1"), false);
    assert.equal(
      isAgentStatusRunning({ ok: true, result: { status: { sessionId: "s1", isRunning: true } } }, "s1"),
      true
    );
    assert.equal(isAgentStatusRunning({ isRunning: true }, "s1"), true);
    assert.equal(isAgentStatusRunning({ status: { sessionId: "s1", isRunning: false } }, "s1"), false);

    assert.deepEqual(unwrapDesktopResult({ ok: true, result: { turnId: "t-1" } }), { turnId: "t-1" });
    assert.deepEqual(unwrapDesktopResult({ ok: true, data: { path: "/tmp/s1" } }), { path: "/tmp/s1" });
    assert.throws(
      () => unwrapDesktopResult({ ok: false, error: { code: "AGENT_BUSY", message: "running" } }),
      (err) => err.code === "AGENT_BUSY"
    );

    // IPC serialized errors with generic code or nested fields
    assert.equal(
      extractErrorCode({ code: "PLUGIN_API_FAILED", message: "IPC failed: AGENT_BUSY" }),
      "AGENT_BUSY"
    );
    assert.equal(
      extractErrorCode(new Error("invoke failed (MODEL_NOT_CONFIGURED)")),
      "MODEL_NOT_CONFIGURED"
    );
    assert.equal(
      extractErrorCode({ data: { errorCode: "IDEMPOTENCY_CONFLICT" }, code: "UNKNOWN" }),
      "IDEMPOTENCY_CONFLICT"
    );
    assert.deepEqual(
      mapDesktopErrorToLanError(new Error("Remote error: MODEL_NOT_CONFIGURED")),
      { status: 409, code: "MODEL_NOT_CONFIGURED" }
    );
  });

  it("parses multipart with boundary-prefix collisions inside content and RFC 2046 trailing whitespace", () => {
    const boundary = "----BoundXYZ";
    const trickyContent = Buffer.from(
      `line1\r\n--${boundary}not-end\r\nline2\r\n--${boundary}--extra\r\nline3`,
      "utf8"
    );
    const body = buildMultipart(
      boundary,
      [
        { name: "text", data: "tricky payload" },
        { name: "queue", data: "0" },
        { name: "files", filename: "tricky.txt", contentType: "text/plain", data: trickyContent },
      ],
      { trailingLws: "  \t " }
    );

    const parts = parseMultipartFormData(body, `multipart/form-data; boundary="${boundary}"`);
    assert.equal(parts.length, 3);
    assert.equal(parts[0].data.toString("utf8"), "tricky payload");
    assert.equal(parts[1].data.toString("utf8"), "0");
    assert.equal(parts[2].filename, "tricky.txt");
    assert.equal(Buffer.compare(parts[2].data, trickyContent), 0);
  });
});

describe("desktop-turn proxy & security gates", () => {
  it("1. JSON turn dispatch happy path invokes agent/prompt WITHOUT permissionMode", async (t) => {
    const h = await setupHarness(t);

    const res = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: "/v1/sessions/s1/turns",
      headers: { ...h.authHeaders, "content-type": "application/json" },
      body: JSON.stringify({ text: "  hello desktop  " }),
    });

    assert.equal(res.status, 200);
    assert.deepEqual(res.json, { id: "desk-turn-1" });
    assert.equal(h.state.upstreamTurnHits, 0);
    assert.equal(h.state.promptCalls.length, 1);
    assert.deepEqual(h.state.promptCalls[0], { sessionId: "s1", content: "hello desktop" });
    assert.equal("permissionMode" in h.state.promptCalls[0], false);
  });

  it("2. Enforces PIN, /v1/me, CSRF, chat permission, readOnly/archived/canSelectModel, and invalid sessionId", async (t) => {
    const h = await setupHarness(t);
    await h.dispatcher.probeDesktopControl();

    // Missing PIN -> 401 before dispatcher
    const rNoPin = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: "/v1/sessions/s1/turns",
      headers: {
        host: "pi.example.com",
        cookie: "pi_lan=valid",
        "x-csrf-token": h.state.meBody.csrf,
        "content-type": "application/json",
      },
      body: JSON.stringify({ text: "no pin" }),
    });
    assert.equal(rNoPin.status, 401);
    assert.equal(rNoPin.json.error, "POCKET_AUTH_REQUIRED");

    // Wrong PIN -> 401
    const rBadPin = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: "/v1/sessions/s1/turns",
      headers: {
        host: "pi.example.com",
        cookie: `${POCKET_COOKIE}=wrongvalue; pi_lan=valid`,
        "x-csrf-token": h.state.meBody.csrf,
        "content-type": "application/json",
      },
      body: JSON.stringify({ text: "bad pin" }),
    });
    assert.equal(rBadPin.status, 401);

    // Invalid /v1/me (missing pi_lan cookie) -> 401
    const rNoLan = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: "/v1/sessions/s1/turns",
      headers: {
        host: "pi.example.com",
        cookie: h.pubCookie,
        "x-csrf-token": h.state.meBody.csrf,
        "content-type": "application/json",
      },
      body: JSON.stringify({ text: "no lan" }),
    });
    assert.equal(rNoLan.status, 401);
    assert.equal(rNoLan.json.code, "UNAUTHORIZED");

    // Missing/wrong CSRF -> 403 CSRF
    const rBadCsrf = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: "/v1/sessions/s1/turns",
      headers: { ...h.authHeaders, "x-csrf-token": "wrong", "content-type": "application/json" },
      body: JSON.stringify({ text: "bad csrf" }),
    });
    assert.equal(rBadCsrf.status, 403);
    assert.equal(rBadCsrf.json.code, "CSRF");

    // access.chat === false -> 403 FORBIDDEN
    h.state.meBody.access.chat = false;
    const rNoChat = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: "/v1/sessions/s1/turns",
      headers: { ...h.authHeaders, "content-type": "application/json" },
      body: JSON.stringify({ text: "no chat" }),
    });
    assert.equal(rNoChat.status, 403);
    assert.equal(rNoChat.json.code, "FORBIDDEN");
    h.state.meBody.access.chat = true;

    // readOnly / archived / canSelectModel === false -> 409
    h.state.sessionBody.session.readOnly = true;
    const rRo = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: "/v1/sessions/s1/turns",
      headers: { ...h.authHeaders, "content-type": "application/json" },
      body: JSON.stringify({ text: "ro" }),
    });
    assert.equal(rRo.status, 409);
    assert.equal(rRo.json.code, "READ_ONLY");
    h.state.sessionBody.session.readOnly = false;

    h.state.sessionBody.session.archived = true;
    const rArch = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: "/v1/sessions/s1/turns",
      headers: { ...h.authHeaders, "content-type": "application/json" },
      body: JSON.stringify({ text: "arch" }),
    });
    assert.equal(rArch.status, 409);
    assert.equal(rArch.json.code, "ARCHIVED");
    h.state.sessionBody.session.archived = false;

    h.state.sessionBody.canSelectModel = false;
    const rNoModel = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: "/v1/sessions/s1/turns",
      headers: { ...h.authHeaders, "content-type": "application/json" },
      body: JSON.stringify({ text: "no model" }),
    });
    assert.equal(rNoModel.status, 409);
    assert.equal(rNoModel.json.code, "READ_ONLY");
    h.state.sessionBody.canSelectModel = true;

    // Invalid sessionId ("..", "%2e%2e", encoded slash "a%2Fb") -> 400 INVALID_ARGUMENT with zero upstream/fs access
    const getsBefore = h.state.upstreamSessionGets.length;
    for (const badPath of [
      "/v1/sessions/../turns",
      "/v1/sessions/%2e%2e/turns",
      "/v1/sessions/a%2Fb/turns",
      "/v1/sessions/C%3Aevil/turns",
    ]) {
      const rBadSid = await httpReq({
        port: h.proxy.port,
        method: "POST",
        reqPath: badPath,
        headers: { ...h.authHeaders, "content-type": "application/json" },
        body: JSON.stringify({ text: "traversal" }),
      });
      assert.equal(rBadSid.status, 400, `Expected 400 for ${badPath}`);
      assert.equal(rBadSid.json.code, "INVALID_ARGUMENT");
    }
    assert.equal(h.state.upstreamSessionGets.length, getsBefore);
    assert.equal(h.state.scratchCalls, 0);
    assert.equal(h.state.promptCalls.length, 0);
  });

  it("3. Handles real nested agent/getStatus, stale conv snapshot, wrapped/missing-turnId responses & IPC errors", async (t) => {
    const h = await setupHarness(t);

    // 3a. Nested { status: { sessionId, isRunning: true } } -> 409 BUSY (queue: false) or enqueue (queue: true)
    h.state.getStatusHandler = async (sessionId) => ({
      status: { sessionId, isRunning: true, currentTurnId: "running-1" },
    });
    const rBusy = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: "/v1/sessions/s1/turns",
      headers: { ...h.authHeaders, "content-type": "application/json" },
      body: JSON.stringify({ text: "while busy", queue: false }),
    });
    assert.equal(rBusy.status, 409);
    assert.equal(rBusy.json.code, "BUSY");

    // 3b. Stale conv.activeTurnId truthy, but live agent/getStatus says isRunning: false -> dispatches!
    h.state.sessionBody.activeTurnId = "stale-turn-id";
    h.state.getStatusHandler = async (sessionId) => ({
      status: { sessionId, isRunning: false, currentTurnId: null },
    });
    h.state.promptHandler = async (arg) => {
      h.state.promptCalls.push(arg);
      return { ok: true, result: { turnId: "wrapped-turn-77" } };
    };
    const rUnwrapped = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: "/v1/sessions/s1/turns",
      headers: { ...h.authHeaders, "content-type": "application/json" },
      body: JSON.stringify({ text: "after slow upload" }),
    });
    assert.equal(rUnwrapped.status, 200);
    assert.deepEqual(rUnwrapped.json, { id: "wrapped-turn-77" });
    h.state.sessionBody.activeTurnId = null;

    // 3c. agent/prompt resolves cleanly without turnId -> keeps staged batchDir & synthesizes pocket-turn-* ID
    h.state.promptHandler = async (arg) => {
      h.state.promptCalls.push(arg);
      return { ok: true, result: { accepted: true } };
    };
    const uuid = "11111111-2222-4333-8444-555555555555";
    const boundary = "----SynthBound";
    const mp = buildMultipart(boundary, [
      { name: "text", data: "missing turnId" },
      { name: "queue", data: "0" },
      { name: "files", filename: "keep.txt", contentType: "text/plain", data: "keep me on disk" },
    ]);
    const rSynth = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: "/v1/sessions/s1/turns",
      headers: {
        ...h.authHeaders,
        "content-type": `multipart/form-data; boundary=${boundary}`,
        "idempotency-key": uuid,
      },
      body: mp,
    });
    assert.equal(rSynth.status, 200);
    assert.ok(rSynth.json.id.startsWith("pocket-turn-"));
    const stagedPath = h.state.promptCalls.at(-1).attachments[0].path;
    assert.equal(fs.existsSync(stagedPath), true);

    // 3d. Wrapped { ok: false, error: { code: "AGENT_BUSY" } } enqueues cleanly when queue: true
    h.state.promptHandler = async () => ({
      ok: false,
      error: { code: "AGENT_BUSY", message: "already running" },
    });
    const rEnq = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: "/v1/sessions/s1/turns",
      headers: { ...h.authHeaders, "content-type": "application/json" },
      body: JSON.stringify({ text: "enqueue on ok:false", queue: true }),
    });
    assert.equal(rEnq.status, 200);
    assert.ok(rEnq.json.id.startsWith("pocket-q-"));

    // Cancel that queued entry before testing IPC error mapping on idle session
    await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: `/v1/turns/${encodeURIComponent(rEnq.json.id)}:cancel`,
      headers: { ...h.authHeaders, "content-type": "application/json" },
      body: JSON.stringify({ sessionId: "s1" }),
    });

    // 3e. IPC-serialized error message containing MODEL_NOT_CONFIGURED / AGENT_BUSY
    h.state.promptHandler = async () => {
      throw Object.assign(new Error("Host RPC failed: MODEL_NOT_CONFIGURED"), {
        code: "PLUGIN_API_FAILED",
      });
    };
    const rModelErr = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: "/v1/sessions/s1/turns",
      headers: { ...h.authHeaders, "content-type": "application/json" },
      body: JSON.stringify({ text: "ipc model err" }),
    });
    assert.equal(rModelErr.status, 409);
    assert.equal(rModelErr.json.code, "MODEL_NOT_CONFIGURED");

    h.state.promptHandler = async () => {
      throw new Error("IPC error: AGENT_BUSY while starting turn");
    };
    const rBusyErr = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: "/v1/sessions/s1/turns",
      headers: { ...h.authHeaders, "content-type": "application/json" },
      body: JSON.stringify({ text: "ipc busy err", queue: false }),
    });
    assert.equal(rBusyErr.status, 409);
    assert.equal(rBusyErr.json.code, "BUSY");
  });

  it("4. Multipart uploads, magic detection, collision/LWS, validation limits, aborted & stalled upload recovery", async (t) => {
    const h = await setupHarness(t, { multipartBodyTimeoutMs: 120 });

    // 4a. Valid PNG (spoofed .jpg name) + generic text file with boundary-prefix collision & trailing LWS
    const boundary = "----UploadBound77";
    const uuid = "22222222-3333-4444-8555-666666666666";
    const collisionText = `hello\r\n--${boundary}not-end\r\nworld`;
    const mpValid = buildMultipart(
      boundary,
      [
        { name: "text", data: "analyze files" },
        { name: "queue", data: "0" },
        { name: "files", filename: "spoofed.jpg", contentType: "application/octet-stream", data: PNG_BYTES },
        { name: "files", filename: "notes.txt", contentType: "text/plain", data: collisionText },
      ],
      { trailingLws: " \t" }
    );
    const rOk = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: "/v1/sessions/s1/turns",
      headers: {
        ...h.authHeaders,
        "content-type": `multipart/form-data; boundary=${boundary}`,
        "idempotency-key": uuid,
      },
      body: mpValid,
    });
    assert.equal(rOk.status, 200);
    const call = h.state.promptCalls.at(-1);
    assert.equal(call.messageId, uuid);
    assert.equal(call.attachments.length, 2);
    assert.equal(call.attachments[0].kind, "image");
    assert.equal(call.attachments[0].mimeType, "image/png");
    assert.ok(call.attachments[0].path.endsWith("1-spoofed.png"));
    assert.equal(Buffer.compare(fs.readFileSync(call.attachments[0].path), PNG_BYTES), 0);
    assert.equal(call.attachments[1].kind, "file");
    assert.equal(call.attachments[1].mimeType, "text/plain");
    assert.equal(fs.readFileSync(call.attachments[1].path, "utf8"), collisionText);

    // 4b. Bad filenames -> 400 ATTACHMENT_NAME
    for (const badName of ["../evil.txt", "a:b.txt"]) {
      const mpBadName = buildMultipart(boundary, [
        { name: "text", data: "" },
        { name: "queue", data: "0" },
        { name: "files", filename: badName, data: "x" },
      ]);
      const r = await httpReq({
        port: h.proxy.port,
        method: "POST",
        reqPath: "/v1/sessions/s1/turns",
        headers: {
          ...h.authHeaders,
          "content-type": `multipart/form-data; boundary=${boundary}`,
          "idempotency-key": "33333333-3333-4333-8333-333333333333",
        },
        body: mpBadName,
      });
      assert.equal(r.status, 400);
      assert.equal(r.json.code, "ATTACHMENT_NAME");
    }

    // 4c. Too many files -> 413 ATTACHMENT_LIMIT; Oversize JSON -> 413 PAYLOAD_TOO_LARGE + Connection: close
    const mp6 = buildMultipart(boundary, [
      { name: "text", data: "" },
      { name: "queue", data: "0" },
      ...Array.from({ length: 6 }, (_, i) => ({ name: "files", filename: `f${i}.txt`, data: "x" })),
    ]);
    const r6 = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: "/v1/sessions/s1/turns",
      headers: {
        ...h.authHeaders,
        "content-type": `multipart/form-data; boundary=${boundary}`,
        "idempotency-key": "44444444-4444-4444-8444-444444444444",
      },
      body: mp6,
    });
    assert.equal(r6.status, 413);
    assert.equal(r6.json.code, "ATTACHMENT_LIMIT");

    const rOversize = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: "/v1/sessions/s1/turns",
      headers: { ...h.authHeaders, "content-type": "application/json" },
      body: JSON.stringify({ text: "ok", pad: "a".repeat(305 * 1024) }),
    });
    assert.equal(rOversize.status, 413);
    assert.equal(rOversize.json.code, "PAYLOAD_TOO_LARGE");
    assert.equal(String(rOversize.headers.connection || "").toLowerCase(), "close");

    // 4d. Aborted multipart upload sockets mid-body (3 times > MAX_CONCURRENT_UPLOADS=2) must NOT leak activeUploads!
    for (let i = 0; i < 3; i++) {
      await new Promise((resolve) => {
        const sock = net.connect(h.proxy.port, "127.0.0.1", () => {
          const partial =
            `POST /v1/sessions/s1/turns HTTP/1.1\r\n` +
            `Host: pi.example.com\r\n` +
            `Cookie: ${h.authHeaders.cookie}\r\n` +
            `X-CSRF-Token: ${h.authHeaders["x-csrf-token"]}\r\n` +
            `Idempotency-Key: 55555555-5555-4555-8555-55555555555${i}\r\n` +
            `Content-Type: multipart/form-data; boundary=${boundary}\r\n` +
            `Content-Length: 50000\r\n` +
            `\r\n` +
            `--${boundary}\r\npartial-upload-data`;
          sock.write(partial, () => {
            setTimeout(() => {
              sock.destroy();
            }, 30);
          });
        });
        sock.on("close", resolve);
        sock.on("error", () => {});
      });
    }
    await new Promise((r) => setTimeout(r, 60));

    // 4e. Stalled multipart upload hits timeout -> 408 REQUEST_TIMEOUT and releases slot cleanly
    const rTimeout = await new Promise((resolve, reject) => {
      const req = http.request(
        {
          host: "127.0.0.1",
          port: h.proxy.port,
          method: "POST",
          path: "/v1/sessions/s1/turns",
          headers: {
            ...h.authHeaders,
            "content-type": `multipart/form-data; boundary=${boundary}`,
            "idempotency-key": "66666666-6666-4666-8666-666666666666",
            "content-length": "4096",
          },
          agent: false,
        },
        (res) => {
          const chunks = [];
          res.on("data", (c) => chunks.push(c));
          res.on("end", () => {
            resolve({
              status: res.statusCode,
              json: JSON.parse(Buffer.concat(chunks).toString("utf8")),
            });
          });
        }
      );
      req.on("error", reject);
      req.write(`--${boundary}\r\nstalled-chunk`);
      // Intentionally never end() to trigger multipartBodyTimeoutMs
    });
    assert.equal(rTimeout.status, 408);
    assert.equal(rTimeout.json.code, "REQUEST_TIMEOUT");

    // Subsequent upload MUST succeed (not 429 UPLOAD_BUSY!)
    const mpAfterAborts = buildMultipart(boundary, [
      { name: "text", data: "recovered" },
      { name: "queue", data: "0" },
      { name: "files", filename: "ok.txt", data: "after recovery" },
    ]);
    const rRecovered = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: "/v1/sessions/s1/turns",
      headers: {
        ...h.authHeaders,
        "content-type": `multipart/form-data; boundary=${boundary}`,
        "idempotency-key": "77777777-7777-4777-8777-777777777777",
      },
      body: mpAfterAborts,
    });
    assert.equal(rRecovered.status, 200);
  });

  it("5. Enforces idempotency replay (zero duplicate prompt/staging) and 409 CONFLICT on payload mismatch", async (t) => {
    const h = await setupHarness(t);

    // JSON replay + conflict
    const r1 = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: "/v1/sessions/s1/turns",
      headers: {
        ...h.authHeaders,
        "content-type": "application/json",
        "idempotency-key": "idem_json_key_001",
      },
      body: JSON.stringify({ text: "same payload" }),
    });
    assert.equal(r1.status, 200);
    assert.equal(h.state.promptCalls.length, 1);

    const r2 = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: "/v1/sessions/s1/turns",
      headers: {
        ...h.authHeaders,
        "content-type": "application/json",
        "idempotency-key": "idem_json_key_001",
      },
      body: JSON.stringify({ text: "same payload" }),
    });
    assert.equal(r2.status, 200);
    assert.deepEqual(r2.json, r1.json);
    assert.equal(h.state.promptCalls.length, 1);

    const rConflict = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: "/v1/sessions/s1/turns",
      headers: {
        ...h.authHeaders,
        "content-type": "application/json",
        "idempotency-key": "idem_json_key_001",
      },
      body: JSON.stringify({ text: "changed payload" }),
    });
    assert.equal(rConflict.status, 409);
    assert.equal(rConflict.json.code, "CONFLICT");

    // Multipart replay must NOT invoke session/getScratchPath a second time
    const boundary = "----IdemMp";
    const uuid = "88888888-8888-4888-8888-888888888888";
    const mp = buildMultipart(boundary, [
      { name: "text", data: "mp once" },
      { name: "queue", data: "0" },
      { name: "files", filename: "a.txt", data: "hello" },
    ]);
    const rMp1 = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: "/v1/sessions/s1/turns",
      headers: {
        ...h.authHeaders,
        "content-type": `multipart/form-data; boundary=${boundary}`,
        "idempotency-key": uuid,
      },
      body: mp,
    });
    assert.equal(rMp1.status, 200);
    assert.equal(h.state.scratchCalls, 1);

    const rMp2 = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: "/v1/sessions/s1/turns",
      headers: {
        ...h.authHeaders,
        "content-type": `multipart/form-data; boundary=${boundary}`,
        "idempotency-key": uuid,
      },
      body: mp,
    });
    assert.equal(rMp2.status, 200);
    assert.deepEqual(rMp2.json, rMp1.json);
    assert.equal(h.state.scratchCalls, 1);
  });

  it("6. Queueing, GET /v1/sessions/:id merge (strips 304/keeps Set-Cookie Secure), cancel, disable toggle & FIFO drain", async (t) => {
    const h = await setupHarness(t, { pollIntervalMs: 60 });

    let running = true;
    h.state.getStatusHandler = async (sessionId) => ({
      status: { sessionId, isRunning: running },
    });

    // Enqueue multipart turn #1 and JSON turns #2, #3 while busy
    const boundary = "----QueueMp";
    const mp1 = buildMultipart(boundary, [
      { name: "text", data: "queued-1-with-file" },
      { name: "queue", data: "1" },
      { name: "files", filename: "doc.txt", contentType: "text/plain", data: "queued file" },
    ]);
    const rQ1 = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: "/v1/sessions/s1/turns",
      headers: {
        ...h.authHeaders,
        "content-type": `multipart/form-data; boundary=${boundary}`,
        "idempotency-key": "99999999-9999-4999-8999-999999999999",
      },
      body: mp1,
    });
    assert.equal(rQ1.status, 200);
    assert.ok(rQ1.json.id.startsWith("pocket-q-"));

    // Verify staged batch dir exists before cancel
    const scratchS1 = path.join(h.tmpDir, "scratch", "s1");
    assert.equal(fs.readdirSync(scratchS1).length, 1);

    const rQ2 = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: "/v1/sessions/s1/turns",
      headers: { ...h.authHeaders, "content-type": "application/json" },
      body: JSON.stringify({ text: "queued-2-fifo", queue: true }),
    });
    assert.equal(rQ2.status, 200);

    const rQ3 = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: "/v1/sessions/s1/turns",
      headers: { ...h.authHeaders, "content-type": "application/json" },
      body: JSON.stringify({ text: "queued-3-fifo", queue: true }),
    });
    assert.equal(rQ3.status, 200);

    // GET /v1/sessions/s1 with If-None-Match + X-Forwarded-Proto: https
    // Must strip If-None-Match (no 304!), merge local queue without `path`, and upgrade Set-Cookie with `; Secure`!
    h.state.sessionRespHeaders = {
      "set-cookie": "pi_lan=refreshed; Path=/; HttpOnly; SameSite=Lax",
      vary: "Cookie",
    };
    const rMerged = await httpReq({
      port: h.proxy.port,
      method: "GET",
      reqPath: "/v1/sessions/s1",
      headers: {
        ...h.authHeaders,
        "if-none-match": '"v1"',
        "if-modified-since": "Fri, 18 Dec 2026 00:00:00 GMT",
        "x-forwarded-proto": "https",
      },
    });
    assert.equal(rMerged.status, 200);
    assert.equal(rMerged.headers.vary, "Cookie");
    assert.ok(
      Array.isArray(rMerged.headers["set-cookie"]) &&
        rMerged.headers["set-cookie"].some((c) => /pi_lan=refreshed/.test(c) && /;\s*Secure\b/i.test(c))
    );
    assert.equal(rMerged.json.queue.length, 3);
    assert.equal(rMerged.json.queue[0].id, rQ1.json.id);
    assert.equal(rMerged.json.queue[0].attachments.length, 1);
    assert.equal("path" in rMerged.json.queue[0].attachments[0], false);

    // Non-200 passthrough (204) must NOT emit Content-Length
    h.state.sessionRespStatus = 204;
    const r204 = await httpReq({
      port: h.proxy.port,
      method: "GET",
      reqPath: "/v1/sessions/s1",
      headers: h.authHeaders,
    });
    assert.equal(r204.status, 204);
    assert.equal(r204.headers["content-length"], undefined);
    h.state.sessionRespStatus = 200;

    // Native cancel (non-pocket-q-*) passes through untouched to upstream
    const rNativeCancel = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: "/v1/turns/native-123:cancel",
      headers: { ...h.authHeaders, "content-type": "application/json" },
      body: JSON.stringify({ sessionId: "s1" }),
    });
    assert.equal(rNativeCancel.status, 200);
    assert.equal(rNativeCancel.json.source, "upstream");
    assert.equal(h.state.upstreamNativeCancels, 1);

    // Disable inheritDesktopPermissions while turns are queued!
    h.state.enabled = false;
    running = false;

    // Emit session:turnEnded & wait > 2 poll intervals -> MUST NOT invoke agent/prompt while disabled!
    h.events.emit("session:turnEnded", { sessionId: "s1" });
    await new Promise((r) => setTimeout(r, 150));
    assert.equal(h.state.promptCalls.length, 0);
    assert.equal(h.dispatcher.getStatus().queuedCount, 3);

    // While disabled: GET /v1/sessions/s1 STILL shows queued turns!
    const rVisibleWhileDisabled = await httpReq({
      port: h.proxy.port,
      method: "GET",
      reqPath: "/v1/sessions/s1",
      headers: h.authHeaders,
    });
    assert.equal(rVisibleWhileDisabled.status, 200);
    assert.equal(rVisibleWhileDisabled.json.queue.length, 3);

    // While disabled: POST /v1/turns/pocket-q-...:cancel STILL cancels queued turn & cleans up batchDir!
    const rCancelQ1 = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: `/v1/turns/${encodeURIComponent(rQ1.json.id)}:cancel`,
      headers: { ...h.authHeaders, "content-type": "application/json" },
      body: JSON.stringify({ sessionId: "s1" }),
    });
    assert.equal(rCancelQ1.status, 200);
    assert.deepEqual(rCancelQ1.json, { ok: true, canceled: true });
    assert.equal(fs.readdirSync(scratchS1).length, 0);
    assert.equal(h.dispatcher.getStatus().queuedCount, 2);

    // While disabled: new POST /v1/sessions/s1/turns flows through to upstream
    const rPassThrough = await httpReq({
      port: h.proxy.port,
      method: "POST",
      reqPath: "/v1/sessions/s1/turns",
      headers: { ...h.authHeaders, "content-type": "application/json" },
      body: JSON.stringify({ text: "goes to upstream" }),
    });
    assert.equal(rPassThrough.status, 200);
    assert.equal(rPassThrough.json.id, "upstream-native-turn");
    assert.equal(h.state.upstreamTurnHits, 1);

    // Re-enable + kickDrain(): drains queued-2 first; hold agent running until turnEnded for queued-3 (FIFO)
    let holdRunningAfterDispatch = true;
    let busyOnceOnDrain = true;
    h.state.promptHandler = async (arg) => {
      if (busyOnceOnDrain) {
        busyOnceOnDrain = false;
        return { ok: false, error: { code: "AGENT_BUSY", message: "transient busy during drain" } };
      }
      h.state.promptCalls.push(arg);
      if (holdRunningAfterDispatch) running = true;
      return { ok: true, result: { turnId: `drained-${h.state.promptCalls.length}` } };
    };
    h.state.enabled = true;
    h.dispatcher.kickDrain();

    await waitFor(() => h.state.promptCalls.length === 1);
    assert.equal(h.state.promptCalls[0].content, "queued-2-fifo");
    assert.equal(h.dispatcher.getStatus().queuedCount, 1);

    // Emit session:turnEnded -> drains queued-3 in FIFO order!
    running = false;
    holdRunningAfterDispatch = false;
    h.events.emit("session:turnEnded", { sessionId: "s1" });

    await waitFor(() => h.state.promptCalls.length === 2);
    assert.equal(h.state.promptCalls[1].content, "queued-3-fifo");
    assert.equal(h.dispatcher.getStatus().queuedCount, 0);
  });
});

describe("SettingsStore _writeChain recovery", () => {
  it("7. Recovers cleanly after a transient rename failure without poisoning future writes", async (t) => {
    const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "pi-pocket-settings-wc-"));
    t.after(() => fsp.rm(tmpDir, { recursive: true, force: true }).catch(() => {}));

    const store = new SettingsStore(tmpDir);
    store.loadSync();

    const origRename = fsp.rename;
    let failOnce = true;
    fsp.rename = async (...args) => {
      if (failOnce) {
        failOnce = false;
        throw Object.assign(new Error("transient lock"), { code: "EPERM" });
      }
      return origRename.apply(fsp, args);
    };
    t.after(() => {
      fsp.rename = origRename;
    });

    await assert.rejects(
      () => store.update({ inheritDesktopPermissions: false }),
      (err) => err.code === "EPERM"
    );

    // Subsequent update MUST succeed and persist!
    const next = await store.update({ inheritDesktopPermissions: false, compressionEnabled: false });
    assert.equal(next.inheritDesktopPermissions, false);
    assert.equal(next.compressionEnabled, false);

    const raw = JSON.parse(fs.readFileSync(path.join(tmpDir, "pocket-config.json"), "utf8"));
    assert.equal(raw.inheritDesktopPermissions, false);
    assert.equal(raw.compressionEnabled, false);
  });
});

describe("createPocketService desktopDispatch integration", () => {
  it("8. Reports desktopDispatch states, triggers kickDrain on updateSettings, and cleans up on dispose()", async (t) => {
    const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "pi-pocket-svc-int-"));
    t.after(() => fsp.rm(tmpDir, { recursive: true, force: true }).catch(() => {}));

    // Spin up a minimal upstream mock so we can enqueue a real turn through the service proxy
    const upstreamServer = http.createServer((req, res) => {
      if (req.url === "/v1/me") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ csrf: "svc-csrf", access: { chat: true, deviceId: "d-svc" } }));
        return;
      }
      if (req.url === "/v1/sessions/s-svc") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            session: { id: "s-svc", readOnly: false, archived: false },
            canSelectModel: true,
            activeTurnId: null,
            queue: [],
          })
        );
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise((r) => upstreamServer.listen(0, "127.0.0.1", r));
    const upstreamPort = upstreamServer.address().port;
    t.after(() => new Promise((r) => upstreamServer.close(r)));

    const lanConfigPath = path.join(tmpDir, "lan-webui.json");
    fs.writeFileSync(
      lanConfigPath,
      JSON.stringify({ enabled: true, binding: { address: "127.0.0.1", port: upstreamPort } }),
      "utf8"
    );
    const store = new SettingsStore(tmpDir);
    store.loadSync();
    const watcher = new UpstreamWatcher({
      configPath: lanConfigPath,
      getOverride: () => store.get().upstreamOverride,
    });
    let allowListOps = false;
    let agentRunning = true;
    const dispatched = [];
    const desktopApi = {
      listOperations: async () => {
        if (!allowListOps) {
          throw Object.assign(new Error("permission required"), { code: "PERMISSION_DENIED" });
        }
        return ["agent/prompt", "agent/getStatus", "session/getScratchPath"];
      },
      invoke: async ({ operation, args }) => {
        if (operation === "agent/getStatus") {
          return { status: { sessionId: args[0], isRunning: agentRunning } };
        }
        if (operation === "session/getScratchPath") {
          return { path: path.join(tmpDir, "scratch", args[0].sessionId) };
        }
        if (operation === "agent/prompt") {
          dispatched.push(args[0]);
          return { ok: true, result: { turnId: `svc-turn-${dispatched.length}` } };
        }
        throw Object.assign(new Error("unsupported"), { code: "UNSUPPORTED" });
      },
    };

    const events = new EventEmitter();
    const svc = createPocketService({
      settingsStore: store,
      upstreamWatcher: watcher,
      dataDir: tmpDir,
      desktopApi,
      eventsApi: events,
      desktopDataDir: tmpDir,
      internals: {
        createProxy: (opts) => createPocketProxy({ ...opts, port: 0 }),
        detectCloudflared: () => ({ found: false, path: "", source: "" }),
      },
      log: SILENT_LOG,
    });
    t.after(() => svc.dispose({ fast: true }).catch(() => {}));
    // 1. Permission denied state
    const snapDenied = await svc.getSnapshot();
    assert.equal(snapDenied.advanced.inheritDesktopPermissions, true);
    assert.deepEqual(snapDenied.desktopDispatch, {
      enabled: true,
      permissionGranted: false,
      active: false,
      pausedReason: "PERMISSION_DENIED",
      queuedCount: 0,
    });

    // 2. Permission granted -> active
    allowListOps = true;
    const snapActive = await svc.getSnapshot();
    assert.deepEqual(snapActive.desktopDispatch, {
      enabled: true,
      permissionGranted: true,
      active: true,
      pausedReason: "",
      queuedCount: 0,
    });

    // 3. Upstream override -> pausedReason: "upstream_override"
    await svc.updateSettings({ upstreamOverride: `http://127.0.0.1:${upstreamPort}` });
    const snapOverride = await svc.getSnapshot();
    assert.equal(snapOverride.desktopDispatch.active, false);
    assert.equal(snapOverride.desktopDispatch.pausedReason, "upstream_override");

    // 4. Disabled -> pausedReason: "disabled"
    await svc.updateSettings({ upstreamOverride: "", inheritDesktopPermissions: false });
    const snapDisabled = await svc.getSnapshot();
    assert.equal(snapDisabled.advanced.inheritDesktopPermissions, false);
    assert.equal(snapDisabled.desktopDispatch.enabled, false);
    assert.equal(snapDisabled.desktopDispatch.active, false);
    assert.equal(snapDisabled.desktopDispatch.pausedReason, "disabled");

    // 5. Re-enable, start proxy, enqueue a multipart turn while busy, disable, go idle, re-enable via updateSettings -> drains!
    await svc.updateSettings({ inheritDesktopPermissions: true });
    await svc.startProxy();
    const proxyPort = svc.getProxyPort();

    const boundary = "----SvcBound";
    const mp = buildMultipart(boundary, [
      { name: "text", data: "queued-for-service" },
      { name: "queue", data: "1" },
      { name: "files", filename: "staged.txt", data: "hello" },
    ]);
    const rQueued = await httpReq({
      port: proxyPort,
      method: "POST",
      reqPath: "/v1/sessions/s-svc/turns",
      headers: {
        host: `127.0.0.1:${proxyPort}`,
        cookie: "pi_lan=valid",
        "x-csrf-token": "svc-csrf",
        "content-type": `multipart/form-data; boundary=${boundary}`,
        "idempotency-key": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
      },
      body: mp,
    });
    assert.equal(rQueued.status, 200);
    assert.ok(rQueued.json.id.startsWith("pocket-q-"));

    const snapQueued = await svc.getSnapshot();
    assert.equal(snapQueued.desktopDispatch.queuedCount, 1);

    // Disable before agent goes idle -> should NOT drain
    await svc.updateSettings({ inheritDesktopPermissions: false });
    agentRunning = false;
    events.emit("session:turnEnded", { sessionId: "s-svc" });
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(dispatched.length, 0);

    // Re-enable via updateSettings -> immediately triggers kickDrain()!
    await svc.updateSettings({ inheritDesktopPermissions: true });
    await waitFor(() => dispatched.length === 1);
    assert.equal(dispatched[0].content, "queued-for-service");

    // Enqueue one more staged multipart item while busy, then call dispose() -> verifies staged dir cleanup!
    agentRunning = true;
    const mpDispose = buildMultipart(boundary, [
      { name: "text", data: "cleanup-on-dispose" },
      { name: "queue", data: "1" },
      { name: "files", filename: "orphan.txt", data: "dispose me" },
    ]);
    const rOrphan = await httpReq({
      port: proxyPort,
      method: "POST",
      reqPath: "/v1/sessions/s-svc/turns",
      headers: {
        host: `127.0.0.1:${proxyPort}`,
        cookie: "pi_lan=valid",
        "x-csrf-token": "svc-csrf",
        "content-type": `multipart/form-data; boundary=${boundary}`,
        "idempotency-key": "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff",
      },
      body: mpDispose,
    });
    assert.equal(rOrphan.status, 200);
    const scratchDir = path.join(tmpDir, "scratch", "s-svc");
    const dirsBeforeDispose = fs.readdirSync(scratchDir);
    assert.equal(dirsBeforeDispose.length, 2);

    await svc.dispose({ fast: true });
    // Orphan queued dir was deleted by dispose(); already-dispatched dir stays untouched
    assert.equal(fs.readdirSync(scratchDir).length, 1);
  });
});
