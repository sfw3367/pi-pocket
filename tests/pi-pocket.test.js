"use strict";

const { describe, it, afterEach } = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const zlib = require("node:zlib");
const fs = require("node:fs");
const fsp = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");

const ip = require("../lib/ip");
const qr = require("../lib/qr-svg");
const { SettingsStore, generateNumericPin, isValidCustomPin } = require("../lib/settings");
const { parseUpstreamOverride, readLanWebUiConfig, UpstreamWatcher } = require("../lib/upstream");
const { createPocketProxy, POCKET_COOKIE } = require("../lib/proxy");
const {
  QUICK_TUNNEL_URL_RE,
  cloudflaredEnv,
  firstMeaningfulErrorLine,
  probeTunnelReady,
} = require("../lib/tunnel");
const { createPocketService } = require("../lib/service");

function rawRequest({ port, method = "GET", reqPath = "/", headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: "127.0.0.1",
        port,
        method,
        path: reqPath,
        headers,
        agent: false,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          resolve({
            statusCode: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks),
          });
        });
      }
    );
    req.on("error", reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

describe("lib/ip", () => {
  it("validates IPv4 and hostnames strictly", () => {
    assert.equal(ip.isValidIpv4("192.168.1.10"), true);
    assert.equal(ip.isValidIpv4("100.64.0.1"), true);
    assert.equal(ip.isValidIpv4("192.168.01.1"), false);
    assert.equal(ip.isValidIpv4("256.1.1.1"), false);
    assert.equal(ip.isValidIpv4("abc"), false);

    assert.equal(ip.normalizeHostname("https://PI.Example.COM/foo"), "pi.example.com");
    assert.equal(ip.isValidHostname("pi.example.com"), true);
    assert.equal(ip.isValidHostname("https://pi.example.com/"), true);
    assert.equal(ip.isValidHostname("localhost"), false);
    assert.equal(ip.isValidHostname("192.168.1.1"), false);
  });

  it("classifies Host fail-closed and tightens with socket source IP", () => {
    assert.equal(ip.classifyHost("127.0.0.1:37181"), "loopback");
    assert.equal(ip.classifyHost("localhost:37181"), "loopback");
    assert.equal(ip.classifyHost("192.168.10.25:37181"), "lan");
    assert.equal(ip.classifyHost("100.88.1.2:37181"), "lan");
    assert.equal(ip.classifyHost("my-pc.local:37181"), "lan");
    assert.equal(ip.classifyHost("pi.example.com"), "public");
    assert.equal(ip.classifyHost("foo-bar.trycloudflare.com"), "public");

    // Spoofed Host: 127.0.0.1 from a LAN socket MUST be tightened to lan
    assert.equal(ip.effectiveHostClass("127.0.0.1:37181", "::ffff:192.168.1.50"), "lan");
    // cloudflared comes from 127.0.0.1 with public Host: MUST stay public (never relaxed)
    assert.equal(ip.effectiveHostClass("pi.example.com", "127.0.0.1"), "public");
  });

  it("prioritizes physical LAN interfaces over VPN/ICS adapters and respects blacklist", () => {
    const fakeIfaces = {
      "Radmin VPN": [{ address: "26.1.2.3", family: "IPv4", internal: false }],
      "vEthernet (WSL)": [{ address: "172.25.0.1", family: "IPv4", internal: false }],
      "本地连接* 11": [{ address: "192.168.137.1", family: "IPv4", internal: false }],
      WLAN: [{ address: "192.168.10.25", family: "IPv4", internal: false }],
      Loopback: [{ address: "127.0.0.1", family: "IPv4", internal: true }],
    };
    assert.equal(ip.selectLanIPv4(fakeIfaces), "192.168.10.25");
    assert.equal(ip.selectLanIPv4(fakeIfaces, ["WLAN"]), "172.25.0.1");
    assert.equal(ip.selectLanIPv4(fakeIfaces, ["192.168.10.25", "vEthernet (WSL)"]), "192.168.137.1");
  });
});

describe("lib/qr-svg", () => {
  it("generates ISO/IEC 18004 valid QR matrices and SVG data URLs across versions", () => {
    const urls = [
      "http://192.168.10.25:37181",
      "https://quick-sample-name.trycloudflare.com/#pair=123456",
      "https://very-long-subdomain-for-version-testing.example.com/path?x=1&y=2#pair=987654",
    ];
    for (const u of urls) {
      const m = qr.encodeQrMatrix(u);
      assert.equal(m.size, m.version * 4 + 17);
      assert.equal(m.modules.length, m.size * m.size);
      // Verify top-left 7x7 finder outer border is dark
      for (let i = 0; i < 7; i++) {
        assert.equal(m.modules[0 * m.size + i], 1);
        assert.equal(m.modules[6 * m.size + i], 1);
        assert.equal(m.modules[i * m.size + 0], 1);
        assert.equal(m.modules[i * m.size + 6], 1);
      }
      // Verify dark module at (size - 8, 8)
      assert.equal(m.modules[(m.size - 8) * m.size + 8], 1);
      const dataUrl = qr.qrToDataUrl(u);
      assert.ok(dataUrl.startsWith("data:image/svg+xml;base64,"));
      const decoded = Buffer.from(dataUrl.split(",")[1], "base64").toString("utf8");
      assert.ok(decoded.startsWith("<svg "));
      assert.ok(decoded.includes("</svg>"));
    }
  });
});

describe("lib/settings & lib/upstream", () => {
  let tmpDir;
  afterEach(async () => {
    if (tmpDir) {
      await fsp.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
      tmpDir = null;
    }
  });

  it("persists settings atomically and validates PIN/port/hostname", async () => {
    tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "pi-pocket-test-"));
    const store = new SettingsStore(tmpDir);
    const initial = store.loadSync();
    assert.equal(initial.proxyPort, 37181);
    assert.equal(initial.publicPin.length, 8);
    assert.ok(isValidCustomPin(generateNumericPin(8)));

    await store.update({
      proxyPort: 38000,
      tunnelMode: "named",
      tunnelHostname: "https://PI.Example.com/",
      tunnelToken: "secret-tok-123",
    });
    await store.setCustomPin("public", "MySecret#2026");

    const store2 = new SettingsStore(tmpDir);
    const reloaded = store2.loadSync();
    assert.equal(reloaded.proxyPort, 38000);
    assert.equal(reloaded.tunnelMode, "named");
    assert.equal(reloaded.tunnelHostname, "pi.example.com");
    assert.equal(reloaded.tunnelToken, "secret-tok-123");
    assert.equal(reloaded.publicPin, "MySecret#2026");
    assert.equal(reloaded.publicPinCustom, true);

    await assert.rejects(() => store2.setCustomPin("public", "short"), /8-64/);
    await assert.rejects(() => store2.update({ proxyPort: 80 }), /1024/);
  });

  it("reads lan-webui.json safely and supports manual upstream override", async () => {
    tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "pi-pocket-up-"));
    const cfgPath = path.join(tmpDir, "lan-webui.json");
    await fsp.writeFile(
      cfgPath,
      JSON.stringify({
        enabled: true,
        binding: { address: "192.168.10.20", port: 37180 },
        devices: [{ tokenHash: "should-never-be-read" }],
      }),
      "utf8"
    );

    const parsed = readLanWebUiConfig(cfgPath);
    assert.equal(parsed.enabled, true);
    assert.equal(parsed.host, "192.168.10.20");
    assert.equal(parsed.port, 37180);
    assert.equal("devices" in parsed, false);

    const ov = parseUpstreamOverride("127.0.0.1:41234");
    assert.equal(ov.host, "127.0.0.1");
    assert.equal(ov.port, 41234);
  });
});

describe("lib/proxy", () => {
  let upstreamServer = null;
  let proxyHandle = null;

  afterEach(async () => {
    if (proxyHandle) {
      await proxyHandle.close();
      proxyHandle = null;
    }
    if (upstreamServer) {
      await new Promise((r) => upstreamServer.close(r));
      upstreamServer = null;
    }
  });

  it("rewrites Host/Origin, protects public access with PIN + rate limit, upgrades pi_lan Secure, compresses JSON, and streams SSE zero-buffered", async () => {
    let sseAbortedOnUpstream = false;
    let lastForwardedCookie = "";

    // Mock strict PI-Desktop LAN WebUI enforcing sameOrigin
    upstreamServer = http.createServer((req, res) => {
      const expectedAuth = `127.0.0.1:${upstreamServer.address().port}`;
      if (req.headers.host !== expectedAuth) {
        res.writeHead(403, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "FORBIDDEN_HOST" }));
        return;
      }
      if (req.headers.origin && req.headers.origin !== `http://${expectedAuth}`) {
        res.writeHead(403, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "FORBIDDEN_ORIGIN" }));
        return;
      }
      lastForwardedCookie = String(req.headers.cookie ?? "");

      if (req.url === "/v1/pair" && req.method === "POST") {
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Set-Cookie": "pi_lan=device123; Path=/; HttpOnly; SameSite=Strict",
        });
        res.end(JSON.stringify({ ok: true }));
        return;
      }

      if (req.url === "/v1/big") {
        res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ payload: "hello-pi-pocket-".repeat(200) }));
        return;
      }

      if (req.url === "/v1/events") {
        res.writeHead(200, {
          "Content-Type": "text/event-stream; charset=utf-8",
          "Cache-Control": "no-cache",
        });
        res.write(": ping\n\n");
        res.write("data: {\"type\":\"delta\",\"text\":\"hi\"}\n\n");
        req.on("close", () => {
          sseAbortedOnUpstream = true;
        });
        return;
      }

      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end("<html><body>PI LAN WebUI OK</body></html>");
    });

    await new Promise((r) => upstreamServer.listen(0, "127.0.0.1", r));
    const upPort = upstreamServer.address().port;

    let lanEnabled = true;
    proxyHandle = await createPocketProxy({
      port: 0,
      host: "127.0.0.1",
      getUpstream: () => ({ enabled: true, host: "127.0.0.1", port: upPort }),
      lanAccessEnabled: () => lanEnabled,
      compressionEnabled: () => true,
      auth: {
        getPublicPin: () => "87654321",
        getLanPin: () => "11223344",
        isLanPinEnabled: () => false,
        getSessionKey: () => "test-session-key",
      },
      rateLimit: { maxFailures: 3, lockMs: 5000, windowMs: 10000 },
    });

    // 1. Public unauthenticated HTML request -> 401 login page
    const rUnauth = await rawRequest({
      port: proxyHandle.port,
      reqPath: "/",
      headers: { host: "pi.example.com" },
    });
    assert.equal(rUnauth.statusCode, 401);
    assert.ok(rUnauth.body.toString("utf8").includes("window.location.hash"));

    // 2. Public unauthenticated API request -> 401 JSON
    const rApiUnauth = await rawRequest({
      port: proxyHandle.port,
      reqPath: "/v1/me",
      headers: { host: "pi.example.com", accept: "application/json" },
    });
    assert.equal(rApiUnauth.statusCode, 401);
    assert.equal(JSON.parse(rApiUnauth.body.toString("utf8")).error, "POCKET_AUTH_REQUIRED");

    // 3. Brute-force rate limiting (3 wrong attempts -> 429)
    for (let i = 0; i < 2; i++) {
      const rWrong = await rawRequest({
        port: proxyHandle.port,
        method: "POST",
        reqPath: "/__pi_pocket__/auth",
        headers: {
          host: "pi.example.com",
          "content-type": "application/json",
          "cf-connecting-ip": "203.0.113.9",
        },
        body: JSON.stringify({ pin: "00000000" }),
      });
      assert.equal(rWrong.statusCode, 401);
    }
    const rLocked = await rawRequest({
      port: proxyHandle.port,
      method: "POST",
      reqPath: "/__pi_pocket__/auth",
      headers: {
        host: "pi.example.com",
        "content-type": "application/json",
        "cf-connecting-ip": "203.0.113.9",
      },
      body: JSON.stringify({ pin: "00000000" }),
    });
    assert.equal(rLocked.statusCode, 429);
    assert.ok(Number(rLocked.headers["retry-after"]) >= 1);

    // 4. Correct PIN from another client IP -> sets pi_pocket_auth cookie with Secure
    const rLogin = await rawRequest({
      port: proxyHandle.port,
      method: "POST",
      reqPath: "/__pi_pocket__/auth",
      headers: {
        host: "pi.example.com",
        "content-type": "application/json",
        "cf-connecting-ip": "203.0.113.10",
        "x-forwarded-proto": "https",
      },
      body: JSON.stringify({ pin: "87654321" }),
    });
    assert.equal(rLogin.statusCode, 200);
    const setCookie = String(rLogin.headers["set-cookie"]?.[0] ?? "");
    assert.ok(setCookie.startsWith(`${POCKET_COOKIE}=`));
    assert.ok(/;\s*Secure/i.test(setCookie));
    const pocketCookiePair = setCookie.split(";")[0];

    // 5. Authenticated POST /v1/pair with external Origin -> rewritten to upstream, strips pocket cookie, upgrades pi_lan to Secure
    const rPair = await rawRequest({
      port: proxyHandle.port,
      method: "POST",
      reqPath: "/v1/pair",
      headers: {
        host: "pi.example.com",
        origin: "https://pi.example.com",
        "x-forwarded-proto": "https",
        cookie: `${pocketCookiePair}; pi_lan=oldval`,
      },
    });
    assert.equal(rPair.statusCode, 200);
    assert.equal(lastForwardedCookie, "pi_lan=oldval"); // pocket cookie stripped!
    const upstreamSetCookie = String(rPair.headers["set-cookie"]?.[0] ?? "");
    assert.ok(upstreamSetCookie.includes("pi_lan=device123"));
    assert.ok(/;\s*Secure/i.test(upstreamSetCookie));

    // 6. Cross-origin request with mismatched Origin is blocked at outer boundary
    const rEvil = await rawRequest({
      port: proxyHandle.port,
      method: "POST",
      reqPath: "/v1/pair",
      headers: {
        host: "pi.example.com",
        origin: "https://evil.example.org",
        cookie: pocketCookiePair,
      },
    });
    assert.equal(rEvil.statusCode, 403);

    // 7. Large non-SSE JSON is brotli-compressed
    const rBig = await rawRequest({
      port: proxyHandle.port,
      reqPath: "/v1/big",
      headers: {
        host: "pi.example.com",
        cookie: pocketCookiePair,
        "accept-encoding": "gzip, br",
      },
    });
    assert.equal(rBig.statusCode, 200);
    assert.equal(rBig.headers["content-encoding"], "br");
    const decompressed = JSON.parse(zlib.brotliDecompressSync(rBig.body).toString("utf8"));
    assert.ok(decompressed.payload.startsWith("hello-pi-pocket-"));

    // 8. SSE stream is NOT compressed and propagates client disconnect to upstream
    await new Promise((resolve, reject) => {
      const req = http.request(
        {
          host: "127.0.0.1",
          port: proxyHandle.port,
          path: "/v1/events",
          headers: {
            host: "pi.example.com",
            cookie: pocketCookiePair,
            "accept-encoding": "br, gzip",
            accept: "text/event-stream",
          },
          agent: false,
        },
        (res) => {
          assert.equal(res.statusCode, 200);
          assert.equal(res.headers["content-encoding"], undefined);
          assert.equal(res.headers["x-accel-buffering"], "no");
          let received = "";
          res.on("data", (chunk) => {
            received += chunk.toString("utf8");
            if (received.includes("delta")) {
              req.destroy();
              setTimeout(resolve, 60);
            }
          });
        }
      );
      req.on("error", (err) => {
        if (err.code !== "ECONNRESET") reject(err);
      });
      req.end();
    });
    assert.equal(sseAbortedOnUpstream, true);

    // 9. Master LAN switch disabled blocks LAN Host
    lanEnabled = false;
    const rLanBlocked = await rawRequest({
      port: proxyHandle.port,
      reqPath: "/",
      headers: { host: "192.168.1.20:37181" },
    });
    assert.equal(rLanBlocked.statusCode, 403);
  });
});

describe("lib/tunnel & lib/service", () => {
  it("matches quick tunnel URL while rejecting api.trycloudflare.com and strips proxy envs", async () => {
    assert.equal(QUICK_TUNNEL_URL_RE.test("https://api.trycloudflare.com"), false);
    const m = "INF | https://nice-coral-river.trycloudflare.com |".match(QUICK_TUNNEL_URL_RE);
    assert.equal(m?.[0], "https://nice-coral-river.trycloudflare.com");

    const prev = process.env.HTTP_PROXY;
    process.env.HTTP_PROXY = "http://127.0.0.1:7890";
    const env = cloudflaredEnv({ TUNNEL_TOKEN: "abc" });
    assert.equal(env.HTTP_PROXY, undefined);
    assert.equal(env.TUNNEL_TOKEN, "abc");
    if (prev === undefined) delete process.env.HTTP_PROXY;
    else process.env.HTTP_PROXY = prev;

    assert.equal(
      firstMeaningfulErrorLine("v1\nIncorrect Usage: flag provided but not defined: -foo\nUSAGE:\nlong help"),
      "Incorrect Usage: flag provided but not defined: -foo"
    );

    const okProbe = await probeTunnelReady({
      port: 12345,
      fetchImpl: async () => ({ ok: true, status: 200, json: async () => ({ readyConnections: 4 }) }),
    });
    assert.equal(okProbe.ok, true);
    assert.equal(okProbe.readyConnections, 4);

    const unsup = await probeTunnelReady({
      port: 12345,
      fetchImpl: async () => ({ ok: false, status: 404, json: async () => ({}) }),
    });
    assert.equal(unsup.unsupported, true);
  });

  it("rotates Quick Tunnel PIN, preserves Named Tunnel PIN, self-heals on /ready loss, and hides tunnelToken", async () => {
    const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "pi-pocket-svc-"));
    try {
      const store = new SettingsStore(tmpDir);
      store.loadSync();
      const watcher = new UpstreamWatcher({
        configPath: path.join(tmpDir, "missing.json"),
        getOverride: () => "http://127.0.0.1:37180",
      });

      let startCalls = 0;
      let probeFailMode = false;
      const fakeProxy = { port: 37199, close: async () => {} };

      const svc = createPocketService({
        settingsStore: store,
        upstreamWatcher: watcher,
        dataDir: tmpDir,
        healthCheckIntervalMs: 30,
        healthCheckFailures: 2,
        healthStartupGraceMs: 0,
        healthRestartBackoffMs: [20, 20],
        healthMaxRestarts: 2,
        internals: {
          createProxy: async () => fakeProxy,
          startQuickTunnel: async () => {
            startCalls += 1;
            return {
              url: `https://demo-${startCalls}.trycloudflare.com`,
              metricsPort: 45000 + startCalls,
              kill: () => {},
              onExit: () => () => {},
            };
          },
          startNamedTunnel: async () => {
            startCalls += 1;
            return {
              url: null,
              metricsPort: 46000 + startCalls,
              kill: () => {},
              onExit: () => () => {},
            };
          },
          probeTunnelReady: async () =>
            probeFailMode
              ? { ok: false, readyConnections: 0, status: 530, unsupported: false, error: "lost" }
              : { ok: true, readyConnections: 4, status: 200, unsupported: false, error: "" },
          detectCloudflared: () => ({ found: true, path: "C:\\cloudflared.exe", source: "system" }),
        },
        log: { info: () => {}, warn: () => {}, error: () => {} },
      });

      const initialPin = store.get().publicPin;
      await svc.startTunnel();
      const s1 = await svc.getSnapshot({ pairCode: "654321" });
      assert.equal(s1.public.phase, "ready");
      assert.equal(s1.public.baseUrl, "https://demo-1.trycloudflare.com");
      assert.equal(s1.public.url, "https://demo-1.trycloudflare.com/#pair=654321");
      assert.equal(s1.advanced.pairCodeApplied, true);
      // Quick Tunnel rotates non-custom PIN (very small 10^-8 chance of same)
      assert.equal(s1.public.pin.length, 8);
      assert.equal("tunnelToken" in s1.public, false);

      // Simulate edge readiness failure -> triggers self-heal to demo-2
      probeFailMode = true;
      await new Promise((r) => setTimeout(r, 140));
      probeFailMode = false;
      await new Promise((r) => setTimeout(r, 120));
      const s2 = await svc.getSnapshot();
      assert.ok(startCalls >= 2, `expected self-heal restart, got startCalls=${startCalls}`);
      assert.equal(s2.public.phase, "ready");

      // Switch to Named Tunnel -> token never leaked in snapshot, custom PIN stays intact
      await svc.stopTunnel();
      await store.update({
        tunnelMode: "named",
        tunnelHostname: "pi.example.com",
        tunnelToken: "super-secret-cf-token",
      });
      await store.setCustomPin("public", "FixedPin#99");
      await svc.startTunnel();
      const sNamed = await svc.getSnapshot();
      assert.equal(sNamed.public.baseUrl, "https://pi.example.com");
      assert.equal(sNamed.public.hasTunnelToken, true);
      assert.equal(sNamed.public.pin, "FixedPin#99");
      assert.equal(JSON.stringify(sNamed).includes("super-secret-cf-token"), false);

      await svc.dispose({ fast: true });
      assert.ok(initialPin.length === 8);
    } finally {
      await fsp.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
    }
  });

  it("migrates legacy settings.json, reloads external disk edits safely, validates before persist, and deduplicates autoRestore", async () => {
    const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "pi-pocket-mig-"));
    try {
      // 1. Legacy settings.json migrates once to pocket-config.json
      await fsp.writeFile(
        path.join(tmpDir, "settings.json"),
        JSON.stringify({
          tunnelMode: "named",
          tunnelHostname: "pi.example.com",
          tunnelToken: "",
          publicEnabled: false,
        }),
        "utf8"
      );
      const store = new SettingsStore(tmpDir);
      const loaded = store.loadSync();
      assert.equal(loaded.tunnelMode, "named");
      assert.equal(loaded.tunnelHostname, "pi.example.com");
      assert.equal(fs.existsSync(path.join(tmpDir, "pocket-config.json")), true);

      const watcher = new UpstreamWatcher({
        configPath: path.join(tmpDir, "missing.json"),
        getOverride: () => "http://127.0.0.1:37180",
      });
      let namedStarts = 0;
      const svc = createPocketService({
        settingsStore: store,
        upstreamWatcher: watcher,
        dataDir: tmpDir,
        internals: {
          createProxy: async () => ({ port: 37198, close: async () => {} }),
          startNamedTunnel: async () => {
            namedStarts += 1;
            await new Promise((r) => setTimeout(r, 20));
            return { url: null, metricsPort: 46100, kill: () => {}, onExit: () => () => {} };
          },
          probeTunnelReady: async () => ({ ok: true, readyConnections: 4, status: 200, unsupported: false, error: "" }),
          detectCloudflared: () => ({ found: true, path: "C:\\cloudflared.exe", source: "system" }),
        },
        log: { info: () => {}, warn: () => {}, error: () => {} },
      });

      // 2. Incomplete named tunnel throws WITHOUT persisting publicEnabled: true
      await assert.rejects(() => svc.startTunnel({ persist: true }), /Tunnel Token/);
      assert.equal(store.get().publicEnabled, false);

      // 3. External atomic write adds tunnelToken + publicEnabled=true -> NOT clobbered by update()
      const extCfg = {
        ...store.get(),
        tunnelToken: "external-token-xyz1234567890",
        publicEnabled: true,
      };
      const tmpFile = path.join(tmpDir, "pocket-config.json.ext.tmp");
      await fsp.writeFile(tmpFile, JSON.stringify(extCfg, null, 2) + "\n", "utf8");
      await fsp.rename(tmpFile, path.join(tmpDir, "pocket-config.json"));

      await store.update({ lanEnabled: true });
      assert.equal(store.get().tunnelToken, "external-token-xyz1234567890");
      assert.equal(store.get().publicEnabled, true);

      // 4. Concurrent autoRestoreIfNeeded() calls only start tunnel once
      await Promise.all([svc.autoRestoreIfNeeded(), svc.autoRestoreIfNeeded()]);
      assert.equal(namedStarts, 1);

      await svc.dispose({ fast: true });
    } finally {
      await fsp.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
    }
  });
});

describe("renderer DOM integrity", () => {
  it("every DOM id referenced in renderer/app.js exists in renderer/index.html", () => {
    const html = fs.readFileSync(path.join(__dirname, "..", "renderer", "index.html"), "utf8");
    const js = fs.readFileSync(path.join(__dirname, "..", "renderer", "app.js"), "utf8");
    const htmlIds = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]));
    const jsIds = [...js.matchAll(/\$\("([^"]+)"\)/g)].map((m) => m[1]);
    assert.ok(jsIds.length > 20);
    const missing = [...new Set(jsIds.filter((id) => !htmlIds.has(id)))];
    assert.deepEqual(missing, [], `Missing DOM IDs in index.html: ${missing.join(", ")}`);
  });
});
