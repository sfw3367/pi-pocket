"use strict";

/**
 * IP, Hostname, Network Interface Selection & Trust-Boundary Classification.
 *
 * Security model (fail-closed):
 *   - loopback (rank 0): localhost / 127.x / ::1 / 0.0.0.0
 *   - lan      (rank 1): RFC1918, CGNAT 100.64/10 (Tailscale/ZeroTier), IPv6 ULA/link-local, .local, NetBIOS single-label
 *   - public   (rank 2): everything else (trycloudflare, custom domains, public IPs)
 *
 * Host header is client-controlled, so effectiveHostClass() tightens (never relaxes)
 * using the unforgeable TCP socket remoteAddress.
 */

const os = require("node:os");

const PRIVATE_IPV4_RE =
  /^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|100\.(?:6[4-9]|[7-9]\d|1(?:0\d|1\d|2[0-7]))\.)/;

const PHYSICAL_IFACE_RE =
  /^(?:wlan|wi-?fi|wireless|ethernet|eth\d|en\d|wlp\d|以太网|有线|无线|本地连接(?!\*))/i;

const VPN_IFACE_RE =
  /(?:radmin|tailscale|zerotier|easytier|et_|tun|tap|vpn|vethernet|virtual|vmware|virtualbox|wsl|docker|teredo|hamachi|bluetooth|bridge|本地连接\*|hostednetwork|wifidirect|loopback)/i;

const HOST_CLASS_RANK = { loopback: 0, lan: 1, public: 2 };

function isValidIpv4(value) {
  const s = String(value ?? "").trim();
  const parts = s.split(".");
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return false;
    if (part.length > 1 && part.startsWith("0")) return false;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return false;
  }
  return true;
}

function normalizeHostname(raw) {
  let s = String(raw ?? "").trim().toLowerCase();
  s = s.replace(/^https?:\/\//i, "");
  s = s.replace(/\/.*$/, "");
  s = s.replace(/:\d+$/, "");
  s = s.replace(/\.+$/, "");
  return s;
}

function isValidHostname(raw) {
  const host = normalizeHostname(raw);
  if (!host || host.length > 253) return false;
  if (!host.includes(".")) return false;
  if (isValidIpv4(host)) return false;
  const labels = host.split(".");
  for (const label of labels) {
    if (!label || label.length > 63) return false;
    if (!/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)) return false;
  }
  return true;
}

function classifyHost(host) {
  let name = String(host ?? "").trim().toLowerCase();
  if (name.startsWith("[")) {
    const end = name.indexOf("]");
    if (end >= 0) name = name.slice(1, end);
  } else {
    name = name.replace(/:\d+$/, "");
  }
  if (
    name === "localhost" ||
    name === "0.0.0.0" ||
    name === "::1" ||
    /^127\./.test(name)
  ) {
    return "loopback";
  }
  if (PRIVATE_IPV4_RE.test(name)) return "lan";
  if (/^(?:fe80:|f[cd][0-9a-f]{2}:)/.test(name) && name.includes(":")) {
    return "lan";
  }
  if (name === "" || name.includes(":")) return "loopback";
  if (name.endsWith(".local") || !name.includes(".")) return "lan";
  return "public";
}

function classifySource(addr) {
  let a = String(addr ?? "").trim().toLowerCase();
  if (!a) return null;
  if (a.startsWith("::ffff:")) a = a.slice(7);
  if (a === "::1" || /^127\./.test(a)) return "loopback";
  if (PRIVATE_IPV4_RE.test(a)) return "lan";
  if (/^169\.254\./.test(a)) return "lan";
  if (/^(?:fe80:|f[cd][0-9a-f]{2}:)/.test(a)) return "lan";
  return "public";
}

function effectiveHostClass(host, remoteAddress) {
  const hostCls = classifyHost(host);
  const srcCls = classifySource(remoteAddress);
  if (!srcCls) return hostCls;
  return HOST_CLASS_RANK[srcCls] > HOST_CLASS_RANK[hostCls] ? srcCls : hostCls;
}

function listLanCandidates(interfaces = os.networkInterfaces(), blacklist = []) {
  const blNames = new Set(
    (Array.isArray(blacklist) ? blacklist : []).map((s) => String(s).trim().toLowerCase()).filter(Boolean)
  );
  const blIps = new Set(
    (Array.isArray(blacklist) ? blacklist : []).map((s) => String(s).trim()).filter(isValidIpv4)
  );

  const seen = new Set();
  const candidates = [];

  for (const [name, addrs] of Object.entries(interfaces ?? {})) {
    const blacklistedName = blNames.has(String(name).toLowerCase());
    for (const addr of addrs ?? []) {
      const fam = addr.family === 4 ? "IPv4" : addr.family;
      if (fam !== "IPv4" || addr.internal) continue;
      const ip = addr.address;
      if (!ip || ip.startsWith("127.") || ip.startsWith("169.254.")) continue;
      if (seen.has(ip)) continue;
      seen.add(ip);

      const isPrivate = PRIVATE_IPV4_RE.test(ip);
      const isIcs = ip === "192.168.137.1";
      let score = 0;
      let kind = "other";
      if (isPrivate) score += 100;
      if (PHYSICAL_IFACE_RE.test(name)) {
        score += 20;
        kind = "physical";
      } else if (VPN_IFACE_RE.test(name)) {
        score -= 50;
        kind = "virtual";
      }
      if (isIcs) {
        score -= 40;
        kind = "virtual";
      }

      candidates.push({
        ip,
        name,
        kind,
        isPrivate,
        score,
        blacklisted: blacklistedName || blIps.has(ip),
        order: candidates.length,
      });
    }
  }

  candidates.sort((a, b) => b.score - a.score || a.order - b.order);
  return candidates;
}

function selectLanIPv4(interfaces = os.networkInterfaces(), blacklist = []) {
  const candidates = listLanCandidates(interfaces, blacklist).filter((c) => !c.blacklisted);
  if (candidates.length === 0) return null;
  return candidates[0].ip;
}

module.exports = {
  PRIVATE_IPV4_RE,
  PHYSICAL_IFACE_RE,
  VPN_IFACE_RE,
  HOST_CLASS_RANK,
  isValidIpv4,
  normalizeHostname,
  isValidHostname,
  classifyHost,
  classifySource,
  effectiveHostClass,
  listLanCandidates,
  selectLanIPv4,
};
