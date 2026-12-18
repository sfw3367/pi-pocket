"use strict";

/**
 * Pure zero-dependency ISO/IEC 18004 QR Code encoder (Byte mode, Error Correction Level M).
 *
 * Supports Versions 1..10 (up to 213 UTF-8 bytes), which easily covers LAN URLs,
 * Cloudflare Quick/Named Tunnel HTTPS URLs, and optional `#pair=XXXXXX` fragments.
 * Zero node_modules required so PI-Desktop's `PluginPack` produces a self-contained `.piplug`.
 */

// Version specs for Error Correction Level M:
// [version, totalCodewords, ecPerBlock, [[blockCount, dataCodewords], ...], alignCenters]
const VERSION_SPECS = [
  null,
  { v: 1, total: 26, ecPerBlock: 10, groups: [[1, 16]], align: [] },
  { v: 2, total: 44, ecPerBlock: 16, groups: [[1, 28]], align: [6, 18] },
  { v: 3, total: 70, ecPerBlock: 26, groups: [[1, 44]], align: [6, 22] },
  { v: 4, total: 100, ecPerBlock: 18, groups: [[2, 32]], align: [6, 26] },
  { v: 5, total: 134, ecPerBlock: 24, groups: [[2, 43]], align: [6, 30] },
  { v: 6, total: 172, ecPerBlock: 16, groups: [[4, 27]], align: [6, 34] },
  { v: 7, total: 196, ecPerBlock: 18, groups: [[4, 31]], align: [6, 22, 38] },
  { v: 8, total: 242, ecPerBlock: 22, groups: [[2, 38], [2, 39]], align: [6, 24, 42] },
  { v: 9, total: 292, ecPerBlock: 22, groups: [[3, 36], [2, 37]], align: [6, 26, 46] },
  { v: 10, total: 346, ecPerBlock: 26, groups: [[4, 43], [1, 44]], align: [6, 28, 50] },
];

// GF(256) log/antilog tables with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d)
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
})();

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

const rsGenCache = new Map();
function rsGeneratorPoly(degree) {
  if (rsGenCache.has(degree)) return rsGenCache.get(degree);
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  rsGenCache.set(degree, poly);
  return poly;
}

function rsRemainder(data, ecCount) {
  const gen = rsGeneratorPoly(ecCount);
  const res = new Uint8Array(ecCount);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ res[0];
    res.copyWithin(0, 1);
    res[ecCount - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecCount; j++) {
        res[j] ^= gfMul(gen[j + 1], factor);
      }
    }
  }
  return res;
}

function totalDataCodewords(spec) {
  let sum = 0;
  for (const [count, dc] of spec.groups) sum += count * dc;
  return sum;
}

function pickVersion(byteLen) {
  for (let v = 1; v < VERSION_SPECS.length; v++) {
    const spec = VERSION_SPECS[v];
    const countBits = v < 10 ? 8 : 16;
    const neededBits = 4 + countBits + byteLen * 8;
    const capacityBits = totalDataCodewords(spec) * 8;
    if (neededBits <= capacityBits) return spec;
  }
  throw new Error(`QR payload too long (${byteLen} bytes, max 213)`);
}

function encodeDataCodewords(bytes, spec) {
  const capBytes = totalDataCodewords(spec);
  const capBits = capBytes * 8;
  const bits = [];
  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
  };

  // Byte mode indicator (0100)
  pushBits(0b0100, 4);
  pushBits(bytes.length, spec.v < 10 ? 8 : 16);
  for (let i = 0; i < bytes.length; i++) pushBits(bytes[i], 8);

  // Terminator (up to 4 zero bits)
  const terminator = Math.min(4, capBits - bits.length);
  for (let i = 0; i < terminator; i++) bits.push(0);

  // Pad to byte boundary
  while (bits.length % 8 !== 0) bits.push(0);

  const out = new Uint8Array(capBytes);
  let idx = 0;
  for (let i = 0; i < bits.length; i += 8) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
    out[idx++] = b;
  }

  // Pad codewords alternating 0xEC, 0x11
  let padToggle = 0;
  while (idx < capBytes) {
    out[idx++] = padToggle === 0 ? 0xec : 0x11;
    padToggle ^= 1;
  }
  return out;
}

function buildFinalCodewords(data, spec) {
  const dataBlocks = [];
  const ecBlocks = [];
  let offset = 0;
  for (const [count, dc] of spec.groups) {
    for (let i = 0; i < count; i++) {
      const block = data.subarray(offset, offset + dc);
      offset += dc;
      dataBlocks.push(block);
      ecBlocks.push(rsRemainder(block, spec.ecPerBlock));
    }
  }

  const out = new Uint8Array(spec.total);
  let p = 0;
  const maxDataLen = Math.max(...dataBlocks.map((b) => b.length));
  for (let i = 0; i < maxDataLen; i++) {
    for (const blk of dataBlocks) {
      if (i < blk.length) out[p++] = blk[i];
    }
  }
  for (let i = 0; i < spec.ecPerBlock; i++) {
    for (const ec of ecBlocks) {
      out[p++] = ec[i];
    }
  }
  return out;
}

function bchFormatInfo(ecIndicator, maskPattern) {
  // EC Level M indicator is 00 (binary)
  const data = (ecIndicator << 3) | maskPattern;
  let rem = data << 10;
  const gen = 0x537;
  for (let i = 14; i >= 10; i--) {
    if ((rem >>> i) & 1) rem ^= gen << (i - 10);
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function bchVersionInfo(version) {
  let rem = version << 12;
  const gen = 0x1f25;
  for (let i = 17; i >= 12; i--) {
    if ((rem >>> i) & 1) rem ^= gen << (i - 12);
  }
  return (version << 12) | rem;
}

function createMatrix(size) {
  return {
    size,
    modules: new Uint8Array(size * size), // 0 = light, 1 = dark
    isFunc: new Uint8Array(size * size),  // 1 = reserved function pattern
  };
}

function setFunc(m, r, c, dark) {
  if (r < 0 || r >= m.size || c < 0 || c >= m.size) return;
  const idx = r * m.size + c;
  m.modules[idx] = dark ? 1 : 0;
  m.isFunc[idx] = 1;
}

function drawFinder(m, top, left) {
  for (let dr = -1; dr <= 7; dr++) {
    for (let dc = -1; dc <= 7; dc++) {
      const r = top + dr;
      const c = left + dc;
      if (r < 0 || r >= m.size || c < 0 || c >= m.size) continue;
      const dist = Math.max(Math.abs(dr - 3), Math.abs(dc - 3));
      const dark = dist !== 2 && dist !== 4;
      setFunc(m, r, c, dark);
    }
  }
}

function drawAlignment(m, centerR, centerC) {
  for (let dr = -2; dr <= 2; dr++) {
    for (let dc = -2; dc <= 2; dc++) {
      const dist = Math.max(Math.abs(dr), Math.abs(dc));
      setFunc(m, centerR + dr, centerC + dc, dist !== 1);
    }
  }
}

function drawFunctionPatterns(m, spec) {
  const n = m.size;

  // Timing patterns
  for (let i = 0; i < n; i++) {
    setFunc(m, 6, i, i % 2 === 0);
    setFunc(m, i, 6, i % 2 === 0);
  }

  // Three finder patterns + separators
  drawFinder(m, 0, 0);
  drawFinder(m, 0, n - 7);
  drawFinder(m, n - 7, 0);

  // Alignment patterns
  const centers = spec.align;
  for (let i = 0; i < centers.length; i++) {
    for (let j = 0; j < centers.length; j++) {
      const isTopLeft = i === 0 && j === 0;
      const isTopRight = i === 0 && j === centers.length - 1;
      const isBottomLeft = i === centers.length - 1 && j === 0;
      if (isTopLeft || isTopRight || isBottomLeft) continue;
      drawAlignment(m, centers[i], centers[j]);
    }
  }

  // Reserve format info strips (actual bits written per mask)
  for (let i = 0; i <= 8; i++) {
    if (i !== 6) {
      setFunc(m, 8, i, false);
      setFunc(m, i, 8, false);
    }
  }
  for (let i = 0; i < 8; i++) {
    setFunc(m, 8, n - 1 - i, false);
    if (i < 7) setFunc(m, n - 1 - i, 8, false);
  }
  // Dark module
  setFunc(m, n - 8, 8, true);

  // Version information for V >= 7
  if (spec.v >= 7) {
    const bits = bchVersionInfo(spec.v);
    for (let i = 0; i < 18; i++) {
      const dark = ((bits >>> i) & 1) === 1;
      const a = n - 11 + (i % 3);
      const b = Math.floor(i / 3);
      setFunc(m, a, b, dark);
      setFunc(m, b, a, dark);
    }
  }
}

function drawFormatBits(m, maskPattern) {
  const n = m.size;
  const bits = bchFormatInfo(0b00, maskPattern); // Level M = 00

  // First copy around top-left finder
  for (let i = 0; i <= 5; i++) setFunc(m, 8, i, ((bits >>> (14 - i)) & 1) === 1);
  setFunc(m, 8, 7, ((bits >>> 8) & 1) === 1);
  setFunc(m, 8, 8, ((bits >>> 7) & 1) === 1);
  setFunc(m, 7, 8, ((bits >>> 6) & 1) === 1);
  for (let i = 9; i < 15; i++) setFunc(m, 14 - i, 8, ((bits >>> (14 - i)) & 1) === 1);

  // Second copy split across bottom-left and top-right
  for (let i = 0; i < 8; i++) setFunc(m, 8, n - 1 - i, ((bits >>> i) & 1) === 1);
  for (let i = 8; i < 15; i++) setFunc(m, n - 15 + i, 8, ((bits >>> i) & 1) === 1);
  setFunc(m, n - 8, 8, true);
}

function placeCodewords(m, codewords) {
  const n = m.size;
  let bitIndex = 0;
  const totalBits = codewords.length * 8;
  let upward = true;

  for (let right = n - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5; // skip vertical timing column
    for (let step = 0; step < n; step++) {
      const r = upward ? n - 1 - step : step;
      for (let j = 0; j < 2; j++) {
        const c = right - j;
        const idx = r * n + c;
        if (m.isFunc[idx]) continue;
        let dark = 0;
        if (bitIndex < totalBits) {
          dark = (codewords[bitIndex >>> 3] >>> (7 - (bitIndex & 7))) & 1;
          bitIndex++;
        }
        m.modules[idx] = dark;
      }
    }
    upward = !upward;
  }
}

function maskBit(mask, r, c) {
  switch (mask) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return false;
  }
}

function applyMask(m, mask) {
  const n = m.size;
  for (let r = 0; r < n; r++) {
    for (let c = 0; c < n; c++) {
      const idx = r * n + c;
      if (!m.isFunc[idx] && maskBit(mask, r, c)) {
        m.modules[idx] ^= 1;
      }
    }
  }
}

function evaluatePenalty(m) {
  const n = m.size;
  const g = m.modules;
  let penalty = 0;

  // Rule 1: runs of >= 5 same color in rows and columns
  for (let r = 0; r < n; r++) {
    let runColor = g[r * n];
    let runLen = 1;
    for (let c = 1; c < n; c++) {
      const v = g[r * n + c];
      if (v === runColor) {
        runLen++;
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5);
        runColor = v;
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5);
  }
  for (let c = 0; c < n; c++) {
    let runColor = g[c];
    let runLen = 1;
    for (let r = 1; r < n; r++) {
      const v = g[r * n + c];
      if (v === runColor) {
        runLen++;
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5);
        runColor = v;
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5);
  }

  // Rule 2: 2x2 blocks of same color
  for (let r = 0; r < n - 1; r++) {
    for (let c = 0; c < n - 1; c++) {
      const v = g[r * n + c];
      if (v === g[r * n + c + 1] && v === g[(r + 1) * n + c] && v === g[(r + 1) * n + c + 1]) {
        penalty += 3;
      }
    }
  }

  // Rule 3: finder-like pattern 1011101 with 4 light modules on either side
  const matchPattern = (arr, start) => {
    const a = arr[start] === 1 && arr[start + 1] === 0 && arr[start + 2] === 1 &&
      arr[start + 3] === 1 && arr[start + 4] === 1 && arr[start + 5] === 0 &&
      arr[start + 6] === 1 && arr[start + 7] === 0 && arr[start + 8] === 0 &&
      arr[start + 9] === 0 && arr[start + 10] === 0;
    const b = arr[start] === 0 && arr[start + 1] === 0 && arr[start + 2] === 0 &&
      arr[start + 3] === 0 && arr[start + 4] === 1 && arr[start + 5] === 0 &&
      arr[start + 6] === 1 && arr[start + 7] === 1 && arr[start + 8] === 1 &&
      arr[start + 9] === 0 && arr[start + 10] === 1;
    return a || b;
  };
  const line = new Uint8Array(n);
  for (let r = 0; r < n; r++) {
    for (let c = 0; c < n; c++) line[c] = g[r * n + c];
    for (let c = 0; c <= n - 11; c++) {
      if (matchPattern(line, c)) penalty += 40;
    }
  }
  for (let c = 0; c < n; c++) {
    for (let r = 0; r < n; r++) line[r] = g[r * n + c];
    for (let r = 0; r <= n - 11; r++) {
      if (matchPattern(line, r)) penalty += 40;
    }
  }

  // Rule 4: dark module balance
  let dark = 0;
  for (let i = 0; i < g.length; i++) dark += g[i];
  const total = n * n;
  const k = Math.floor(Math.abs(dark * 20 - total * 10) / total);
  penalty += k * 10;

  return penalty;
}

function encodeQrMatrix(text) {
  const bytes = Buffer.from(String(text ?? ""), "utf8");
  const spec = pickVersion(bytes.length);
  const data = encodeDataCodewords(bytes, spec);
  const codewords = buildFinalCodewords(data, spec);
  const size = spec.v * 4 + 17;

  const base = createMatrix(size);
  drawFunctionPatterns(base, spec);
  placeCodewords(base, codewords);

  let bestMask = 0;
  let bestPenalty = Infinity;
  let bestModules = null;

  for (let mask = 0; mask < 8; mask++) {
    const candidate = {
      size,
      modules: new Uint8Array(base.modules),
      isFunc: base.isFunc,
    };
    applyMask(candidate, mask);
    drawFormatBits(candidate, mask);
    const p = evaluatePenalty(candidate);
    if (p < bestPenalty) {
      bestPenalty = p;
      bestMask = mask;
      bestModules = candidate.modules;
    }
  }

  return { version: spec.v, size, mask: bestMask, modules: bestModules };
}

function qrToSvg(text, { margin = 2, darkColor = "#111111", lightColor = "#ffffff" } = {}) {
  const { size, modules } = encodeQrMatrix(text);
  const dim = size + margin * 2;
  const paths = [];
  for (let r = 0; r < size; r++) {
    let c = 0;
    while (c < size) {
      if (modules[r * size + c]) {
        const start = c;
        while (c < size && modules[r * size + c]) c++;
        const len = c - start;
        paths.push(`M${start + margin} ${r + margin}h${len}v1h-${len}z`);
      } else {
        c++;
      }
    }
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${dim} ${dim}" shape-rendering="crispEdges"><rect width="${dim}" height="${dim}" fill="${lightColor}"/><path d="${paths.join("")}" fill="${darkColor}"/></svg>`;
}

function qrToDataUrl(text, opts = {}) {
  const svg = qrToSvg(text, opts);
  return `data:image/svg+xml;base64,${Buffer.from(svg, "utf8").toString("base64")}`;
}

module.exports = {
  encodeQrMatrix,
  qrToSvg,
  qrToDataUrl,
};
