export const PNG_PAIRING_CHUNK_KEYWORD = "a2a-link-pair";

const PNG_SIGNATURE = new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10]);

export interface PairingCardPayload {
  v: 1;
  code?: string;
  short_code?: string;
  relay_url?: string;
  org_id?: string;
  expires_at?: string;
}

export interface ParticleGlobeRenderOptions {
  seed: string;
  theme: "light" | "dark";
  rotationRad: number;
  pulsePhase?: number;
  pointCount?: number;
}

export interface RenderPairingCardOptions {
  seed: string;
  orgId: string;
  relayHost?: string;
  shortCode?: string;
  fingerprintShort?: string;
  expiresText?: string;
  theme?: "light" | "dark";
  payload: PairingCardPayload;
}

function hashSeed(seed: string): number {
  let h = 2166136261 >>> 0;
  for (let i = 0; i < seed.length; i += 1) {
    h ^= seed.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  return h || 0x9e3779b9;
}

function mulberry32(initialSeed: number): () => number {
  let a = initialSeed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

interface SpherePoint {
  x: number;
  y: number;
  z: number;
  highlight: boolean;
  phaseOffset: number;
}

const sphereCache = new Map<string, { tiltX: number; tiltZ: number; points: SpherePoint[] }>();

function getSphereModel(seed: string, pointCount: number) {
  const key = `${seed}:${pointCount}`;
  const cached = sphereCache.get(key);
  if (cached) return cached;

  const h = hashSeed(seed || "a2a-link-default");
  const rng = mulberry32(h);
  const tiltX = (rng() - 0.5) * 0.55;
  const tiltZ = (rng() - 0.5) * 0.34;
  const goldenAngle = Math.PI * (3 - Math.sqrt(5));

  const highlightIndices = new Set<number>();
  const highlightCount = Math.min(5, Math.max(3, Math.floor(pointCount / 75)));
  while (highlightIndices.size < highlightCount) {
    highlightIndices.add(Math.floor(rng() * pointCount));
  }

  const points: SpherePoint[] = [];
  for (let i = 0; i < pointCount; i += 1) {
    const y = 1 - (i / (pointCount - 1)) * 2;
    const radiusAtY = Math.sqrt(Math.max(0, 1 - y * y));
    const theta = goldenAngle * i;
    const x = Math.cos(theta) * radiusAtY;
    const z = Math.sin(theta) * radiusAtY;
    points.push({
      x,
      y,
      z,
      highlight: highlightIndices.has(i),
      phaseOffset: rng() * Math.PI * 2,
    });
  }

  const model = { tiltX, tiltZ, points };
  if (sphereCache.size > 32) {
    const firstKey = sphereCache.keys().next().value;
    if (firstKey !== undefined) sphereCache.delete(firstKey);
  }
  sphereCache.set(key, model);
  return model;
}

/**
 * Pure Canvas 2D renderer for the deterministic Fibonacci-sphere Particle Globe.
 * Light mode uses paper-ink graphite dots; dark mode uses cool silver dots with
 * restrained micro-glow (no neon RGB).
 */
export function renderParticleGlobeFrame(
  ctx: CanvasRenderingContext2D,
  width: number,
  height: number,
  options: ParticleGlobeRenderOptions,
): void {
  const { seed, theme, rotationRad, pulsePhase = 0, pointCount = 340 } = options;
  const model = getSphereModel(seed, pointCount);
  const cx = width / 2;
  const cy = height / 2;
  const radius = Math.min(width, height) * 0.42;

  ctx.clearRect(0, 0, width, height);

  // Subtle ambient rim halo
  const halo = ctx.createRadialGradient(cx, cy, radius * 0.18, cx, cy, radius * 1.15);
  if (theme === "dark") {
    halo.addColorStop(0, "rgba(226, 232, 240, 0.08)");
    halo.addColorStop(0.7, "rgba(148, 163, 184, 0.03)");
    halo.addColorStop(1, "rgba(148, 163, 184, 0)");
  } else {
    halo.addColorStop(0, "rgba(24, 25, 28, 0.045)");
    halo.addColorStop(0.72, "rgba(24, 25, 28, 0.015)");
    halo.addColorStop(1, "rgba(24, 25, 28, 0)");
  }
  ctx.fillStyle = halo;
  ctx.beginPath();
  ctx.arc(cx, cy, radius * 1.14, 0, Math.PI * 2);
  ctx.fill();

  // Subtle hairline equatorial & inclined orbital ellipses
  ctx.save();
  ctx.translate(cx, cy);
  ctx.rotate(model.tiltZ);
  ctx.strokeStyle =
    theme === "dark" ? "rgba(203, 213, 225, 0.13)" : "rgba(24, 25, 28, 0.10)";
  ctx.lineWidth = Math.max(0.8, radius * 0.009);
  ctx.beginPath();
  ctx.ellipse(0, 0, radius * 1.02, radius * 0.34, 0, 0, Math.PI * 2);
  ctx.stroke();

  ctx.strokeStyle =
    theme === "dark" ? "rgba(203, 213, 225, 0.08)" : "rgba(24, 25, 28, 0.065)";
  ctx.beginPath();
  ctx.ellipse(0, 0, radius * 0.99, radius * 0.99, 0, 0, Math.PI * 2);
  ctx.stroke();
  ctx.restore();

  const cosY = Math.cos(rotationRad);
  const sinY = Math.sin(rotationRad);
  const cosX = Math.cos(model.tiltX);
  const sinX = Math.sin(model.tiltX);
  const cosZ = Math.cos(model.tiltZ);
  const sinZ = Math.sin(model.tiltZ);

  const projected: Array<{
    sx: number;
    sy: number;
    z: number;
    highlight: boolean;
    phaseOffset: number;
  }> = [];

  for (const pt of model.points) {
    // Rotate around Y axis
    const x1 = pt.x * cosY + pt.z * sinY;
    const z1 = -pt.x * sinY + pt.z * cosY;
    const y1 = pt.y;
    // Tilt around X axis
    const y2 = y1 * cosX - z1 * sinX;
    const z2 = y1 * sinX + z1 * cosX;
    const x2 = x1;
    // Tilt around Z axis
    const x3 = x2 * cosZ - y2 * sinZ;
    const y3 = x2 * sinZ + y2 * cosZ;

    const perspective = 2.6 / (2.6 - z2 * 0.65);
    const sx = cx + x3 * radius * perspective;
    const sy = cy + y3 * radius * perspective;
    projected.push({
      sx,
      sy,
      z: z2,
      highlight: pt.highlight,
      phaseOffset: pt.phaseOffset,
    });
  }

  // Painter's sort back-to-front
  projected.sort((a, b) => a.z - b.z);

  const baseDotRadius = Math.max(1.05, radius * 0.017);
  for (const p of projected) {
    const depth = (p.z + 1) / 2; // 0 (back) .. 1 (front)
    const alpha = 0.14 + depth * 0.78;
    const r = baseDotRadius * (0.58 + depth * 0.68);

    if (p.highlight && depth > 0.25) {
      const pulse = 0.5 + 0.5 * Math.sin(pulsePhase + p.phaseOffset);
      const ringR = r * (2.2 + pulse * 1.4);
      ctx.beginPath();
      ctx.arc(p.sx, p.sy, ringR, 0, Math.PI * 2);
      ctx.fillStyle =
        theme === "dark"
          ? `rgba(226, 232, 240, ${(0.12 + pulse * 0.14) * depth})`
          : `rgba(24, 25, 28, ${(0.08 + pulse * 0.10) * depth})`;
      ctx.fill();

      ctx.beginPath();
      ctx.arc(p.sx, p.sy, r * 1.38, 0, Math.PI * 2);
      ctx.fillStyle =
        theme === "dark"
          ? `rgba(248, 250, 252, ${Math.min(1, alpha + 0.14)})`
          : `rgba(17, 19, 23, ${Math.min(1, alpha + 0.12)})`;
      ctx.fill();
    } else {
      ctx.beginPath();
      ctx.arc(p.sx, p.sy, r, 0, Math.PI * 2);
      ctx.fillStyle =
        theme === "dark"
          ? `rgba(214, 222, 234, ${alpha.toFixed(3)})`
          : `rgba(28, 30, 35, ${alpha.toFixed(3)})`;
      ctx.fill();
    }
  }
}

// ============================================================================
// Pure TypeScript PNG tEXt chunk encoder / decoder with CRC32 verification
// ============================================================================

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function crc32(bytes: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i += 1) {
    c = CRC32_TABLE[(c ^ bytes[i]!) & 0xff]! ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function readU32BE(buf: Uint8Array, offset: number): number {
  return (
    ((buf[offset]! << 24) |
      (buf[offset + 1]! << 16) |
      (buf[offset + 2]! << 8) |
      buf[offset + 3]!) >>>
    0
  );
}

function writeU32BE(buf: Uint8Array, offset: number, val: number): void {
  buf[offset] = (val >>> 24) & 0xff;
  buf[offset + 1] = (val >>> 16) & 0xff;
  buf[offset + 2] = (val >>> 8) & 0xff;
  buf[offset + 3] = val & 0xff;
}

function isPngSignature(bytes: Uint8Array): boolean {
  if (bytes.length < 8) return false;
  for (let i = 0; i < 8; i += 1) {
    if (bytes[i] !== PNG_SIGNATURE[i]) return false;
  }
  return true;
}

function encodeAscii(str: string): Uint8Array {
  const out = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i += 1) {
    out[i] = str.charCodeAt(i) & 0xff;
  }
  return out;
}

function decodeAscii(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += String.fromCharCode(bytes[i]!);
  }
  return out;
}

/**
 * Losslessly inserts a standard PNG `tEXt` chunk (`keyword\0text`) right before
 * the `IEND` chunk, replacing any existing `tEXt` chunk with the same keyword.
 */
export function injectPngTextChunk(
  pngBytes: Uint8Array,
  keyword: string,
  text: string,
): Uint8Array {
  if (!isPngSignature(pngBytes)) {
    throw new Error("Input bytes are not a valid PNG image");
  }
  if (!keyword || keyword.length > 79) {
    throw new Error("PNG tEXt keyword must be 1..79 Latin-1 characters");
  }

  const keyBytes = encodeAscii(keyword);
  const textBytes = encodeAscii(text);
  const chunkData = new Uint8Array(keyBytes.length + 1 + textBytes.length);
  chunkData.set(keyBytes, 0);
  chunkData[keyBytes.length] = 0;
  chunkData.set(textBytes, keyBytes.length + 1);

  const typeAndData = new Uint8Array(4 + chunkData.length);
  typeAndData.set(encodeAscii("tEXt"), 0);
  typeAndData.set(chunkData, 4);
  const chunkCrc = crc32(typeAndData);

  const newChunk = new Uint8Array(12 + chunkData.length);
  writeU32BE(newChunk, 0, chunkData.length);
  newChunk.set(typeAndData, 4);
  writeU32BE(newChunk, 8 + chunkData.length, chunkCrc);

  const parts: Uint8Array[] = [pngBytes.slice(0, 8)];
  let offset = 8;
  let inserted = false;

  while (offset + 12 <= pngBytes.length) {
    const length = readU32BE(pngBytes, offset);
    const totalLen = 12 + length;
    if (offset + totalLen > pngBytes.length) {
      throw new Error("Truncated PNG chunk encountered");
    }
    const type = decodeAscii(pngBytes.subarray(offset + 4, offset + 8));
    if (type === "tEXt") {
      const dataSlice = pngBytes.subarray(offset + 8, offset + 8 + length);
      const nulIdx = dataSlice.indexOf(0);
      if (nulIdx > 0 && decodeAscii(dataSlice.subarray(0, nulIdx)) === keyword) {
        offset += totalLen;
        continue;
      }
    }
    if (type === "IEND" && !inserted) {
      parts.push(newChunk);
      inserted = true;
    }
    parts.push(pngBytes.slice(offset, offset + totalLen));
    offset += totalLen;
  }

  if (!inserted) {
    throw new Error("PNG image missing IEND chunk");
  }

  const totalSize = parts.reduce((acc, part) => acc + part.length, 0);
  const out = new Uint8Array(totalSize);
  let pos = 0;
  for (const part of parts) {
    out.set(part, pos);
    pos += part.length;
  }
  return out;
}

/**
 * Extracts and CRC32-verifies a PNG `tEXt` chunk by keyword.
 */
export function extractPngTextChunk(pngBytes: Uint8Array, keyword: string): string | null {
  if (!isPngSignature(pngBytes)) return null;

  let offset = 8;
  while (offset + 12 <= pngBytes.length) {
    const length = readU32BE(pngBytes, offset);
    const totalLen = 12 + length;
    if (offset + totalLen > pngBytes.length) return null;

    const type = decodeAscii(pngBytes.subarray(offset + 4, offset + 8));
    if (type === "tEXt") {
      const expectedCrc = readU32BE(pngBytes, offset + 8 + length);
      const computedCrc = crc32(pngBytes.subarray(offset + 4, offset + 8 + length));
      if (expectedCrc !== computedCrc) return null;

      const dataSlice = pngBytes.subarray(offset + 8, offset + 8 + length);
      const nulIdx = dataSlice.indexOf(0);
      if (nulIdx > 0) {
        const chunkKey = decodeAscii(dataSlice.subarray(0, nulIdx));
        if (chunkKey === keyword) {
          return decodeAscii(dataSlice.subarray(nulIdx + 1));
        }
      }
    }
    if (type === "IEND") break;
    offset += totalLen;
  }
  return null;
}

// ============================================================================
// Deflate compression + base64url payload helpers
// ============================================================================

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(encoded: string): Uint8Array {
  const padded =
    encoded.replace(/-/g, "+").replace(/_/g, "/") +
    "=".repeat((4 - (encoded.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

async function deflateBytes(input: Uint8Array): Promise<Uint8Array | null> {
  if (typeof CompressionStream === "undefined") return null;
  try {
    const cs = new CompressionStream("deflate");
    const writer = cs.writable.getWriter();
    await writer.write(new Uint8Array(input));
    await writer.close();
    const reader = cs.readable.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value) {
        chunks.push(value);
        total += value.length;
      }
    }
    const out = new Uint8Array(total);
    let pos = 0;
    for (const c of chunks) {
      out.set(c, pos);
      pos += c.length;
    }
    return out;
  } catch {
    return null;
  }
}

async function inflateBytes(input: Uint8Array): Promise<Uint8Array> {
  if (typeof DecompressionStream === "undefined") {
    throw new Error("DecompressionStream unavailable");
  }
  const ds = new DecompressionStream("deflate");
  const writer = ds.writable.getWriter();
  await writer.write(new Uint8Array(input));
  await writer.close();
  const reader = ds.readable.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    if (value) {
      chunks.push(value);
      total += value.length;
    }
  }
  const out = new Uint8Array(total);
  let pos = 0;
  for (const c of chunks) {
    out.set(c, pos);
    pos += c.length;
  }
  return out;
}

export async function encodePairingChunkPayload(payload: PairingCardPayload): Promise<string> {
  const jsonBytes = new TextEncoder().encode(JSON.stringify(payload));
  const compressed = await deflateBytes(jsonBytes);
  if (compressed && compressed.length < jsonBytes.length) {
    return `z1.${toBase64Url(compressed)}`;
  }
  return `p1.${toBase64Url(jsonBytes)}`;
}

export async function decodePairingChunkPayload(raw: string): Promise<PairingCardPayload | null> {
  const trimmed = raw.trim();
  let jsonBytes: Uint8Array;
  try {
    if (trimmed.startsWith("z1.")) {
      const compressed = fromBase64Url(trimmed.slice(3));
      jsonBytes = await inflateBytes(compressed);
    } else if (trimmed.startsWith("p1.")) {
      jsonBytes = fromBase64Url(trimmed.slice(3));
    } else {
      return null;
    }
    const parsed = JSON.parse(new TextDecoder().decode(jsonBytes)) as PairingCardPayload;
    if (!parsed || parsed.v !== 1) return null;
    if (!parsed.code && !parsed.short_code) return null;
    return parsed;
  } catch {
    return null;
  }
}

export async function embedPairingIntoPngBytes(
  pngBytes: Uint8Array,
  payload: PairingCardPayload,
): Promise<Uint8Array> {
  const encoded = await encodePairingChunkPayload(payload);
  return injectPngTextChunk(pngBytes, PNG_PAIRING_CHUNK_KEYWORD, encoded);
}

export async function extractPairingFromPngBytes(
  pngBytes: Uint8Array,
): Promise<PairingCardPayload | null> {
  const text = extractPngTextChunk(pngBytes, PNG_PAIRING_CHUNK_KEYWORD);
  if (!text) return null;
  return decodePairingChunkPayload(text);
}

export function formatShortCodeDisplay(code: string): string {
  const digits = code.replace(/\D/g, "");
  if (digits.length === 6) {
    return `${digits.slice(0, 3)} · ${digits.slice(3)}`;
  }
  return code;
}

/**
 * Renders a high-DPI static Particle Globe PNG trust card with the pairing
 * payload losslessly embedded inside the `a2a-link-pair` PNG `tEXt` chunk.
 */
export async function renderPairingCardPng(
  options: RenderPairingCardOptions,
): Promise<Uint8Array> {
  const width = 760;
  const height = 960;
  const theme = options.theme ?? "light";

  const canvas = document.createElement("canvas");
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext("2d");
  if (!ctx) {
    throw new Error("Canvas 2D context unavailable");
  }

  const isDark = theme === "dark";
  const bg = isDark ? "#131518" : "#f7f6f3";
  const cardBg = isDark ? "#1a1d22" : "#ffffff";
  const ink = isDark ? "#f1f5f9" : "#18191c";
  const ink2 = isDark ? "#94a3b8" : "#5c606a";
  const line = isDark ? "rgba(255,255,255,0.09)" : "rgba(24,25,28,0.10)";

  ctx.fillStyle = bg;
  ctx.fillRect(0, 0, width, height);

  // Outer refined security card frame
  const pad = 36;
  ctx.fillStyle = cardBg;
  ctx.strokeStyle = line;
  ctx.lineWidth = 2;
  ctx.beginPath();
  ctx.roundRect(pad, pad, width - pad * 2, height - pad * 2, 28);
  ctx.fill();
  ctx.stroke();

  // Header label
  ctx.fillStyle = ink2;
  ctx.font = "600 18px -apple-system, BlinkMacSystemFont, 'SF Pro Text', sans-serif";
  ctx.textAlign = "center";
  ctx.fillText("A2A-LINK · DEVICE TRUST CARD", width / 2, 92);

  // Centered Particle Globe rendered onto a sub-canvas
  const globeSize = 420;
  const globeCanvas = document.createElement("canvas");
  globeCanvas.width = globeSize;
  globeCanvas.height = globeSize;
  const globeCtx = globeCanvas.getContext("2d");
  if (globeCtx) {
    renderParticleGlobeFrame(globeCtx, globeSize, globeSize, {
      seed: options.seed,
      theme,
      rotationRad: 0.45,
      pulsePhase: 0.8,
      pointCount: 420,
    });
    ctx.drawImage(globeCanvas, (width - globeSize) / 2, 118);
  }

  // Node name
  ctx.fillStyle = ink;
  ctx.font = "600 32px -apple-system, BlinkMacSystemFont, 'SF Pro Display', sans-serif";
  ctx.fillText(options.orgId, width / 2, 588);

  // Relay host subtitle
  if (options.relayHost) {
    ctx.fillStyle = ink2;
    ctx.font = "400 19px ui-monospace, SFMono-Regular, Menlo, monospace";
    ctx.fillText(options.relayHost, width / 2, 624);
  }

  // Prominent 6-digit short code pill (human readable even if chat app strips metadata)
  if (options.shortCode) {
    const pillW = 360;
    const pillH = 88;
    const pillX = (width - pillW) / 2;
    const pillY = 658;
    ctx.fillStyle = isDark ? "#121418" : "#f3f2ee";
    ctx.strokeStyle = line;
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    ctx.roundRect(pillX, pillY, pillW, pillH, 18);
    ctx.fill();
    ctx.stroke();

    ctx.fillStyle = ink;
    ctx.font = "700 44px ui-monospace, SFMono-Regular, Menlo, monospace";
    ctx.fillText(formatShortCodeDisplay(options.shortCode), width / 2, pillY + 58);
  }

  // Short fingerprint & expiry footer
  let footY = options.shortCode ? 792 : 714;
  if (options.fingerprintShort) {
    ctx.fillStyle = ink2;
    ctx.font = "500 17px ui-monospace, SFMono-Regular, Menlo, monospace";
    ctx.fillText(`FP ${options.fingerprintShort}`, width / 2, footY);
    footY += 32;
  }
  if (options.expiresText) {
    ctx.fillStyle = ink2;
    ctx.font = "400 17px -apple-system, BlinkMacSystemFont, 'SF Pro Text', sans-serif";
    ctx.fillText(options.expiresText, width / 2, footY);
  }

  ctx.fillStyle = ink2;
  ctx.font = "400 15px -apple-system, BlinkMacSystemFont, 'SF Pro Text', sans-serif";
  ctx.fillText(
    "Drop or paste this card in A2A-Link, or enter the 6-digit code.",
    width / 2,
    height - 64,
  );

  const blob = await new Promise<Blob | null>((resolve) => canvas.toBlob(resolve, "image/png"));
  if (!blob) {
    throw new Error("Failed to encode pairing card PNG");
  }
  const rawPng = new Uint8Array(await blob.arrayBuffer());
  return embedPairingIntoPngBytes(rawPng, options.payload);
}
