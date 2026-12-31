// Draws renderer/icon.png: a vault door with a keyhole. No image tools needed.
import { deflateSync, crc32 } from 'node:zlib';
import { readFileSync, writeFileSync } from 'node:fs';

const S = 256; const SS = 4;
const inRound = (x, y, x0, y0, x1, y1, r) => { const dx = Math.max(x0 + r - x, 0, x - (x1 - r)); const dy = Math.max(y0 + r - y, 0, y - (y1 - r)); return x >= x0 && x <= x1 && y >= y0 && y <= y1 && dx * dx + dy * dy <= r * r; };
function colour(x, y) {
  if (!inRound(x, y, 8, 8, 248, 248, 52)) return null;
  const d = Math.hypot(x - 128, y - 128);
  const keyhole = Math.hypot(x - 128, y - 112) < 19 || (y > 112 && y < 166 && Math.abs(x - 128) < 7 + (y - 112) * 0.16);
  if (keyhole) return [11, 82, 66];
  if (d < 66) return [240, 196, 92];
  if (d < 80) return [11, 82, 66];
  if (d < 92) return [240, 196, 92];
  return [11, 82, 66];
}
const raw = Buffer.alloc((S * 4 + 1) * S);
for (let y = 0; y < S; y++) for (let x = 0; x < S; x++) {
  const sum = [0, 0, 0]; let a = 0;
  for (let j = 0; j < SS; j++) for (let i = 0; i < SS; i++) { const c = colour(x + (i + 0.5) / SS, y + (j + 0.5) / SS); if (c) { a++; c.forEach((v, k) => { sum[k] += v; }); } }
  const at = y * (S * 4 + 1) + 1 + x * 4;
  sum.forEach((v, k) => { raw[at + k] = a ? Math.round(v / a) : 0; });
  raw[at + 3] = Math.round((a / (SS * SS)) * 255);
}
const chunk = (type, data) => { const body = Buffer.concat([Buffer.from(type), data]); const b = Buffer.alloc(body.length + 8); b.writeUInt32BE(data.length); body.copy(b, 4); b.writeUInt32BE(crc32(body), body.length + 4); return b; };
const head = Buffer.alloc(13); head.writeUInt32BE(S, 0); head.writeUInt32BE(S, 4); head.set([8, 6, 0, 0, 0], 8);
writeFileSync(new URL('../renderer/icon.png', import.meta.url), Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk('IHDR', head), chunk('IDAT', deflateSync(raw, { level: 9 })), chunk('IEND', Buffer.alloc(0))]));

// Windows icon file: the same 256px PNG wrapped in an ICO container (Windows reads PNG inside ICO).
const header = Buffer.alloc(22);
header.writeUInt16LE(0, 0); header.writeUInt16LE(1, 2); header.writeUInt16LE(1, 4);
header[6] = 0; header[7] = 0; // 256 x 256
header.writeUInt16LE(1, 10); header.writeUInt16LE(32, 12);
header.writeUInt32LE(0, 14); header.writeUInt32LE(22, 18);
const pngBytes = readFileSync(new URL('../renderer/icon.png', import.meta.url));
header.writeUInt32LE(pngBytes.length, 14);
writeFileSync(new URL('../renderer/icon.ico', import.meta.url), Buffer.concat([header, pngBytes]));
