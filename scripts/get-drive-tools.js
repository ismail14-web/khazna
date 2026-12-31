// Optional: downloads rclone and WinFsp for "full mode" from their official releases. Each file
// must match the SHA-256 written below or it is thrown away. WinFsp is a Windows driver, so
// this only downloads its installer; you start it yourself.
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const FILES = {
  rclone: {
    url: 'https://github.com/rclone/rclone/releases/download/v1.76.1/rclone-v1.76.1-windows-amd64.zip',
    sha256: 'dd427474e0cdb8bf1461c742340c893f153ec7bede92e5c1c80659248ec1dfa8',
  },
  winfsp: {
    url: 'https://github.com/winfsp/winfsp/releases/download/v2.2/winfsp-2.2.26323.msi',
    sha256: '36ce01f9eedbbe6842b7fb4bedc79d7d4f71983e8aceb6877b46a07b331c7e19',
  },
};
const vendor = path.join(import.meta.dirname, '..', 'vendor');

async function get({ url, sha256 }) {
  console.log(`Downloading ${url}`);
  const r = await fetch(url);
  if (!r.ok) throw new Error(`The download failed (${r.status}).`);
  const data = Buffer.from(await r.arrayBuffer());
  const found = createHash('sha256').update(data).digest('hex');
  if (found !== sha256) throw new Error(`Checksum mismatch, file discarded.\n  expected ${sha256}\n  received ${found}`);
  console.log('Checksum is correct.');
  return data;
}

mkdirSync(vendor, { recursive: true });
const tmp = mkdtempSync(path.join(tmpdir(), 'khazna-'));
try {
  writeFileSync(path.join(tmp, 'rclone.zip'), await get(FILES.rclone));
  execFileSync(path.join(process.env.SystemRoot, 'System32', 'tar.exe'), ['-xf', path.join(tmp, 'rclone.zip'), '-C', tmp]);
  copyFileSync(path.join(tmp, 'rclone-v1.76.1-windows-amd64', 'rclone.exe'), path.join(vendor, 'rclone.exe'));
  writeFileSync(path.join(vendor, 'winfsp.msi'), await get(FILES.winfsp));
  console.log(`\nDone. Now install WinFsp by opening ${path.join(vendor, 'winfsp.msi')}, then restart Khazna.`);
} finally { rmSync(tmp, { recursive: true, force: true }); }
