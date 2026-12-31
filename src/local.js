// What Khazna keeps on this computer. Only vault.json is readable without the passphrase, and
// it holds nothing but salts and wrapped keys. The Telegram login, the api_hash, settings and
// the file index are sealed with the master key.
import fs from 'node:fs/promises';
import path from 'node:path';
import { gunzipSync, gzipSync } from 'node:zlib';
import { derive, open, seal, validateHeader } from './crypto.js';

export class LocalStore {
  constructor(dir) { this.dir = dir; this.queue = Promise.resolve(); }

  _file(name) { return path.join(this.dir, name); }

  /** Writes to a temporary file first, so a power cut never leaves a half-written vault. */
  _write(name, data) {
    const run = async () => {
      await fs.mkdir(this.dir, { recursive: true });
      const tmp = this._file(`${name}.tmp`);
      const h = await fs.open(tmp, 'w', 0o600);
      try { await h.writeFile(data); await h.sync(); } finally { await h.close(); }
      await fs.rename(tmp, this._file(name));
    };
    const p = this.queue.then(run, run);
    this.queue = p.catch(() => {});
    return p;
  }

  async _read(name) {
    try { return await fs.readFile(this._file(name)); } catch (e) { if (e.code === 'ENOENT') return null; throw e; }
  }

  async header() {
    const raw = await this._read('vault.json');
    return raw ? validateHeader(JSON.parse(raw.toString('utf8'))) : null;
  }

  saveHeader(h) { return this._write('vault.json', JSON.stringify(validateHeader(h), null, 1)); }

  async load(master, name) {
    const raw = await this._read(`${name}.bin`);
    if (!raw) return null;
    return JSON.parse(gunzipSync(open(derive(master, `local/${name}`), raw, name)).toString('utf8'));
  }

  save(master, name, value) {
    return this._write(`${name}.bin`, seal(derive(master, `local/${name}`), gzipSync(JSON.stringify(value)), name));
  }

  /** Optional: the master key locked to this Windows user (DPAPI), only if the person asks. */
  async remembered(safeStorage) {
    const raw = await this._read('remember.bin');
    if (!raw || !safeStorage) return null;
    try { const k = Buffer.from(safeStorage.decryptString(raw), 'base64'); return k.length === 32 ? k : null; } catch { return null; }
  }

  remember(safeStorage, master) { return this._write('remember.bin', safeStorage.encryptString(master.toString('base64'))); }

  forget() { return fs.rm(this._file('remember.bin'), { force: true }); }

  /** Optional: the master key wrapped with a secret that only Windows Hello can produce. */
  async hello() {
    const raw = await this._read('hello.bin');
    if (!raw) return null;
    try { const v = JSON.parse(raw.toString('utf8')); return typeof v.challenge === 'string' && typeof v.key === 'string' ? v : null; } catch { return null; }
  }

  saveHello(value) { return this._write('hello.bin', JSON.stringify(value)); }

  forgetHello() { return fs.rm(this._file('hello.bin'), { force: true }); }

  /** Waits for pending writes, then removes this computer's copy. Telegram is not touched. */
  async wipe() {
    await this.queue;
    for (const f of ['remember.bin', 'hello.bin', 'account.bin', 'index.bin', 'vault.json']) await fs.rm(this._file(f), { force: true });
  }
}
