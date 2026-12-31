// A stand-in for Telegram that keeps messages in memory and can misbehave on request.
import { randomBytes } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { CIPHER_CHUNK, createVault } from '../src/crypto.js';
import { Drive } from '../src/drive.js';
import { LocalStore } from '../src/local.js';

export class FakeCloud {
  constructor() { this.channels = []; this.next = 1; }
}

export class FakeStore {
  constructor(cloud, channel = null) { this.cloud = cloud; this.channel = channel; this.failAfter = Infinity; }

  get messages() { return this.cloud.channels[this.channel.id].messages; }
  async findChannels() { return this.cloud.channels.filter((c) => !c.gone).map((c) => c.ref); }
  async createChannel() { const ref = { id: this.cloud.channels.length, hash: '1' }; this.cloud.channels.push({ ref, messages: new Map() }); return ref; }
  async* history() {
    if (this.cloud.channels[this.channel.id].gone) throw Object.assign(new Error('CHANNEL_PRIVATE'), { text: 'CHANNEL_PRIVATE' });
    for (const [id, m] of [...this.messages].reverse()) yield { id, caption: m.caption, size: m.data.length };
  }
  async upload(chunks, { caption, total, onProgress = () => {}, signal }) {
    const parts = []; let n = 0;
    for await (const c of chunks) {
      signal?.throwIfAborted();
      if (++this.sent > this.failAfter) throw new Error('connection lost');
      parts.push(Buffer.from(c)); n += c.length; onProgress(n);
    }
    if (total !== undefined && total !== n) throw new Error('The file changed while it was being uploaded.');
    const id = this.cloud.next++;
    this.messages.set(id, { caption, data: Buffer.concat(parts) });
    return id;
  }
  async readChunk(id, i) {
    const m = this.messages.get(id);
    if (!m) throw new Error('missing');
    return m.data.subarray(i * CIPHER_CHUNK, (i + 1) * CIPHER_CHUNK);
  }
  async remove(ids) { for (const id of ids) this.messages.delete(id); }
  async close() {}
  async logout() {}
  sent = 0;
}

export async function tempDir(t) {
  const dir = await mkdtemp(path.join(tmpdir(), 'khazna-test-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

export const PASS = 'correct horse battery staple';
let vault;
export const testVault = async () => { vault ??= await createVault(PASS); return { ...vault, master: Buffer.from(vault.master) }; };

export async function makeDrive(t, cloud, options = {}) {
  const { header, master } = options.vault ?? await testVault();
  const local = new LocalStore(await tempDir(t));
  const drive = new Drive({ store: new FakeStore(cloud), local, header, master, account: {}, pushDelay: 1e6, saveDelay: 1e6, ...options });
  t.after(() => drive.close());
  if (!options.noAttach) await drive.attach();
  return drive;
}

export const collect = async (it) => { const a = []; for await (const c of it) a.push(c); return Buffer.concat(a); };
export const random = randomBytes;
