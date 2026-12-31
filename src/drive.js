// The drive engine: turns files into encrypted blobs and back, and keeps the encrypted index in
// step between this computer and Telegram. It knows nothing about windows, drive letters or
// Telegram's protocol, which is what makes it testable with a fake store.
import { hostname } from 'node:os';
import { gunzipSync, gzipSync } from 'node:zlib';
import {
  CHUNKS_PER_PART, CIPHER_CHUNK, PLAIN_CHUNK, TamperedError,
  blobKey, cipherSize, decryptChunk, derive, encryptChunk, headerHash, newBlobId, open, peekable, rechunk, seal, validateHeader,
} from './crypto.js';
import { PathError, Tree, checkName, splitPath } from './tree.js';

const FILE_MARK = 'khazna-file:';
const INDEX_MARK = 'khazna-index:';
const KEEP_SNAPSHOTS = 3;
const MAX_SNAPSHOT = 512 * 1024 * 1024;
export const TRASH_DAYS = 30;
const isChannelGone = (e) => /^CHANNEL_(INVALID|PRIVATE)$/.test(e?.text ?? '');

export class NeedPassphrase extends Error {
  constructor(header) { super('This Telegram account already has a Khazna with a different passphrase.'); this.name = 'NeedPassphrase'; this.header = header; }
}

export class Drive {
  constructor({ store, local, header, master, account, nodes = [], log = () => {}, onChange = () => {}, saveDelay = 800, pushDelay = 15000, chunksPerPart = CHUNKS_PER_PART }) {
    Object.assign(this, { chunksPerPart, store, local, header, account, log, onChange, saveDelay, pushDelay });
    this.master = Buffer.from(master);
    this.transfers = new Map();
    this.cache = new Map(); // a few decrypted chunks, in memory only
    this.nextId = 1;
    this.syncing = Promise.resolve();
    this.syncError = null;
    this.channelGone = false;
    this._setTree(new Tree(nodes));
    this.dirty = !!account.dirty;
  }

  _setTree(tree) {
    this.tree = tree;
    tree.onChange = () => { this.dirty = true; this._saveSoon(); this._pushSoon(); this.onChange(); };
  }

  // ---------- saving ----------

  _saveSoon() { this.saveTimer ??= setTimeout(() => { this.save().catch((e) => this.log(`Could not save the index: ${e.message}`)); }, this.saveDelay); }

  async save() {
    clearTimeout(this.saveTimer); this.saveTimer = null;
    if (this.closed) return;
    this.account.dirty = this.dirty;
    await Promise.all([this.local.save(this.master, 'index', this.tree.toJSON()), this.local.save(this.master, 'account', this.account)]);
  }

  _pushSoon() {
    if (this.closed) return;
    // Wait for a quiet moment, but never longer than four delays while changes keep coming.
    this.pushBy ??= Date.now() + this.pushDelay * 4;
    clearTimeout(this.pushTimer);
    this.pushTimer = setTimeout(() => { this.sync().catch(() => {}); }, Math.max(0, Math.min(this.pushDelay, this.pushBy - Date.now())));
  }

  // ---------- connecting to the channel ----------

  /** Finds this account's Khazna, or creates one. Throws NeedPassphrase if it uses another key. */
  async attach() {
    if (!this.store.channel) {
      const candidates = await this.store.findChannels();
      let chosen = null; let empty = null;
      for (const c of candidates) {
        this.store.channel = c;
        let snapshots;
        try { snapshots = await this._snapshots(1); } catch (e) { if (isChannelGone(e)) continue; throw e; }
        if (snapshots.length) { chosen = c; break; }
        empty ??= c;
      }
      chosen ??= empty ?? await this.store.createChannel();
      this.store.channel = chosen;
      this.account.channel = chosen;
      this.account.lastSnapshot = 0;
    }
    try { await this.sync(); } catch (e) {
      if (e instanceof NeedPassphrase) { this.store.channel = null; this.account.channel = null; }
      throw e;
    }
    await this.save();
  }

  /** Switches to the key of the Khazna found on Telegram (its passphrase was just verified). */
  async adopt(header, master) {
    this.header = validateHeader(header);
    this.master.fill(0);
    this.master = Buffer.from(master);
    this.cache.clear();
    await this.local.saveHeader(header);
    await this.attach();
  }

  /**
   * The channel was deleted on Telegram, and its files with it. Forgets those files (folders stay)
   * so that attach() can start a new channel.
   */
  async replaceLostChannel() {
    await this.syncing;
    // Never drop the file list unless Telegram confirms the channel really is gone.
    if (this.store.channel) {
      try {
        await this._snapshots(1);
        this.channelGone = false;
        throw new Error('Your channel is still there, so nothing was changed.');
      } catch (e) { if (!isChannelGone(e)) throw e; }
    }
    this.tree.forgetContents();
    this.store.channel = null;
    Object.assign(this.account, { channel: null, lastSnapshot: 0, garbage: [] });
    this.syncError = null;
    this.cache.clear();
    this.dirty = true;
    await this.save();
  }

  // ---------- index snapshots ----------

  async _snapshots(limit) {
    const found = [];
    for await (const m of this.store.history()) {
      if (m.caption?.startsWith(INDEX_MARK)) { found.push(m); if (found.length >= limit) break; }
    }
    return found;
  }

  async _readSnapshot(message) {
    if (message.size > MAX_SNAPSHOT) throw new TamperedError('The index stored on Telegram is not valid.');
    const pieces = [];
    for (let i = 0; i < Math.ceil(message.size / CIPHER_CHUNK); i++) pieces.push(await this.store.readChunk(message.id, i));
    const raw = Buffer.concat(pieces);
    const bad = () => new TamperedError('The index stored on Telegram is damaged or was changed.');
    if (raw.length < 12 || raw.toString('latin1', 0, 4) !== 'KHZ1') throw bad();
    const length = raw.readUInt32BE(4);
    if (length > 4096 || raw.length < 8 + length) throw bad();
    let header;
    try { header = validateHeader(JSON.parse(raw.toString('utf8', 8, 8 + length))); } catch { throw bad(); }
    if (header.id !== this.header.id) throw new NeedPassphrase(header);
    // The header's hash is part of the authenticated context: swapping the header breaks this.
    const plain = open(derive(this.master, 'snapshot'), raw.subarray(8 + length), `snapshot/${headerHash(header)}`);
    const body = JSON.parse(gunzipSync(plain, { maxOutputLength: MAX_SNAPSHOT }).toString('utf8'));
    return { header, body };
  }

  async _pull() {
    const [latest] = await this._snapshots(1);
    if (!latest || latest.id === this.account.lastSnapshot) return !latest;
    const { header, body } = await this._readSnapshot(latest);
    const { gained, ahead } = this.tree.merge(body.nodes);
    // The passphrase was changed on another computer.
    if (body.headerAt > (this.account.headerAt ?? 0) && headerHash(header) !== headerHash(this.header)) {
      this.header = header; this.account.headerAt = body.headerAt;
      await this.local.saveHeader(header);
    }
    this.account.lastSnapshot = latest.id;
    if (gained) { this.cache.clear(); this._saveSoon(); this.onChange(); }
    return ahead;
  }

  async _push(replaceAll) {
    if (this.closed) throw new Error('Khazna was locked.');
    this.dirty = false;
    try {
      const head = Buffer.from(JSON.stringify(this.header), 'utf8');
      const length = Buffer.alloc(4); length.writeUInt32BE(head.length);
      const body = gzipSync(JSON.stringify({ device: hostname(), at: Date.now(), headerAt: this.account.headerAt ?? 0, nodes: this.tree.toJSON() }));
      const raw = Buffer.concat([Buffer.from('KHZ1'), length, head, seal(derive(this.master, 'snapshot'), body, `snapshot/${headerHash(this.header)}`)]);
      const id = await this.store.upload(rechunk([raw], CIPHER_CHUNK), { caption: `${INDEX_MARK}v1`, total: raw.length });
      this.account.lastSnapshot = id;
      // Only tidy up after the new snapshot is safely stored.
      const ours = (await this._snapshots(replaceAll ? Infinity : KEEP_SNAPSHOTS + 5)).filter((m) => m.id < id);
      const old = ours.slice(replaceAll ? 0 : KEEP_SNAPSHOTS - 1).map((m) => m.id);
      if (old.length) await this.store.remove(old);
    } catch (e) { this.dirty = true; throw e; }
  }

  /** Merges what other computers changed, then uploads our changes if there are any. */
  sync({ replaceAll = false } = {}) {
    const run = async () => {
      if (this.closed || !this.store.channel) return;
      clearTimeout(this.pushTimer); this.pushBy = null;
      try {
        const ahead = await this._pull();
        if (ahead || this.dirty || replaceAll) await this._push(replaceAll);
        // Purged files are deleted only once no stored index points at them any more.
        const garbage = this.account.garbage ?? [];
        if (garbage.length) { await this.store.remove(garbage); this.account.garbage = []; }
        this.syncError = null;
        this.channelGone = false;
        this.syncedAt = Date.now();
        await this.save();
      } catch (e) {
        if (!(e instanceof NeedPassphrase)) { this.syncError = e; this.log(`Sync failed: ${e.message}`); if (isChannelGone(e)) this.channelGone = true; else if (this.dirty) this._pushSoon(); }
        throw e;
      } finally { this.onChange(); }
    };
    const p = this.syncing.then(run, run);
    this.syncing = p.catch(() => {});
    return p;
  }

  // ---------- writing files ----------

  _caption(blobId, info) {
    // Enough to rebuild the index from the channel alone, encrypted like everything else.
    let json = JSON.stringify(info);
    if (Buffer.byteLength(json) > 690) json = JSON.stringify({ ...info, o: '' });
    if (Buffer.byteLength(json) > 690) json = JSON.stringify({ ...info, o: '', n: `${[...info.n].slice(0, 80).join('')}` });
    return FILE_MARK + Buffer.concat([blobId, seal(blobKey(this.master, blobId, 'caption'), Buffer.from(json), 'caption')]).toString('base64url');
  }

  /**
   * Encrypts and uploads `source` to `path`. The file appears in the drive only after Telegram
   * has confirmed every part. `size` is required to be exact when given.
   */
  async write(path, source, { size, mtime = Date.now(), signal } = {}) {
    const { name } = this.tree.checkTarget(path);
    const fileId = newBlobId().toString('hex');
    const t = this._track('up', name, size);
    const blobs = [];
    const { chunksPerPart } = this;
    const input = peekable(rechunk(source, PLAIN_CHUNK));
    try {
      let total = 0;
      while (await input.peek() !== undefined) {
        if (this.closed) throw new Error('Khazna was locked.');
        const blobId = newBlobId();
        const key = blobKey(this.master, blobId);
        const expected = size === undefined ? undefined : Math.min(size - total, chunksPerPart * PLAIN_CHUNK);
        if (expected !== undefined && expected <= 0) throw new Error('The file changed while it was being uploaded.');
        let plain = 0;
        const encrypt = async function* encrypt() {
          for (let i = 0; i < chunksPerPart; i++) {
            const chunk = await input.next();
            const last = i === chunksPerPart - 1 || await input.peek() === undefined;
            plain += chunk.length;
            yield encryptChunk(key, i, last, chunk);
            if (last) return;
          }
        };
        const caption = this._caption(blobId, { f: fileId, k: blobs.length, n: name, o: path, m: mtime, z: size ?? -1 });
        const before = t.done;
        const message = await this.store.upload(encrypt(), {
          caption,
          signal,
          total: expected === undefined ? undefined : cipherSize(expected),
          onProgress: (n) => { t.done = before + n; this._progress(); },
        });
        blobs.push({ m: message, i: blobId.toString('hex'), s: plain });
        total += plain;
      }
      if (size !== undefined && total !== size) throw new Error('The file changed while it was being uploaded.');
      if (this.closed) throw new Error('Khazna was locked.');
      const node = this.tree.putFile(path, { size: total, blobs, mtime });
      this._untrack(t);
      return node;
    } catch (e) {
      await input.close().catch(() => {});
      if (blobs.length) await this.store.remove(blobs.map((b) => b.m)).catch(() => {});
      this._untrack(t, e);
      throw e;
    }
  }

  // ---------- reading files ----------

  async _chunk(blob, index, signal) {
    const id = `${blob.i}/${index}`;
    const hit = this.cache.get(id);
    if (hit) { this.cache.delete(id); this.cache.set(id, hit); return hit; }
    const count = Math.ceil(blob.s / PLAIN_CHUNK);
    const promise = (async () => {
      const data = await this.store.readChunk(blob.m, index, signal);
      if (this.closed) throw new Error('Khazna was locked.');
      const plain = decryptChunk(blobKey(this.master, Buffer.from(blob.i, 'hex')), index, index === count - 1, data);
      if (plain.length !== Math.min(PLAIN_CHUNK, blob.s - index * PLAIN_CHUNK)) throw new TamperedError();
      return plain;
    })();
    this.cache.set(id, promise);
    promise.catch(() => this.cache.delete(id));
    while (this.cache.size > 24) this.cache.delete(this.cache.keys().next().value);
    return promise;
  }

  /** Streams the bytes from `start` to `end` (inclusive), fetching a few chunks ahead. */
  async* read(node, start = 0, end = node.s - 1) {
    const wanted = [];
    let base = 0;
    for (const blob of node.b) {
      const from = Math.max(start, base) - base; const to = Math.min(end, base + blob.s - 1) - base;
      if (from <= to) {
        for (let i = Math.floor(from / PLAIN_CHUNK); i <= Math.floor(to / PLAIN_CHUNK); i++) {
          wanted.push([blob, i, Math.max(0, from - i * PLAIN_CHUNK), Math.min(PLAIN_CHUNK, to - i * PLAIN_CHUNK + 1)]);
        }
      }
      base += blob.s;
    }
    const ahead = [];
    for (let n = 0; n < wanted.length; n++) {
      while (ahead.length < 4 && n + ahead.length < wanted.length) {
        const [blob, i] = wanted[n + ahead.length];
        const p = this._chunk(blob, i); p.catch(() => {});
        ahead.push(p);
      }
      const plain = await ahead.shift();
      yield plain.subarray(wanted[n][2], wanted[n][3]);
    }
  }

  // ---------- transfers shown in the window ----------

  _track(kind, name, size) {
    const t = { id: this.nextId++, kind, name, size: size ?? null, done: 0, state: 'active' };
    this.transfers.set(t.id, t); this.onChange();
    return t;
  }

  _progress() { const now = Date.now(); if (now - (this.lastProgress ?? 0) > 250) { this.lastProgress = now; this.onChange(); } }

  _untrack(t, error) {
    if (error) { t.state = 'failed'; t.error = error.message; } else this.transfers.delete(t.id);
    const failed = [...this.transfers.values()].filter((x) => x.state === 'failed');
    for (const x of failed.slice(0, -20)) this.transfers.delete(x.id);
    this.onChange();
  }

  busy() { return [...this.transfers.values()].some((t) => t.state === 'active'); }

  // ---------- trash and repair ----------

  async purgeTrash(everything = false) {
    const before = Date.now() - TRASH_DAYS * 86400000;
    const messages = this.tree.purge((n) => everything || n.d < before);
    if (!messages.length) return;
    this.account.garbage = [...(this.account.garbage ?? []), ...messages];
    await this.save();
    await this.sync({ replaceAll: true }); // older snapshots still point at the purged files
  }

  /** Re-creates entries for files that are on Telegram but in no index. */
  async rebuild() {
    const known = new Set();
    for (const n of this.tree.nodes.values()) for (const b of n.b ?? []) known.add(b.i);
    const files = new Map();
    for await (const m of this.store.history()) {
      if (!m.caption?.startsWith(FILE_MARK)) continue;
      const raw = Buffer.from(m.caption.slice(FILE_MARK.length), 'base64url');
      const blobId = raw.subarray(0, 16);
      if (known.has(blobId.toString('hex'))) continue;
      let info;
      try { info = JSON.parse(open(blobKey(this.master, blobId, 'caption'), raw.subarray(16), 'caption').toString('utf8')); } catch { continue; }
      const plain = m.size - 16 * Math.ceil(m.size / CIPHER_CHUNK);
      const f = files.get(info.f) ?? { info, blobs: [] };
      f.blobs[info.k] = { m: m.id, i: blobId.toString('hex'), s: plain };
      files.set(info.f, f);
    }
    let restored = 0;
    for (const { info, blobs } of files.values()) {
      const size = blobs.reduce((sum, b) => sum + (b?.s ?? 0), 0);
      if (blobs.includes(undefined) || Object.keys(blobs).length !== blobs.length || (info.z >= 0 && info.z !== size)) continue;
      try {
        checkName(info.n);
        let dir = '/Recovered';
        if (!this.tree.get(dir)) this.tree.mkdir(dir);
        for (const part of splitPath(info.o).slice(0, -1)) { dir += `/${part}`; if (!this.tree.get(dir)) this.tree.mkdir(dir); }
        let path = `${dir}/${info.n}`;
        for (let i = 2; this.tree.get(path); i++) path = `${dir}/(${i}) ${info.n}`;
        this.tree.putFile(path, { size, blobs, mtime: info.m });
        restored++;
      } catch (e) { if (!(e instanceof PathError)) throw e; }
    }
    return restored;
  }

  /** Forgets the keys and everything decrypted. */
  async close() {
    if (this.closed) return;
    clearTimeout(this.pushTimer);
    // Without a connection a sync can wait forever; unsent changes are sent next time.
    await Promise.race([this.syncing, new Promise((r) => { setTimeout(r, 3000); })]);
    await this.save().catch((e) => this.log(`Could not save the index: ${e.message}`));
    this.closed = true;
    clearTimeout(this.saveTimer);
    this.master.fill(0);
    this.cache.clear();
    this.tree = new Tree();
    await this.store.close();
  }
}
