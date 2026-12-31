// The app's state machine, independent of Electron:
//   new → (recovery code shown) → key → login → [adopt] → open ⇄ locked
// The window only receives what `view()` returns. Keys, the Telegram session and the api_hash
// never leave this process.
import { createReadStream } from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import { randomBytes, randomUUID } from 'node:crypto';
import { changePassphrase, checkPassphrase, createVault, derive, open, seal, unlockVault } from './crypto.js';
import { Drive, NeedPassphrase, TRASH_DAYS } from './drive.js';
import { Mount, checkLetter, freeLetters } from './mount.js';
import { TelegramStore, explain } from './telegram.js';
import { checkName } from './tree.js';
import { DavServer } from './webdav.js';

const DEFAULTS = { autoLock: 60, letter: 'K', mountOnUnlock: false };
const AUTO_LOCK = [0, 5, 15, 60, 240];

const helloName = (header) => `Khazna-${header.id}`;
const helloContext = (header) => `khazna/v1/wrap/${header.id}/hello`;
const helloKey = (header, signature) => derive(signature, 'hello', Buffer.from(header.id));

export class Controller {
  constructor({ local, safeStorage = null, hello = null, rclone, tempDir, onChange = () => {}, Store = TelegramStore }) {
    Object.assign(this, { local, safeStorage, hello, onChange, Store });
    this.helloOn = false; this.helloAvailable = false; this.helloBusy = false;
    this.logs = [];
    this.log = (line) => { this.logs.push(`${new Date().toLocaleTimeString()}  ${line}`); if (this.logs.length > 200) this.logs.shift(); };
    this.mount = new Mount({ rclone, tempDir, log: this.log, onLost: () => { this.log('The drive stopped unexpectedly.'); this.emit(); } });
    this.phase = 'locked';
    this.online = 'offline';
    this.isRemembered = false;
    this.master = null; this.account = null; this.drive = null; this.server = null; this.login = null;
  }

  emit() { this.onChange(); }

  async start() {
    await this.mount.clean(); // leftovers of a crash
    this.header = await this.local.header();
    this.helloOn = !!(this.hello && await this.local.hello());
    // Asking Windows takes a moment, so the window does not wait for the answer.
    this.helloCheck = this.hello?.available().then((ok) => { this.helloAvailable = ok; this.emit(); }, (e) => this.log(`Windows Hello check failed: ${e.message}`));
    if (!this.header) { this.phase = 'new'; return; }
    const master = await this.local.remembered(this.safeStorage);
    if (master) {
      try { await this._unlocked(master); return; } catch (e) { this.log(`Automatic unlock failed: ${e.message}`); }
    }
    this.phase = 'locked';
  }

  view() {
    const v = { phase: this.phase, online: this.online, notice: this.notice ?? null };
    if (this.phase === 'locked') v.hello = this.helloOn;
    if (this.phase === 'recovery') v.recoveryCode = this.recoveryCode;
    if (this.phase === 'login') v.login = this.login && { step: this.login.step, qr: this.login.qr, error: this.login.error };
    if (this.phase === 'open') {
      const d = this.drive;
      Object.assign(v, {
        user: this.account.user?.name ?? '',
        stats: d.tree.stats(),
        transfers: [...d.transfers.values()],
        sync: { pending: d.dirty, error: d.syncError ? explain(d.syncError) : null, at: d.syncedAt ?? null },
        settings: { ...this.account.settings, remember: this.isRemembered, canRemember: !!this.safeStorage, hello: this.helloOn, canHello: this.helloAvailable },
        channelGone: d.channelGone,
        mounted: this.mount.letter, mountMode: Mount.mode(this.mount.rclone), trashDays: TRASH_DAYS,
      });
    }
    return v;
  }

  _need(...phases) { if (!phases.includes(this.phase)) throw new Error('That is not possible right now.'); }

  _goto(phase, notice = null) { this.phase = phase; this.notice = notice; this.emit(); }

  // ---------- vault ----------

  async create(passphrase) {
    this._need('new');
    const { header, master, recoveryCode } = await createVault(passphrase);
    this.header = header; this.master = master; this.recoveryCode = recoveryCode;
    this.account = { settings: { ...DEFAULTS } };
    await this.local.save(master, 'account', this.account);
    await this.local.saveHeader(header);
    this._goto('recovery');
  }

  recoverySaved() { this._need('recovery'); this.recoveryCode = null; this._goto('key'); }

  async unlock(secret) {
    this._need('locked');
    await this._unlocked(await unlockVault(this.header, secret));
  }

  async unlockWithHello() {
    this._need('locked');
    const stored = this.hello && await this.local.hello();
    if (!stored) throw new Error('Windows Hello is not set up. Use your passphrase.');
    if (this.helloBusy) return;
    this.helloBusy = true;
    try {
      const signature = await this.hello.sign(helloName(this.header), Buffer.from(stored.challenge, 'base64'));
      let master;
      try { master = open(helloKey(this.header, signature), Buffer.from(stored.key, 'base64'), helloContext(this.header)); } catch {
        throw new Error('Windows Hello no longer matches this vault. Use your passphrase, then turn it on again.');
      } finally { signature.fill(0); }
      // The passphrase may have been typed while the Windows Hello box was open.
      if (this.phase === 'locked') await this._unlocked(master);
    } finally { this.helloBusy = false; }
  }

  async _enableHello() {
    if (!this.hello || !this.helloAvailable) throw new Error('Windows Hello is not set up on this computer. Add a PIN or fingerprint in Windows Settings first.');
    if (this.helloBusy) throw new Error('Windows Hello is already open.');
    this.helloBusy = true;
    const { header, master } = this;
    try {
      const challenge = randomBytes(32);
      const signature = await this.hello.create(helloName(header), challenge);
      try {
        this._need('open');
        if (this.master !== master) throw new Error('Khazna was locked meanwhile. Try again.');
        const key = seal(helloKey(header, signature), master, helloContext(header));
        await this.local.saveHello({ v: 1, challenge: challenge.toString('base64'), key: key.toString('base64') });
      } finally { signature.fill(0); }
      this.helloOn = true;
      // Unlocking with no check at all would make the Hello check pointless.
      await this.local.forget();
      this.isRemembered = false;
    } finally { this.helloBusy = false; }
  }

  async _disableHello() {
    if (!this.helloOn) return;
    await this.local.forgetHello();
    this.helloOn = false;
    await this.hello?.delete(helloName(this.header)).catch((e) => this.log(`Could not remove the Windows Hello key: ${e.message}`));
  }

  async _unlocked(master) {
    const account = await this._load(master, 'account') ?? {};
    this.master = master;
    this.account = { ...account, settings: { ...DEFAULTS, ...account.settings } };
    this.isRemembered = !!(await this.local.remembered(this.safeStorage));
    if (!this.account.apiId) return this._goto('key');
    if (!this.account.session) return this._goto('login');
    await this._openDrive();
    return undefined;
  }

  /** A damaged local file is not fatal: the login can be redone and the index is on Telegram. */
  async _load(master, name) {
    try { return await this.local.load(master, name); } catch (e) { this.log(`Ignoring the damaged local file "${name}": ${e.message}`); return null; }
  }

  async lock(notice = null) {
    if (!this.master) return;
    this.login?.stop.abort(new Error('Locked.')); this.login = null;
    await this.unmountDrive();
    if (this.drive) {
      await Promise.race([this.drive.dirty && this.online === 'connected' ? this.drive.sync().catch(() => {}) : null, new Promise((r) => { setTimeout(r, 15000); })]);
      await this.drive.close();
    } else await this.store?.close();
    this.master.fill(0);
    this.drive = null; this.store = null; this.master = null; this.account = null; this.recoveryCode = null; this.online = 'offline';
    this.header = await this.local.header();
    this._goto(this.header ? 'locked' : 'new', notice);
  }

  async changePassphrase(current, next) {
    this._need('open');
    checkPassphrase(next);
    (await unlockVault(this.drive.header, current)).fill(0);
    const header = await changePassphrase(this.drive.header, this.drive.master, next);
    await this.local.saveHeader(header);
    this.header = header; this.drive.header = header;
    this.account.headerAt = Date.now();
    this.drive.dirty = true;
    await this.drive.save();
    // Removes the snapshots that the old passphrase could still open.
    await this.drive.sync({ replaceAll: true });
  }

  // ---------- signing in ----------

  async setApiKey(apiId, apiHash) {
    this._need('key', 'login');
    const id = String(apiId).trim(); const hash = String(apiHash).trim().toLowerCase();
    if (!/^\d{3,12}$/.test(id)) throw new Error('The api_id is a number, for example 1234567.');
    if (!/^[0-9a-f]{32}$/.test(hash)) throw new Error('The api_hash has 32 characters: digits and the letters a to f.');
    this.account.apiId = id; this.account.apiHash = hash;
    await this.local.save(this.master, 'account', this.account);
    this._goto('login');
  }

  changeApiKey() { this._need('login'); this._stopLogin(); this._goto('key'); }

  _makeStore(session) {
    return new this.Store({
      apiId: this.account.apiId, apiHash: this.account.apiHash, session, channel: this.account.channel,
      onState: (s) => { this.online = s; this.emit(); },
    });
  }

  _stopLogin() {
    const l = this.login;
    this.login = null;
    if (l) { l.stop.abort(new Error('Cancelled.')); l.reject?.(new Error('Cancelled.')); l.store.close(); }
  }

  /** Starts signing in with a QR code, or with a phone number when one is given. */
  startLogin(phone = null) {
    this._need('login');
    if (phone !== null && !/^\+?[\d\s()-]{6,24}$/.test(phone)) throw new Error('Enter the phone number with its country code, like +212 600 000000.');
    this._stopLogin();
    const login = { step: 'wait', qr: null, error: null, stop: new AbortController(), store: this._makeStore(null) };
    this.login = login;
    const ask = (step) => new Promise((resolve, reject) => { Object.assign(login, { step, resolve, reject }); this.emit(); });
    login.store.login({
      phone,
      ask,
      signal: login.stop.signal,
      onQr: (url) => { login.step = 'qr'; login.qr = url; this.emit(); },
      onInvalid: (kind) => { login.error = kind === 'code' ? 'That code is not right. Try again.' : 'That password is not right. Try again.'; },
    }).then(async (user) => {
      if (this.login !== login) return;
      this.login = null;
      if (this.account.user && this.account.user.id !== user.id) { this.account.channel = null; login.store.channel = null; this.account.lastSnapshot = 0; }
      this.account.user = user; this.account.session = login.store.session;
      await this.local.save(this.master, 'account', this.account);
      await this._openDrive(login.store);
    }).catch((e) => {
      if (this.login !== login) return;
      this.log(`Sign-in failed: ${explain(e)}`);
      login.store.close();
      Object.assign(login, { step: 'failed', qr: null, error: explain(e) });
      this.emit();
    });
    this.emit();
  }

  answerLogin(text) {
    const l = this.login;
    if (!l?.resolve) throw new Error('Nothing to answer right now.');
    const { resolve } = l;
    Object.assign(l, { step: 'wait', error: null, resolve: null });
    resolve(String(text));
    this.emit();
  }

  // ---------- opening the drive ----------

  async _openDrive(store = null) {
    this.store = store ?? this._makeStore(this.account.session);
    this.drive = new Drive({
      store: this.store, local: this.local, header: this.header, master: this.master, account: this.account,
      nodes: await this._load(this.master, 'index') ?? [], log: this.log, onChange: () => this.emit(),
    });
    const known = !!this.account.channel;
    if (known) this._goto('open'); else { this.phase = 'connecting'; this.emit(); }
    const ready = this._connect(this.drive, !store);
    if (!known) await ready; else ready.catch(() => {});
    if (this.phase === 'open' && this.account.settings.mountOnUnlock) this.mountDrive(this.account.settings.letter).catch((e) => { this.notice = e.message; this.emit(); });
  }

  async _connect(drive, resume) {
    try {
      if (resume) {
        const user = await this.store.resume();
        if (this.drive !== drive) return;
        if (!user) {
          await this.unmountDrive(); await drive.close();
          this.account.session = null; this.drive = null; this.store = null;
          this._goto('login', 'Telegram ended this session. Sign in again; your files are safe.');
          return;
        }
      }
      await drive.attach();
      if (this.drive !== drive) return;
      this.header = drive.header;
      if (this.phase !== 'open') this._goto('open');
      await drive.purgeTrash().catch((e) => this.log(`Trash cleanup failed: ${explain(e)}`));
    } catch (e) {
      if (this.drive !== drive) return;
      if (e instanceof NeedPassphrase) { this.remoteHeader = e.header; this._goto('adopt'); return; }
      this.log(`Could not connect: ${explain(e)}`);
      if (this.phase === 'open') { this.notice = explain(e); this.emit(); return; }
      this._goto('failed', explain(e));
    }
  }

  async retry() {
    this._need('failed');
    this.phase = 'connecting'; this.emit();
    await this._connect(this.drive, false);
  }

  /** Starts a new channel after the old one was deleted on Telegram. */
  async newChannel() {
    this._need('open');
    const { drive } = this;
    await drive.replaceLostChannel();
    this.notice = null;
    await this._connect(drive, false);
  }

  /** Opens the Khazna that already exists in this Telegram account, using its own passphrase. */
  async adopt(secret) {
    this._need('adopt');
    const master = await unlockVault(this.remoteHeader, secret);
    await this.local.forget();
    this.isRemembered = false;
    await this._disableHello();
    this.phase = 'connecting'; this.emit();
    try {
      await this.drive.adopt(this.remoteHeader, master);
      this.master.fill(0);
      this.master = master; this.header = this.drive.header;
      await this.drive.save();
      this._goto('open');
    } catch (e) { this.log(explain(e)); this.master = master; this.header = this.drive.header; this._goto('failed', explain(e)); }
  }

  // ---------- files ----------

  list(folder) {
    this._need('open');
    return this.drive.tree.list(folder).map((n) => ({ id: n.id, dir: n.t === 'd', name: n.n, size: n.s ?? 0, time: n.m }));
  }

  mkdir(folder, name) { this._need('open'); this.drive.tree.mkdir(`${folder}/${checkName(name)}`); }

  rename(folder, name, next) { this._need('open'); this.drive.tree.move(`${folder}/${checkName(name)}`, `${folder}/${checkName(next)}`); }

  remove(folder, names) { this._need('open'); for (const n of names) this.drive.tree.remove(`${folder}/${checkName(n)}`); }

  /** Uploads files and folders the person picked. Existing names are kept as older versions. */
  async upload(folder, paths) {
    this._need('open');
    const { drive } = this;
    const failed = [];
    const add = async (from, to) => {
      const st = await fs.lstat(from);
      if (st.isSymbolicLink()) return; // could lead outside the chosen folder
      if (st.isDirectory()) {
        if (!drive.tree.get(to)) drive.tree.mkdir(to);
        for (const name of await fs.readdir(from)) await attempt(path.join(from, name), `${to}/${name}`);
      } else if (st.isFile()) {
        await drive.write(to, createReadStream(from, { highWaterMark: 1 << 20 }), { size: st.size, mtime: st.mtimeMs });
      }
    };
    const attempt = async (from, to) => {
      if (drive.closed) return;
      try { await add(from, to); } catch (e) { failed.push(`${path.basename(from)}: ${explain(e)}`); this.log(`Upload failed: ${explain(e)}`); }
    };
    for (const p of paths) await attempt(p, `${folder === '/' ? '' : folder}/${path.basename(p)}`);
    if (failed.length) throw new Error(failed.slice(0, 3).join('\n') + (failed.length > 3 ? `\n…and ${failed.length - 3} more` : ''));
  }

  async download(folder, name, target) {
    this._need('open');
    const node = this.drive.tree.get(`${folder}/${checkName(name)}`);
    if (!node) throw new Error('That file does not exist.');
    if (node.t === 'd') { await this._downloadFolder(`${folder}/${name}`, target); return; }
    const t = this.drive._track('down', node.n, node.s);
    // The final name appears only once every chunk has been verified.
    const tmp = `${target}.${randomUUID().slice(0, 8)}.part`;
    try {
      const h = await fs.open(tmp, 'wx');
      try {
        for await (const c of this.drive.read(node)) { await h.writeFile(c); t.done += c.length; this.drive._progress(); }
      } finally { await h.close(); }
      await fs.utimes(tmp, new Date(), new Date(node.m)).catch(() => {});
      await fs.rename(tmp, target);
      this.drive._untrack(t);
    } catch (e) { await fs.rm(tmp, { force: true }); this.drive._untrack(t, e); throw e; }
  }

  async _downloadFolder(from, target) {
    await fs.mkdir(target, { recursive: true });
    for (const n of this.drive.tree.list(from)) await this.download(from, n.n, path.join(target, checkName(n.n)));
  }

  clearFailed() { this._need('open'); for (const t of [...this.drive.transfers.values()]) if (t.state === 'failed') this.drive.transfers.delete(t.id); this.emit(); }

  trash() { this._need('open'); return this.drive.tree.trash().map((n) => ({ id: n.id, name: n.n, from: n.o, size: n.s, time: n.d })); }

  restore(id) { this._need('open'); return this.drive.tree.pathOf(this.drive.tree.restore(String(id))); }

  async emptyTrash() { this._need('open'); await this.drive.purgeTrash(true); }

  async syncNow() { this._need('open'); this.notice = null; await this.drive.sync(); }

  async rebuild() { this._need('open'); return this.drive.rebuild(); }

  // ---------- drive letter ----------

  letters() { return freeLetters(); }

  async mountDrive(letter) {
    this._need('open');
    checkLetter(letter);
    await this.unmountDrive();
    const server = new DavServer({ drive: this.drive, log: this.log });
    await server.listen();
    this.server = server;
    try { await this.mount.mount(server, letter); } catch (e) { await server.close(); this.server = null; throw e; }
    this.account.settings.letter = letter;
    await this.drive.save();
    this.emit();
  }

  async unmountDrive() {
    await this.mount.unmount();
    const s = this.server; this.server = null;
    await s?.close();
    this.emit();
  }

  // ---------- settings ----------

  async setSetting(name, value) {
    this._need('open');
    const s = this.account.settings;
    if (name === 'autoLock' && AUTO_LOCK.includes(value)) s.autoLock = value;
    else if (name === 'mountOnUnlock' && typeof value === 'boolean') s.mountOnUnlock = value;
    else if (name === 'remember' && typeof value === 'boolean') {
      if (value && !this.safeStorage) throw new Error('Windows cannot protect the key on this account.');
      if (value) await this.local.remember(this.safeStorage, this.master); else await this.local.forget();
      this.isRemembered = value;
    } else if (name === 'hello' && typeof value === 'boolean') {
      if (value) await this._enableHello(); else await this._disableHello();
      this._need('open');
    } else throw new Error('Unknown setting.');
    await this.drive.save();
    this.emit();
  }

  /** Signs out of Telegram and removes this computer's copy. Files on Telegram stay. */
  async signOut() {
    this._need('open');
    if (this.drive.busy()) throw new Error('Wait for the transfers to finish first.');
    // Refuses to sign out while changes exist only on this computer. A deleted channel has nothing to send them to.
    await this.drive.sync().catch((e) => { if (!this.drive.channelGone) throw e; });
    await this.unmountDrive();
    await this.store.logout().catch((e) => this.log(`Telegram sign-out failed: ${explain(e)}`));
    await this.drive.close();
    await this._disableHello();
    await this.local.wipe();
    this.master.fill(0);
    this.drive = null; this.store = null; this.master = null; this.account = null; this.header = null; this.isRemembered = false;
    this._goto('new');
  }
}
