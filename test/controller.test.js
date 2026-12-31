import { createHmac } from 'node:crypto';
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdir, readFile, readdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { Controller } from '../src/controller.js';
import { LocalStore } from '../src/local.js';
import { FakeCloud, FakeStore, PASS, random, tempDir } from './fake.js';

const HASH = '0123456789abcdef0123456789abcdef';
const SESSION = 'TELEGRAM-SESSION-SECRET';

function makeStoreClass(cloud, script = {}) {
  return class extends FakeStore {
    constructor(o) { super(cloud, o.channel); this.session = o.session; this.onState = o.onState; }
    async resume() { this.onState('connected'); return script.revoked ? null : { id: 1, name: 'Tester' }; }
    async login({ ask, onInvalid, onQr, phone }) {
      this.onState('connected');
      if (!phone) { onQr('tg://login?token=abc'); return new Promise(() => {}); }
      while (await ask('code') !== '12345') onInvalid('code');
      if (await ask('password') !== '2fa') throw new Error('no');
      this.session = SESSION; return { id: 1, name: 'Tester' };
    }
  };
}
const until = async (fn) => { for (let i = 0; i < 400; i++) { if (fn()) return; await new Promise((r) => { setTimeout(r, 10); }); } throw new Error(`Timed out waiting for ${fn}`); };
const app = (dir, Store, safeStorage) => new Controller({ local: new LocalStore(path.join(dir, 'v')), rclone: 'none', tempDir: path.join(dir, 'tmp'), Store, safeStorage });

async function signIn(c, pass = PASS) {
  await c.start(); await c.create(pass); const code = c.view().recoveryCode; c.recoverySaved();
  await c.setApiKey('1234567', HASH);
  c.startLogin('+212600000000');
  await until(() => c.view().login?.step === 'code'); c.answerLogin('000');
  await until(() => c.view().login?.step === 'code'); assert.match(c.view().login.error, /not right/); c.answerLogin('12345');
  await until(() => c.view().login?.step === 'password'); c.answerLogin('2fa');
  return code;
}

test('first start to locked and back, with nothing readable left on disk', async (t) => {
  const dir = await tempDir(t); const cloud = new FakeCloud(); const Store = makeStoreClass(cloud);
  const c = app(dir, Store); const code = await signIn(c); await until(() => c.phase === 'open');
  const src = path.join(dir, 'src'); await mkdir(path.join(src, 'sub'), { recursive: true });
  const data = random(700000); await writeFile(path.join(src, 'sub', 'private-name.bin'), data); await writeFile(path.join(src, 'empty'), '');
  await c.upload('', [src]);
  assert.deepEqual(c.list('/src').map((i) => i.name), ['sub', 'empty']);
  for (const s of [HASH, SESSION, code]) assert.ok(!JSON.stringify(c.view()).includes(s), 'the window never receives secrets');
  const out = path.join(dir, 'out'); await c.download('', 'src', out);
  assert.ok((await readFile(path.join(out, 'sub', 'private-name.bin'))).equals(data));
  await c.lock();
  assert.equal(c.phase, 'locked'); assert.throws(() => c.list('/')); assert.equal(c.master, null);

  for (const f of await readdir(path.join(dir, 'v'))) {
    const raw = (await readFile(path.join(dir, 'v', f))).toString('latin1');
    for (const s of [HASH, SESSION, '1234567', 'private-name', 'Tester', PASS]) assert.ok(!raw.includes(s), `${s} in ${f}`);
  }
  const d = app(dir, Store); await d.start(); assert.equal(d.phase, 'locked');
  await assert.rejects(d.unlock('wrong wrong wrong'), /Wrong/);
  await d.unlock(code); await until(() => d.phase === 'open' && d.drive.syncedAt);
  assert.deepEqual(d.list('/').map((i) => i.name), ['src']);
  await d.lock();
});

test('a damaged download never lands under the real name', async (t) => {
  const dir = await tempDir(t); const cloud = new FakeCloud(); const c = app(dir, makeStoreClass(cloud)); await signIn(c); await until(() => c.phase === 'open');
  const src = path.join(dir, 'a.bin'); await writeFile(src, random(1200000)); await c.upload('', [src]);
  const m = [...c.store.messages.values()].find((x) => x.caption.startsWith('khazna-file:')); m.data[m.data.length - 1] ^= 1; c.drive.cache.clear();
  const outDir = path.join(dir, 'o'); await mkdir(outDir);
  await assert.rejects(c.download('', 'a.bin', path.join(outDir, 'a.bin')), /changed or damaged/);
  assert.deepEqual(await readdir(outDir), []);
  await c.lock();
});

test('second computer: asks for the existing vault passphrase, then shows the files', async (t) => {
  const cloud = new FakeCloud(); const Store = makeStoreClass(cloud);
  const one = await tempDir(t); const two = await tempDir(t);
  const a = app(one, Store); await signIn(a); await until(() => a.phase === 'open'); a.mkdir('', 'Photos'); await a.lock();
  const b = app(two, Store); await signIn(b, 'temporary other phrase'); await until(() => b.phase === 'adopt');
  await assert.rejects(b.adopt('temporary other phrase'), /Wrong/); assert.equal(b.phase, 'adopt');
  await b.adopt(PASS); assert.equal(b.phase, 'open'); assert.deepEqual(b.list('/').map((i) => i.name), ['Photos']);
  await b.lock(); await assert.rejects(b.unlock('temporary other phrase')); await b.unlock(PASS); await until(() => b.phase === 'open'); await b.lock();
});

test('an ended Telegram session asks for a new login and loses nothing', async (t) => {
  const dir = await tempDir(t); const cloud = new FakeCloud(); const script = {}; const Store = makeStoreClass(cloud, script);
  const c = app(dir, Store); await signIn(c); await until(() => c.phase === 'open'); c.mkdir('', 'Keep'); await c.lock();
  script.revoked = true; await c.unlock(PASS); await until(() => c.phase === 'login'); script.revoked = false;
  c.startLogin('+212600000000'); await until(() => c.view().login?.step === 'code'); c.answerLogin('12345');
  await until(() => c.view().login?.step === 'password'); c.answerLogin('2fa'); await until(() => c.phase === 'open');
  assert.deepEqual(c.list('/').map((i) => i.name), ['Keep']); await c.lock();
});

test('automatic unlock is off unless chosen, and can be turned off again', async (t) => {
  const dir = await tempDir(t); const Store = makeStoreClass(new FakeCloud());
  const safe = { encryptString: (s) => Buffer.from(s).map((x) => x ^ 90), decryptString: (b) => Buffer.from(b.map((x) => x ^ 90)).toString() };
  const c = app(dir, Store, safe); await signIn(c); await until(() => c.phase === 'open');
  assert.equal(c.view().settings.remember, false); assert.ok(!(await readdir(path.join(dir, 'v'))).includes('remember.bin'));
  await c.setSetting('remember', true); await c.lock();
  const d = app(dir, Store, safe); await d.start(); assert.equal(d.phase, 'open');
  await d.setSetting('remember', false); await d.lock();
  const e = app(dir, Store, safe); await e.start(); assert.equal(e.phase, 'locked');
});

test('passphrase change and sign-out', async (t) => {
  const dir = await tempDir(t); const Store = makeStoreClass(new FakeCloud()); const c = app(dir, Store); await signIn(c); await until(() => c.phase === 'open');
  await assert.rejects(c.changePassphrase('not the passphrase', 'a new long passphrase'), /Wrong/);
  await c.changePassphrase(PASS, 'a new long passphrase'); await c.lock();
  await assert.rejects(c.unlock(PASS)); await c.unlock('a new long passphrase'); await until(() => c.phase === 'open' && c.drive.syncedAt);
  await c.signOut(); assert.equal(c.phase, 'new'); assert.deepEqual(await readdir(path.join(dir, 'v')), []);
});

test('a deleted channel can be replaced by a new one, and only when it is really gone', async (t) => {
  const dir = await tempDir(t); const cloud = new FakeCloud(); const Store = makeStoreClass(cloud);
  const c = app(dir, Store); await signIn(c); await until(() => c.phase === 'open' && c.drive.syncedAt);
  const src = path.join(dir, 'a.bin'); await writeFile(src, random(5000));
  c.mkdir('', 'Keep'); await c.upload('', [src]); await c.syncNow();
  await assert.rejects(c.newChannel(), /still there/); assert.deepEqual(c.list('/').map((i) => i.name), ['Keep', 'a.bin']);
  await c.lock();

  cloud.channels[0].gone = true;
  await c.unlock(PASS); await until(() => c.view().channelGone);
  await c.newChannel();
  assert.equal(c.view().channelGone, false); assert.equal(c.view().notice, null);
  assert.equal(cloud.channels.length, 2); assert.equal(c.account.channel.id, 1);
  assert.deepEqual(c.list('/').map((i) => i.name), ['Keep']);
  await c.upload('', [src]); await c.syncNow(); assert.equal(c.view().stats.files, 1);
  await c.lock();

  cloud.channels[1].gone = true;
  await c.unlock(PASS); await until(() => c.view().channelGone);
  await c.signOut(); assert.equal(c.phase, 'new');
});

// Stands in for Windows Hello: a secret per key name, and a switch to press "Cancel".
function fakeHello() {
  const keys = new Map();
  return {
    keys, cancel: false,
    async available() { return true; },
    async create(name, challenge) { keys.set(name, random(32)); return this.sign(name, challenge); },
    async sign(name, challenge) {
      if (this.cancel) throw new Error('Windows Hello was cancelled.');
      return createHmac('sha256', keys.get(name)).update(challenge).digest();
    },
    async delete(name) { keys.delete(name); },
  };
}

test('Windows Hello unlocks only with its own signature, and leaves no trace when turned off', async (t) => {
  const dir = await tempDir(t); const cloud = new FakeCloud(); const Store = makeStoreClass(cloud); const hello = fakeHello();
  const make = () => new Controller({ local: new LocalStore(path.join(dir, 'vault')), hello, rclone: path.join(dir, 'none'), tempDir: path.join(dir, 'tmp'), Store });
  const c = make(); await signIn(c); await until(() => c.phase === 'open' && c.drive.syncedAt); await c.helloCheck;
  assert.equal(c.view().settings.hello, false);
  hello.cancel = true; await assert.rejects(c.setSetting('hello', true), /cancelled/);
  assert.equal(c.view().settings.hello, false); hello.cancel = false;
  await c.setSetting('hello', true);
  const stored = await readFile(path.join(dir, 'vault', 'hello.bin'), 'utf8');
  for (const secret of [c.master.toString('base64'), c.master.toString('hex'), PASS]) assert.ok(!stored.includes(secret));
  await c.lock(); assert.equal(c.view().hello, true);

  hello.cancel = true; await assert.rejects(c.unlockWithHello(), /cancelled/); assert.equal(c.phase, 'locked'); hello.cancel = false;
  const [[name, real]] = hello.keys;
  hello.keys.set(name, random(32)); await assert.rejects(c.unlockWithHello(), /no longer matches/); assert.equal(c.phase, 'locked');
  hello.keys.set(name, real); await c.unlockWithHello(); assert.equal(c.phase, 'open');

  // A fresh start of the app offers Hello, and never opens by itself.
  await c.lock(); const again = make(); await again.start();
  assert.equal(again.phase, 'locked'); assert.equal(again.view().hello, true);
  await again.unlockWithHello(); await until(() => again.phase === 'open' && again.drive.syncedAt);
  await again.setSetting('hello', false);
  assert.equal(hello.keys.size, 0); await assert.rejects(readFile(path.join(dir, 'vault', 'hello.bin')));
  await again.lock(); assert.equal(again.view().hello, false); await assert.rejects(again.unlockWithHello(), /not set up/);
  await again.unlock(PASS); await again.helloCheck; await until(() => again.drive.syncedAt);
  await again.setSetting('hello', true); await again.signOut();
  assert.equal(hello.keys.size, 0); await assert.rejects(readFile(path.join(dir, 'vault', 'hello.bin')));
});
