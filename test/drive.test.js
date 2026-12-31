import test from 'node:test';
import assert from 'node:assert/strict';
import { CIPHER_CHUNK, PLAIN_CHUNK, changePassphrase, createVault, unlockVault } from '../src/crypto.js';
import { NeedPassphrase } from '../src/drive.js';
import { FakeCloud, PASS, collect, makeDrive, random, testVault } from './fake.js';

const everything = (cloud) => Buffer.concat(cloud.channels.flatMap((c) => [...c.messages.values()].flatMap((m) => [m.data, Buffer.from(m.caption)])));

test('files of awkward sizes survive, in one or several parts, and can be read from anywhere', async (t) => {
  const d = await makeDrive(t, new FakeCloud(), { chunksPerPart: 2 });
  for (const size of [0, 1, PLAIN_CHUNK - 1, PLAIN_CHUNK, PLAIN_CHUNK + 1, 2 * PLAIN_CHUNK, 5 * PLAIN_CHUNK + 77]) {
    const data = random(size);
    for (const known of [size, undefined]) {
      const n = await d.write('/f', [data.subarray(0, 100), data.subarray(100)], { size: known });
      assert.equal(n.b.length, Math.ceil(size / (2 * PLAIN_CHUNK)));
      assert.deepEqual(await collect(d.read(n)), data);
      for (const [a, b] of [[0, 0], [size - 1, size - 1], [PLAIN_CHUNK - 3, PLAIN_CHUNK + 3], [2 * PLAIN_CHUNK - 1, 4 * PLAIN_CHUNK]]) {
        if (a >= 0 && b < size) assert.deepEqual(await collect(d.read(n, a, b)), data.subarray(a, b + 1), `${size}: ${a}-${b}`);
      }
    }
  }
});

test('Telegram never sees names, folders or contents', async (t) => {
  const cloud = new FakeCloud(); const d = await makeDrive(t, cloud);
  d.tree.mkdir('/SecretFolder');
  await d.write('/SecretFolder/payslip-karim.txt', [Buffer.from('my salary is private '.repeat(50))]);
  await d.sync();
  const all = everything(cloud).toString('latin1');
  for (const leak of ['SecretFolder', 'payslip', 'salary']) assert.ok(!all.includes(leak), leak);
});

test('identical files look different on Telegram', async (t) => {
  const cloud = new FakeCloud(); const d = await makeDrive(t, cloud); const data = random(1000);
  const a = await d.write('/a', [data]); const b = await d.write('/b', [data]);
  assert.notDeepEqual(d.store.messages.get(a.b[0].m).data, d.store.messages.get(b.b[0].m).data);
});

test('tampered, swapped and truncated data is refused', async (t) => {
  const d = await makeDrive(t, new FakeCloud());
  const n = await d.write('/a', [random(PLAIN_CHUNK * 2 + 5)]); const o = await d.write('/b', [random(PLAIN_CHUNK * 2 + 5)]);
  const m = d.store.messages.get(n.b[0].m); const good = m.data;
  const attack = async (data, why) => { m.data = data; d.cache.clear(); await assert.rejects(collect(d.read(n)), { name: 'TamperedError' }, why); };
  const flipped = Buffer.from(good); flipped[CIPHER_CHUNK + 9] ^= 1;
  await attack(flipped, 'one bit');
  await attack(d.store.messages.get(o.b[0].m).data, 'another file');
  await attack(Buffer.concat([good.subarray(CIPHER_CHUNK, 2 * CIPHER_CHUNK), good.subarray(0, CIPHER_CHUNK), good.subarray(2 * CIPHER_CHUNK)]), 'reordered');
  await attack(good.subarray(0, 2 * CIPHER_CHUNK), 'cut off');
});

test('a failed upload leaves no file and no leftovers', async (t) => {
  const d = await makeDrive(t, new FakeCloud(), { chunksPerPart: 2 });
  await d.write('/keep', [Buffer.from('old')]);
  const before = d.store.messages.size;
  d.store.failAfter = d.store.sent + 3;
  await assert.rejects(d.write('/keep', [random(PLAIN_CHUNK * 6)]), /connection lost/);
  assert.equal(d.store.messages.size, before);
  assert.equal((await collect(d.read(d.tree.get('/keep')))).toString(), 'old');
  d.store.failAfter = Infinity;
  await assert.rejects(d.write('/x', [random(10)], { size: 11 }), /changed/);
  await assert.rejects(d.write('/x', [random(12)], { size: 11 }), /changed/);
  assert.equal(d.tree.get('/x'), null);
});

test('two computers share one drive', async (t) => {
  const cloud = new FakeCloud();
  const a = await makeDrive(t, cloud); await a.write('/from-a', [Buffer.from('A')]); await a.sync();
  const b = await makeDrive(t, cloud);
  assert.equal((await collect(b.read(b.tree.get('/from-a')))).toString(), 'A');
  await b.write('/from-b', [Buffer.from('B')]); await a.write('/from-a2', [Buffer.from('A2')]);
  await b.sync(); await a.sync(); await b.sync();
  for (const d of [a, b]) assert.deepEqual(d.tree.list('/').map((n) => n.n), ['from-a', 'from-a2', 'from-b']);
  const count = cloud.next; await a.sync(); await b.sync();
  assert.equal(cloud.next, count, 'no endless back-and-forth when nothing changed');
  for (let i = 0; i < 6; i++) { a.tree.mkdir(`/d${i}`); await a.sync(); }
  assert.equal([...a.store.messages.values()].filter((m) => m.caption.startsWith('khazna-index:')).length, 3);
});

test('a vault from another computer opens only with its own passphrase', async (t) => {
  const cloud = new FakeCloud();
  const a = await makeDrive(t, cloud); await a.write('/f', [Buffer.from('hello')]); await a.sync();
  const other = await createVault('some other passphrase');
  const b = await makeDrive(t, cloud, { vault: other, noAttach: true });
  const e = await b.attach().then(() => null, (x) => x);
  assert.ok(e instanceof NeedPassphrase);
  await assert.rejects(unlockVault(e.header, 'some other passphrase'));
  await b.adopt(e.header, await unlockVault(e.header, PASS));
  assert.equal((await collect(b.read(b.tree.get('/f')))).toString(), 'hello');
});

test('after a passphrase change no stored copy opens with the old one', async (t) => {
  const cloud = new FakeCloud(); const vault = await testVault();
  const a = await makeDrive(t, cloud, { vault }); const b = await makeDrive(t, cloud, { vault });
  await a.write('/f', [Buffer.from('1')]); await a.sync(); await b.sync();
  a.header = await changePassphrase(a.header, a.master, 'brand new passphrase'); a.account.headerAt = Date.now();
  await a.sync({ replaceAll: true });
  const snaps = [...a.store.messages.values()].filter((m) => m.caption.startsWith('khazna-index:'));
  assert.equal(snaps.length, 1);
  assert.ok(!snaps[0].data.includes(vault.header.pass.key));
  await b.sync();
  assert.deepEqual(b.header, a.header, 'the other computer follows');
});

test('a damaged or doctored index on Telegram is refused and the local one is kept', async (t) => {
  const cloud = new FakeCloud(); const a = await makeDrive(t, cloud);
  await a.write('/f', [Buffer.from('1')]); await a.sync();
  const m = [...a.store.messages.values()].findLast((x) => x.caption.startsWith('khazna-index:'));
  const good = m.data; a.account.lastSnapshot = 0;
  for (const at of [0, 5, good.length - 20, good.length - 1]) {
    m.data = Buffer.from(good); m.data[at] ^= 1;
    await assert.rejects(a.sync(), { name: 'TamperedError' }, `byte ${at}`);
  }
  // A valid but different header (same vault id) must not be accepted either.
  const other = await changePassphrase(a.header, a.master, 'attacker passphrase'); const h = Buffer.from(JSON.stringify(other));
  const len = Buffer.alloc(4); len.writeUInt32BE(h.length);
  m.data = Buffer.concat([good.subarray(0, 4), len, h, good.subarray(8 + good.readUInt32BE(4))]);
  await assert.rejects(a.sync(), { name: 'TamperedError' });
  assert.ok(a.tree.get('/f'));
});

test('emptying the trash deletes from Telegram, and only what is unused', async (t) => {
  const d = await makeDrive(t, new FakeCloud());
  const f = await d.write('/f', [random(50)]); const g = await d.write('/g', [random(50)]);
  const [fm, gm] = [f.b[0].m, g.b[0].m];
  d.tree.copy('/g', '/g2'); d.tree.remove('/f'); d.tree.remove('/g');
  await d.purgeTrash(); assert.ok(d.store.messages.has(fm), 'young trash stays');
  await d.purgeTrash(true);
  assert.ok(!d.store.messages.has(fm)); assert.ok(d.store.messages.has(gm));
  await collect(d.read(d.tree.get('/g2')));
});

test('files can be rebuilt from Telegram when the index is lost', async (t) => {
  const cloud = new FakeCloud(); const vault = await testVault();
  const a = await makeDrive(t, cloud, { vault, chunksPerPart: 2 }); const data = random(PLAIN_CHUNK * 3 + 9);
  a.tree.mkdir('/صور'); await a.write('/صور/big.bin', [data], { size: data.length });
  await a.write(`/${'ع'.repeat(250)}.txt`, [Buffer.from('long name')]);
  for (const [id, m] of a.store.messages) if (m.caption.startsWith('khazna-index:')) a.store.messages.delete(id);
  const b = await makeDrive(t, cloud, { vault, chunksPerPart: 2, noAttach: true });
  b.store.channel = a.store.channel;
  assert.equal(await b.rebuild(), 2);
  assert.deepEqual(await collect(b.read(b.tree.get('/Recovered/صور/big.bin'))), data);
  assert.equal(await b.rebuild(), 0);
});

test('locking wipes the key', async (t) => {
  const d = await makeDrive(t, new FakeCloud()); const n = await d.write('/f', [random(9)]);
  await d.close();
  assert.ok(d.master.every((x) => x === 0)); assert.equal(d.cache.size, 0);
  await assert.rejects(collect(d.read(n)));
});
