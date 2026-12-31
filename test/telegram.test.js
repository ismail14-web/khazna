import test from 'node:test';
import assert from 'node:assert/strict';
import Long from 'long';
import { tl } from '@mtcute/core';
import { CIPHER_CHUNK } from '../src/crypto.js';
import { TelegramStore, TelegramTransport, isTelegramAddress } from '../src/telegram.js';
import { random } from './fake.js';

test('the app can connect to Telegram addresses and nowhere else', async () => {
  for (const ip of ['149.154.167.50', '149.154.175.53', '91.108.56.130', '2001:67c:4e8:f002::a']) assert.ok(isTelegramAddress(ip), ip);
  for (const ip of ['127.0.0.1', '8.8.8.8', '149.154.176.1', '192.168.1.1', '::1', '::ffff:8.8.8.8', 'example.com', '']) assert.ok(!isTelegramAddress(ip), ip);
  await assert.rejects(new TelegramTransport().connect({ ipAddress: '8.8.8.8', port: 443 }), /Refused/);
});

function storeWith(behaviour = {}) {
  const s = new TelegramStore({ apiId: 1, apiHash: 'x', channel: { id: 5, hash: '77' } });
  const parts = []; const calls = []; const removed = [];
  const doc = (size) => ({ id: 9, text: '', media: { raw: { _: 'document', size, dcId: 2, id: Long.ONE, accessHash: Long.ONE, fileReference: new Uint8Array([calls.length]) } } });
  s.client = {
    call: async (r) => {
      calls.push(r);
      if (r._.startsWith('upload.save')) { await new Promise((ok) => { setTimeout(ok, Math.random() * 4); }); parts[r.filePart] = Buffer.from(r.bytes); return true; }
      return behaviour.getFile(r, calls);
    },
    sendMedia: async (_p, media) => { calls.push(media); return doc(behaviour.size ?? Buffer.concat(parts).length); },
    getMessages: async () => [doc(1)],
    deleteMessagesById: async (_p, ids) => { removed.push(...ids); },
  };
  return { s, parts, calls, removed };
}
const cut = async function* cut(d) { for (let i = 0; i < d.length; i += CIPHER_CHUNK) yield d.subarray(i, i + CIPHER_CHUNK); };

test('uploads arrive complete and in order for every size', async () => {
  for (const size of [1, CIPHER_CHUNK, 3 * CIPHER_CHUNK, 20 * CIPHER_CHUNK, 20 * CIPHER_CHUNK + 1, 21 * CIPHER_CHUNK, 25 * CIPHER_CHUNK + 5]) {
    for (const total of [size, undefined]) {
      const { s, parts, calls } = storeWith(); const data = random(size);
      assert.equal(await s.upload(cut(data), { caption: 'c', total }), 9);
      assert.ok(Buffer.concat(parts).equals(data), String(size));
      const count = Math.ceil(size / CIPHER_CHUNK); const saves = calls.filter((c) => c._.startsWith('upload.save'));
      const big = size > 20 * CIPHER_CHUNK;
      assert.equal(saves.length, count);
      assert.ok(saves.every((c) => c._ === (big ? 'upload.saveBigFilePart' : 'upload.saveFilePart') && c.bytes.length > 0));
      if (big) assert.equal(saves.find((c) => c.filePart === count - 1).fileTotalParts, count);
      assert.equal(calls.at(-1).file.parts, count);
    }
  }
});

test('a size mismatch at Telegram is noticed and cleaned up', async () => {
  const { s, removed } = storeWith({ size: 3 });
  await assert.rejects(s.upload(cut(random(10)), { caption: 'c', total: 10 }), /different number/);
  assert.deepEqual(removed, [9]);
  await assert.rejects(storeWith().s.upload(cut(random(10)), { caption: 'c', total: 11 }), /changed/);
});

test('expired links and moved files are retried; redirects elsewhere are refused', async () => {
  let n = 0;
  const { s } = storeWith({ getFile: () => { n++; if (n === 1) throw new tl.RpcError(400, 'FILE_REFERENCE_EXPIRED'); return { _: 'upload.file', bytes: new Uint8Array([4, 2]) }; } });
  assert.deepEqual([...await s.readChunk(9, 0)], [4, 2]); assert.equal(n, 2);
  await assert.rejects(storeWith({ getFile: () => ({ _: 'upload.fileCdnRedirect' }) }).s.readChunk(9, 0), /refused/);
});
