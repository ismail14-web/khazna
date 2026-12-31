import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { PLAIN_CHUNK } from '../src/crypto.js';
import { DavServer } from '../src/webdav.js';
import { FakeCloud, collect, makeDrive, random } from './fake.js';

async function setup(t) {
  const drive = await makeDrive(t, new FakeCloud());
  const dav = new DavServer({ drive }); await dav.listen(); t.after(() => dav.close());
  const ask = (method, path, { headers = {}, body, raw = false } = {}) => new Promise((ok, no) => {
    const r = http.request({ host: '127.0.0.1', port: dav.port, method, path: raw ? path : `/${dav.secret}${path}`, headers }, async (res) => {
      try { ok({ status: res.statusCode, headers: res.headers, body: await collect(res) }); } catch (e) { ok({ status: res.statusCode, broken: e }); }
    });
    r.on('error', no); r.end(body);
  });
  return { drive, dav, ask };
}

test('strangers get nothing: wrong secret, foreign Host, web pages', async (t) => {
  const { drive, dav, ask } = await setup(t); await drive.write('/f', [Buffer.from('private')]);
  const raw = (path, headers) => ask('GET', path, { raw: true, headers });
  assert.equal((await raw('/f')).status, 404);
  assert.equal((await raw(`/${'0'.repeat(48)}/f`)).status, 404);
  assert.equal((await ask('PROPFIND', '/', { raw: true })).status, 404);
  const good = `/${dav.secret}/f`;
  assert.equal((await raw(good)).body.toString(), 'private');
  for (const headers of [{ host: 'evil.example' }, { host: `localhost:${dav.port}` }, { origin: 'https://evil.example' }, { 'sec-fetch-mode': 'no-cors' }]) assert.equal((await raw(good, headers)).status, 403, JSON.stringify(headers));
  assert.equal(dav.server.address().address, '127.0.0.1');
});

test('paths cannot be used to escape or confuse', async (t) => {
  const { drive, dav, ask } = await setup(t);
  for (const p of ['/%2e%2e/x', '/a%2fb', '/a%5cb', '/%00', '/con', '/%zz']) assert.ok((await ask('PUT', p, { body: 'x' })).status >= 400, p);
  assert.equal(drive.tree.stats().files, 0);
  await drive.write('/f', [Buffer.from('1')]);
  assert.equal((await ask('MOVE', '/f', { headers: { destination: 'http://evil.example/x' } })).status, 502);
  assert.equal((await ask('MOVE', '/f', { headers: { destination: `http://127.0.0.1:${dav.port}/wrong/x` } })).status, 403);
  assert.ok((await ask('DELETE', '/')).status >= 400);
});

test('the operations File Explorer uses', async (t) => {
  const { drive, dav, ask } = await setup(t); const data = random(PLAIN_CHUNK * 2 + 321);
  const to = (p) => ({ destination: `http://127.0.0.1:${dav.port}/${dav.secret}${p}` });
  assert.equal((await ask('MKCOL', '/d')).status, 201); assert.equal((await ask('MKCOL', '/d')).status, 405);
  assert.equal((await ask('LOCK', '/d/a%20%26%20b.bin')).status, 201);
  assert.equal((await ask('PUT', '/d/a%20%26%20b.bin', { body: data })).status, 204);
  assert.ok((await ask('GET', '/d/a%20%26%20b.bin')).body.equals(data));
  const part = await ask('GET', '/d/a%20%26%20b.bin', { headers: { range: `bytes=${PLAIN_CHUNK - 5}-${PLAIN_CHUNK + 5}` } });
  assert.equal(part.status, 206); assert.ok(part.body.equals(data.subarray(PLAIN_CHUNK - 5, PLAIN_CHUNK + 6)));
  assert.ok((await ask('GET', '/d/a%20%26%20b.bin', { headers: { range: 'bytes=-9' } })).body.equals(data.subarray(-9)));
  assert.equal((await ask('GET', '/d/a%20%26%20b.bin', { headers: { range: `bytes=${data.length}-` } })).status, 416);
  const xml = (await ask('PROPFIND', '/d', { headers: { depth: '1' } })).body.toString();
  assert.ok(xml.includes('a%20%26%20b.bin') && xml.includes('a &#38; b.bin') && xml.includes(`>${data.length}<`));
  const patch = await ask('PROPPATCH', '/d/a%20%26%20b.bin', { body: '<Z:Win32LastModifiedTime>Tue, 02 Jan 2024 03:04:05 GMT</Z:Win32LastModifiedTime>' });
  assert.equal(patch.status, 207); assert.equal(drive.tree.get('/d/a & b.bin').m, Date.UTC(2024, 0, 2, 3, 4, 5));
  assert.equal((await ask('COPY', '/d/a%20%26%20b.bin', { headers: to('/d/c') })).status, 201);
  assert.equal((await ask('MOVE', '/d/c', { headers: { ...to('/d/a%20%26%20b.bin'), overwrite: 'F' } })).status, 412);
  assert.equal((await ask('MOVE', '/d', { headers: to('/e') })).status, 201);
  assert.ok((await ask('GET', '/e/c')).body.equals(data));
  assert.equal((await ask('PUT', '/nowhere/x', { body: 'x' })).status, 409);
  assert.equal((await ask('DELETE', '/e')).status, 204); assert.equal((await ask('GET', '/e/c')).status, 404);
});

test('a copy that is cut off does not appear in the drive', async (t) => {
  const { drive, dav } = await setup(t); await drive.write('/f', [Buffer.from('old')]);
  await new Promise((done) => {
    const s = net.connect(dav.port, '127.0.0.1', () => {
      s.write(`PUT /${dav.secret}/f HTTP/1.1\r\nHost: 127.0.0.1:${dav.port}\r\nContent-Length: 2000000\r\n\r\n`); s.write(random(900000));
      setTimeout(() => { s.destroy(); setTimeout(done, 200); }, 100);
    });
  });
  assert.equal((await collect(drive.read(drive.tree.get('/f')))).toString(), 'old'); assert.ok(!drive.busy());
});

test('damaged data is reported as an error, never served as a good file', async (t) => {
  const { drive, ask } = await setup(t); const n = await drive.write('/f', [random(PLAIN_CHUNK * 9)]);
  const m = drive.store.messages.get(n.b[0].m);
  m.data[m.data.length - 1] ^= 1; drive.cache.clear();
  assert.ok((await ask('GET', '/f')).broken, 'the connection breaks instead of ending normally');
  m.data[0] ^= 1; drive.cache.clear();
  assert.equal((await ask('GET', '/f')).status, 502);
});
