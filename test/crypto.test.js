import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import {
  PLAIN_CHUNK, TamperedError, WrongKeyError, blobKey, changePassphrase, checkPassphrase, cipherSize, createVault, decryptChunk,
  encryptChunk, newBlobId, open, rechunk, seal, unlockVault,
} from '../src/crypto.js';
import { PASS, collect } from './fake.js';

test('passphrase and recovery code both open the vault; anything else does not', async () => {
  const { header, master, recoveryCode } = await createVault(PASS);
  assert.deepEqual(await unlockVault(header, PASS), master);
  assert.deepEqual(await unlockVault(header, recoveryCode.toLowerCase().replaceAll('-', ' ')), master);
  await assert.rejects(unlockVault(header, `${PASS}!`), WrongKeyError);
  const wrong = (recoveryCode[0] === 'A' ? 'B' : 'A') + recoveryCode.slice(1);
  await assert.rejects(unlockVault(header, wrong), WrongKeyError);
  assert.ok(!JSON.stringify(header).includes(master.toString('base64')));
});

test('changing the passphrase keeps the master key and retires the old passphrase', async () => {
  const { header, master, recoveryCode } = await createVault(PASS);
  const next = await changePassphrase(header, master, 'another long passphrase');
  assert.deepEqual(await unlockVault(next, 'another long passphrase'), master);
  assert.deepEqual(await unlockVault(next, recoveryCode), master);
  await assert.rejects(unlockVault(next, PASS), WrongKeyError);
});

test('weak passphrases and weakened headers are refused', async () => {
  assert.throws(() => checkPassphrase('short'));
  assert.throws(() => checkPassphrase('aaaaaaaaaaaaaaaaaaaa'));
  const { header } = await createVault(PASS);
  await assert.rejects(unlockVault({ ...header, pass: { ...header.pass, N: 2 } }, PASS), TamperedError);
});

test('any changed bit, moved chunk or cut-off end is detected', () => {
  const key = blobKey(randomBytes(32), newBlobId());
  const a = encryptChunk(key, 0, false, Buffer.from('first')); const b = encryptChunk(key, 1, true, Buffer.from('second'));
  assert.equal(decryptChunk(key, 0, false, a).toString(), 'first');
  for (let i = 0; i < a.length; i++) { const bad = Buffer.from(a); bad[i] ^= 1; assert.throws(() => decryptChunk(key, 0, false, bad), TamperedError); }
  assert.throws(() => decryptChunk(key, 0, true, b), TamperedError, 'moved');
  assert.throws(() => decryptChunk(key, 0, true, a), TamperedError, 'truncated: a middle chunk posing as the last');
  assert.throws(() => decryptChunk(key, 1, false, b), TamperedError, 'extended');
  assert.throws(() => decryptChunk(blobKey(randomBytes(32), newBlobId()), 0, false, a), TamperedError, 'other blob');
});

test('sealed values are bound to their purpose', () => {
  const k = randomBytes(32);
  assert.equal(open(k, seal(k, 'x', 'one'), 'one').toString(), 'x');
  assert.throws(() => open(k, seal(k, 'x', 'one'), 'two'), TamperedError);
  assert.throws(() => open(k, Buffer.alloc(3), 'one'), TamperedError);
});

test('rechunk never loses or reorders bytes', async () => {
  const data = randomBytes(10007);
  for (const [piece, size] of [[1, 7], [13, 100], [5000, 64], [10007, 10007], [3, 20000]]) {
    const source = (async function* s() { for (let i = 0; i < data.length; i += piece) yield data.subarray(i, i + piece); }());
    const out = []; for await (const c of rechunk(source, size)) out.push(c);
    assert.ok(out.slice(0, -1).every((c) => c.length === size));
    assert.deepEqual(Buffer.concat(out), data);
  }
  assert.equal((await collect(rechunk([], 5))).length, 0);
  assert.equal(cipherSize(PLAIN_CHUNK), PLAIN_CHUNK + 16);
  assert.equal(cipherSize(PLAIN_CHUNK + 1), PLAIN_CHUNK + 33);
});
