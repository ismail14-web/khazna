// All cryptography lives in this file. It only combines Node's built-in primitives
// (scrypt, HKDF-SHA256, AES-256-GCM); there is no home-made cipher.
//
//   passphrase ──scrypt──► wrapping key ──unwraps──► master key (random, 256 bit)
//   recovery code ─HKDF──► wrapping key ──unwraps──► the same master key
//   master key ──HKDF(random blob id)──► one fresh key per uploaded blob
//
// Every blob is a sequence of independently authenticated 512 KiB chunks. The nonce is the
// chunk number plus a "this is the last chunk" flag, so chunks cannot be modified, reordered,
// dropped, or cut off at the end without decryption failing.
import {
  createCipheriv, createDecipheriv, createHash, hkdfSync, randomBytes, scrypt as scryptCb,
} from 'node:crypto';
import { promisify } from 'node:util';

const scrypt = promisify(scryptCb);

export const TAG = 16;
export const CIPHER_CHUNK = 512 * 1024; // also Telegram's largest transfer unit
export const PLAIN_CHUNK = CIPHER_CHUNK - TAG;
export const CHUNKS_PER_PART = 2048; // 1 GiB per Telegram message

// 128 MiB of memory per guess makes offline guessing expensive.
const KDF = Object.freeze({ name: 'scrypt', N: 2 ** 17, r: 8, p: 1 });
export const MIN_PASSPHRASE = 12;

export class WrongKeyError extends Error {
  constructor(message = 'Wrong passphrase or recovery code.') { super(message); this.name = 'WrongKeyError'; }
}
export class TamperedError extends Error {
  constructor(message = 'This data was changed or damaged after Khazna stored it. It was not opened.') {
    super(message); this.name = 'TamperedError';
  }
}

const utf8 = (s) => Buffer.from(s, 'utf8');

export function derive(master, purpose, salt = Buffer.alloc(0)) {
  return Buffer.from(hkdfSync('sha256', master, salt, utf8(`khazna/v1/${purpose}`), 32));
}

/** Encrypts a small value with a random nonce. Output: nonce(12) | ciphertext | tag(16). */
export function seal(key, plain, context) {
  const nonce = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: TAG });
  c.setAAD(utf8(context));
  return Buffer.concat([nonce, c.update(plain), c.final(), c.getAuthTag()]);
}

export function open(key, sealed, context) {
  if (sealed.length < 12 + TAG) throw new TamperedError();
  const d = createDecipheriv('aes-256-gcm', key, sealed.subarray(0, 12), { authTagLength: TAG });
  d.setAAD(utf8(context));
  d.setAuthTag(sealed.subarray(sealed.length - TAG));
  try {
    return Buffer.concat([d.update(sealed.subarray(12, sealed.length - TAG)), d.final()]);
  } catch { throw new TamperedError(); }
}

// ---------- vault header (safe to store next to the encrypted data) ----------

export function checkPassphrase(p) {
  if (typeof p !== 'string' || p.normalize('NFKC').length < MIN_PASSPHRASE) {
    throw new Error(`Use at least ${MIN_PASSPHRASE} characters. Four or five random words work well.`);
  }
  if (new Set(p.toLowerCase()).size < 6) throw new Error('That passphrase repeats too few characters. Mix in different words.');
}

const passKey = (passphrase, salt) => scrypt(utf8(passphrase.normalize('NFKC')), salt, 32, {
  N: KDF.N, r: KDF.r, p: KDF.p, maxmem: 256 * 1024 * 1024,
});
const wrapContext = (id, kind) => `khazna/v1/wrap/${id}/${kind}`;

async function wrapWithPassphrase(id, master, passphrase) {
  const salt = randomBytes(32);
  const key = await passKey(passphrase, salt);
  return { ...KDF, salt: salt.toString('base64'), key: seal(key, master, wrapContext(id, 'pass')).toString('base64') };
}

const B32 = 'ABCDEFGHJKMNPQRSTVWXYZ0123456789'; // no I, L, O, U: easy to copy by hand
function encodeRecovery(buf) {
  let bits = 0; let acc = 0; let out = '';
  for (const byte of buf) {
    acc = (acc << 8) | byte; bits += 8;
    while (bits >= 5) { bits -= 5; out += B32[(acc >> bits) & 31]; acc &= (1 << bits) - 1; }
  }
  return out.match(/.{4}/g).join('-');
}
function decodeRecovery(text) {
  const clean = String(text).toUpperCase().replace(/[\s-]/g, '');
  if (clean.length !== 32) return null;
  let bits = 0; let acc = 0; const out = [];
  for (const ch of clean) {
    const v = B32.indexOf(ch);
    if (v < 0) return null;
    acc = (acc << 5) | v; bits += 5;
    if (bits >= 8) { bits -= 8; out.push((acc >> bits) & 255); acc &= (1 << bits) - 1; }
  }
  return Buffer.from(out);
}

export async function createVault(passphrase) {
  checkPassphrase(passphrase);
  const master = randomBytes(32);
  const id = randomBytes(16).toString('hex');
  const code = randomBytes(20); // 160 bits: cannot be guessed, so it needs no slow hashing
  const header = {
    v: 1,
    id,
    pass: await wrapWithPassphrase(id, master, passphrase),
    recovery: { key: seal(derive(code, 'recovery', utf8(id)), master, wrapContext(id, 'recovery')).toString('base64') },
  };
  return { header, master, recoveryCode: encodeRecovery(code) };
}

/** A header can come from Telegram, so its shape and cost settings are never trusted. */
export function validateHeader(h) {
  const ok = h && h.v === 1 && /^[0-9a-f]{32}$/.test(h.id)
    && h.pass?.name === KDF.name && h.pass.N === KDF.N && h.pass.r === KDF.r && h.pass.p === KDF.p
    && typeof h.pass.salt === 'string' && Buffer.from(h.pass.salt, 'base64').length === 32
    && typeof h.pass.key === 'string' && typeof h.recovery?.key === 'string';
  if (!ok) throw new TamperedError('The vault header is not valid.');
  return h;
}

export async function unlockVault(header, secret) {
  validateHeader(header);
  const code = decodeRecovery(secret);
  if (code) {
    try { return open(derive(code, 'recovery', utf8(header.id)), Buffer.from(header.recovery.key, 'base64'), wrapContext(header.id, 'recovery')); } catch { /* may still be a passphrase */ }
  }
  const key = await passKey(String(secret), Buffer.from(header.pass.salt, 'base64'));
  try { return open(key, Buffer.from(header.pass.key, 'base64'), wrapContext(header.id, 'pass')); } catch { throw new WrongKeyError(); }
}

export async function changePassphrase(header, master, passphrase) {
  checkPassphrase(passphrase);
  return { ...header, pass: await wrapWithPassphrase(header.id, master, passphrase) };
}

export const headerHash = (header) => createHash('sha256').update(JSON.stringify(header)).digest('hex');

// ---------- blobs ----------

export const newBlobId = () => randomBytes(16);
export const cipherSize = (plain) => plain + TAG * Math.ceil(plain / PLAIN_CHUNK);

function chunkNonce(index, last) {
  const n = Buffer.alloc(12);
  n.writeUInt32BE(index, 7);
  n[11] = last ? 1 : 0;
  return n;
}

export const blobKey = (master, blobId, purpose = 'blob') => derive(master, purpose, blobId);

export function encryptChunk(key, index, last, plain) {
  const c = createCipheriv('aes-256-gcm', key, chunkNonce(index, last), { authTagLength: TAG });
  return Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]);
}

export function decryptChunk(key, index, last, data) {
  if (data.length < TAG) throw new TamperedError();
  const d = createDecipheriv('aes-256-gcm', key, chunkNonce(index, last), { authTagLength: TAG });
  d.setAuthTag(data.subarray(data.length - TAG));
  try { return Buffer.concat([d.update(data.subarray(0, data.length - TAG)), d.final()]); } catch { throw new TamperedError(); }
}

/** Re-slices any byte stream into pieces of exactly `size` bytes (the last may be shorter). */
export async function* rechunk(source, size) {
  let parts = []; let have = 0;
  for await (const piece of source) {
    let buf = Buffer.isBuffer(piece) ? piece : Buffer.from(piece);
    while (have + buf.length >= size) {
      const take = size - have;
      parts.push(buf.subarray(0, take));
      yield parts.length === 1 ? parts[0] : Buffer.concat(parts);
      buf = buf.subarray(take); parts = []; have = 0;
    }
    if (buf.length) { parts.push(buf); have += buf.length; }
  }
  if (have) yield Buffer.concat(parts);
}

/** Wraps an iterator so the next item can be inspected before it is consumed. */
export function peekable(iterable) {
  const it = iterable[Symbol.asyncIterator]();
  let held = null;
  return {
    async peek() { held ??= await it.next(); return held.done ? undefined : held.value; },
    async next() { const v = await this.peek(); if (!held.done) held = null; return v; },
    async close() { await it.return?.(); },
  };
}
