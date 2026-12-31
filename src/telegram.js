// Everything that talks to the network. There is one kind of connection in the whole app: TCP to
// an address range published by Telegram. Anything else is refused in `TelegramTransport`.
//
// This layer only ever sees encrypted chunks. It uses one private channel and never reads the
// account's other conversations (it looks at chat titles once, to find that channel again).
import {
  createCipheriv, createHash, createHmac, pbkdf2, randomFillSync,
} from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { BlockList, isIP } from 'node:net';
import { deflateSync, gunzipSync, inflateSync } from 'node:zlib';
import { IntermediatePacketCodec, MemoryStorage, tl } from '@mtcute/core';
import { TelegramClient } from '@mtcute/core/client.js';
import { BaseCryptoProvider, randomLong } from '@mtcute/core/utils.js';
import { ige256Decrypt, ige256Encrypt, initSync, SIMD_AVAILABLE } from '@mtcute/wasm';
import { connectTcp } from '@fuman/node';
import Long from 'long';
import { CIPHER_CHUNK } from './crypto.js';

export const CHANNEL_TITLE = 'Khazna';

// ---------- network allow-list: https://core.telegram.org/resources/cidr.txt ----------

const TELEGRAM = new BlockList();
for (const [net, bits] of [
  ['91.108.56.0', 22], ['91.108.4.0', 22], ['91.108.8.0', 22], ['91.108.16.0', 22], ['91.108.12.0', 22],
  ['149.154.160.0', 20], ['91.105.192.0', 23], ['91.108.20.0', 22], ['185.76.151.0', 24],
]) TELEGRAM.addSubnet(net, bits, 'ipv4');
for (const [net, bits] of [
  ['2001:b28:f23d::', 48], ['2001:b28:f23f::', 48], ['2001:67c:4e8::', 48], ['2001:b28:f23c::', 48], ['2a0a:f280::', 32],
]) TELEGRAM.addSubnet(net, bits, 'ipv6');

export function isTelegramAddress(ip) {
  const family = isIP(ip);
  return family !== 0 && TELEGRAM.check(ip, family === 6 ? 'ipv6' : 'ipv4');
}

export class TelegramTransport {
  async connect(dc, signal) {
    if (!isTelegramAddress(dc.ipAddress)) throw new Error(`Refused to connect to ${dc.ipAddress}: not a Telegram address.`);
    if (process.env.KHAZNA_DEBUG) process.stderr.write(`[khazna] connecting to Telegram DC ${dc.id} at ${dc.ipAddress}:${dc.port}\n`);
    const conn = await connectTcp({ address: dc.ipAddress, port: dc.port }, signal);
    conn.setNoDelay(true);
    conn.setKeepAlive(true);
    return conn;
  }

  packetCodec() { return new IntermediatePacketCodec(); }
}

// ---------- adapters that let mtcute run on Node (after @mtcute/node, MIT, see THIRD-PARTY-NOTICES.md) ----------

class Crypto extends BaseCryptoProvider {
  createAesCtr(key, iv) { const c = createCipheriv(`aes-${key.length * 8}-ctr`, key, iv); return { process: (d) => c.update(d) }; }
  pbkdf2(password, salt, iterations, keylen = 64, algo = 'sha512') {
    return new Promise((ok, no) => { pbkdf2(password, salt, iterations, keylen, algo, (e, k) => (e ? no(e) : ok(k))); });
  }
  sha1(d) { return createHash('sha1').update(d).digest(); }
  sha256(d) { return createHash('sha256').update(d).digest(); }
  hmacSha256(d, key) { return createHmac('sha256', key).update(d).digest(); }
  gzip(d, max) { try { return deflateSync(d, { maxOutputLength: max }); } catch (e) { if (e.code === 'ERR_BUFFER_TOO_LARGE') return null; throw e; } }
  gunzip(d) { return gunzipSync(d); }
  inflate(d, max) { return inflateSync(d, { maxOutputLength: max }); }
  randomFill(b) { randomFillSync(b); }
  async initialize() {
    const file = createRequire(import.meta.url).resolve(`@mtcute/wasm/${SIMD_AVAILABLE ? 'mtcute-simd.wasm' : 'mtcute.wasm'}`);
    initSync(await readFile(file));
  }
  createAesIge(key, iv) { return { encrypt: (d) => ige256Encrypt(d, key, iv), decrypt: (d) => ige256Decrypt(d, key, iv) }; }
}

const platform = {
  getDeviceModel: () => 'Khazna',
  getDefaultLogLevel: () => null,
  log: () => {}, // library logs could contain account details, so they go nowhere
  beforeExit: () => () => {},
};

// ---------- the store ----------

const HEAD_CHUNKS = 20; // files up to 10 MB use Telegram's small-file method
const PARALLEL = 4;
const isFileRefError = (e) => tl.RpcError.is(e) && /^FILE_REFERENCE/.test(e.text);

export class TelegramStore {
  constructor({ apiId, apiHash, session, channel, onState = () => {}, testMode = false }) {
    this.testMode = testMode; // true only for end-to-end tests against Telegram's test servers
    this.client = new TelegramClient({
      apiId: Number(apiId),
      apiHash,
      storage: new MemoryStorage(), // never written to disk by the library
      crypto: new Crypto(),
      transport: new TelegramTransport(),
      platform,
      updates: false,
      testMode,
      initConnectionOptions: { deviceModel: 'Khazna', systemVersion: 'Windows', appVersion: '0.1.0' },
    });
    this.client.onError.add(() => {});
    this.client.onConnectionState.add(onState);
    this.session = session;
    this.channel = channel; // { id, hash }
    this.locations = new Map(); // message id -> where its file lives
  }

  // ---------- account ----------

  /** Returns the signed-in user, or null when a new login is needed. */
  async resume() {
    if (!this.session) return null;
    await this.client.importSession(this.session, true);
    try { return describeUser(await this.client.getMe()); } catch (e) {
      if (tl.RpcError.is(e) && (e.code === 401 || /^(AUTH_KEY|SESSION_|USER_DEACTIVATED)/.test(e.text))) return null;
      throw e;
    }
  }

  /** `ask(kind)` resolves with what the person typed; kind is 'code' or 'password'. */
  async login({ phone, onQr, ask, onInvalid, signal }) {
    const user = await this.client.start({
      ...(phone ? { phone, code: () => ask('code') } : { qrCodeHandler: onQr }),
      password: () => ask('password'),
      codeSentCallback: () => {},
      invalidCodeCallback: onInvalid,
      abortSignal: signal,
    });
    this.session = await this.client.exportSession();
    return describeUser(user);
  }

  /** Test only: signs into a throwaway account on Telegram's test datacenters (no real credentials).
   * The test convention is a phone 99966<dc><rand> whose login code is the dc id repeated. */
  async loginTest({ debug = () => {} } = {}) {
    if (!this.testMode) throw new Error('loginTest is only for test mode.');
    let dcId = 2;
    try { dcId = await this.client.getPrimaryDcId(); } catch { /* default test DC */ }
    const phone = `99966${dcId}${String(1000 + Math.floor(Math.random() * 9000))}`;
    const sent = await this.client.sendCode({ phone });
    if (!sent?.phoneCodeHash) throw new Error('Telegram did not return a code challenge for the test number.');
    const code = String(dcId).repeat(sent.length || 5);
    debug(`phone=${phone} codeLength=${sent.length} code=${code}`);
    let auth = await this.client.call({ _: 'auth.signIn', phoneNumber: phone, phoneCodeHash: sent.phoneCodeHash, phoneCode: code });
    if (auth._ === 'auth.authorizationSignUpRequired') {
      auth = await this.client.call({ _: 'auth.signUp', phoneNumber: phone, phoneCodeHash: sent.phoneCodeHash, firstName: 'Khazna', lastName: 'Test' });
    }
    await this.client.notifyLoggedIn(auth);
    this.session = await this.client.exportSession();
    return describeUser(await this.client.getMe());
  }

  /** Test only: removes the throwaway storage channel from the test account. */
  async deleteChannel() {
    await this.client.call({ _: 'channels.deleteChannel', channel: { _: 'inputChannel', channelId: this.channel.id, accessHash: Long.fromString(this.channel.hash) } });
  }

  async logout() { await this.client.logOut(); }

  async close() { try { await this.client.destroy(); } catch { /* already closed */ } }

  // ---------- the private channel ----------

  get peer() {
    if (!this.channel) throw new Error('No storage channel yet.');
    return { _: 'inputPeerChannel', channelId: this.channel.id, accessHash: Long.fromString(this.channel.hash) };
  }

  /** Every channel this account created with our title; the caller checks what is inside. */
  async findChannels() {
    const found = [];
    for await (const { peer } of this.client.iterDialogs({ archived: 'keep' })) {
      if (peer.type === 'chat' && peer.chatType === 'channel' && peer.isCreator && peer.title === CHANNEL_TITLE) found.push(channelRef(peer));
    }
    return found;
  }

  async createChannel() {
    const chat = await this.client.createChannel({ title: CHANNEL_TITLE, description: 'Encrypted storage. Please do not delete or post here.' });
    return channelRef(chat);
  }

  /** Newest first. Yields { id, caption, size }. */
  async* history() {
    for await (const m of this.client.iterHistory(this.peer, { chunkSize: 100 })) {
      if (this._learn(m)) yield { id: m.id, caption: m.text, size: this.locations.get(m.id).size };
    }
  }

  async remove(ids) {
    for (let i = 0; i < ids.length; i += 100) await this.client.deleteMessagesById(this.peer, ids.slice(i, i + 100));
    for (const id of ids) this.locations.delete(id);
  }

  _learn(message) {
    const d = message?.media?.raw;
    if (d?._ !== 'document') return false;
    this.locations.set(message.id, {
      size: Number(d.size),
      dcId: d.dcId,
      location: { _: 'inputDocumentFileLocation', id: d.id, accessHash: d.accessHash, fileReference: d.fileReference, thumbSize: '' },
    });
    return true;
  }

  async _locate(id, fresh = false) {
    if (fresh || !this.locations.has(id)) {
      const [m] = await this.client.getMessages(this.peer, [id]);
      if (!this._learn(m)) throw Object.assign(new Error('Part of this file is missing from Telegram. It may have been deleted there.'), { code: 'EMISSING' });
    }
    return this.locations.get(id);
  }

  // ---------- encrypted blobs ----------

  /**
   * Uploads a stream of encrypted chunks (each exactly CIPHER_CHUNK, except the last).
   * `total` is the exact encrypted size when it is known in advance.
   */
  async upload(chunks, { caption, total, onProgress = () => {}, signal }) {
    const fileId = randomLong();
    const it = chunks[Symbol.asyncIterator]();
    const head = [];
    let done = false;
    while (head.length <= HEAD_CHUNKS && !done) {
      const n = await it.next();
      if (n.done) done = true; else head.push(n.value);
    }
    const big = !done; // more than HEAD_CHUNKS chunks
    let sent = 0; let index = 0; let count = big ? (total ? Math.ceil(total / CIPHER_CHUNK) : -1) : head.length;
    let failure = null;
    let turn = Promise.resolve();

    // Reads strictly in order, one chunk ahead, so the last chunk is recognised before it is sent.
    const take = () => {
      const p = turn.then(async () => {
        if (failure) return null;
        const bytes = head.shift();
        if (!bytes) return null;
        if (!done && !head.length) { const n = await it.next(); if (n.done) done = true; else head.push(n.value); }
        const at = index++;
        if (done && !head.length) count = index;
        return { bytes, at };
      });
      turn = p.catch(() => {});
      return p;
    };
    const worker = async () => {
      for (;;) {
        signal?.throwIfAborted();
        const c = await take();
        if (!c) return;
        const request = big
          ? { _: 'upload.saveBigFilePart', fileId, filePart: c.at, fileTotalParts: count, bytes: c.bytes }
          : { _: 'upload.saveFilePart', fileId, filePart: c.at, bytes: c.bytes };
        const ok = await this.client.call(request, { kind: 'upload', maxRetryCount: Infinity, floodSleepThreshold: Infinity, abortSignal: signal });
        if (!ok) throw new Error('Telegram did not accept part of the file.');
        sent += c.bytes.length;
        onProgress(sent);
      }
    };
    await Promise.all(Array.from({ length: PARALLEL }, () => worker().catch((e) => { failure ??= e; })));
    if (failure) { await it.return?.().catch?.(() => {}); throw failure; }
    signal?.throwIfAborted();
    if (total !== undefined && total !== sent) throw new Error('The file changed while it was being uploaded.');

    const file = big
      ? { _: 'inputFileBig', id: fileId, parts: index, name: 'data.bin' }
      : { _: 'inputFile', id: fileId, parts: index, name: 'data.bin', md5Checksum: '' };
    const message = await this.client.sendMedia(this.peer, {
      _: 'inputMediaUploadedDocument', file, mimeType: 'application/octet-stream', forceFile: true, attributes: [{ _: 'documentAttributeFilename', fileName: 'data.bin' }],
    }, { caption, silent: true });
    if (!this._learn(message) || this.locations.get(message.id).size !== sent) {
      await this.remove([message.id]).catch(() => {});
      throw new Error('Telegram stored a different number of bytes than was sent.');
    }
    return message.id;
  }

  /** Reads one encrypted chunk. */
  async readChunk(id, index, signal) {
    let where = await this._locate(id);
    for (let attempt = 0; ; attempt++) {
      try {
        const r = await this.client.call(
          { _: 'upload.getFile', location: where.location, offset: index * CIPHER_CHUNK, limit: CIPHER_CHUNK },
          { dcId: where.dcId, kind: 'download', maxRetryCount: 10, floodSleepThreshold: 60000, abortSignal: signal },
        );
        if (r._ !== 'upload.file') throw new Error('Telegram redirected the download somewhere else. It was refused.');
        return Buffer.from(r.bytes);
      } catch (e) {
        if (attempt >= 3) throw e;
        if (isFileRefError(e)) where = await this._locate(id, true);
        else if (tl.RpcError.is(e, 'FILE_MIGRATE_%d')) where.dcId = e.newDc;
        else throw e;
      }
    }
  }
}

const channelRef = (chat) => ({ id: chat.inputPeer.channelId, hash: chat.inputPeer.accessHash.toString() });
const describeUser = (u) => ({ id: u.id, name: u.displayName });

/** Turns Telegram's error codes into something a person can act on. */
export function explain(e) {
  const text = tl.RpcError.is(e) ? e.text : '';
  if (/API_ID/.test(text)) return 'Telegram did not accept this api_id and api_hash. Check both values at my.telegram.org.';
  if (/PHONE_NUMBER_(INVALID|BANNED|UNOCCUPIED)/.test(text)) return 'Telegram does not recognise that phone number. Include the country code, like +212.';
  if (/FLOOD_WAIT/.test(text)) return `Telegram asks you to wait ${Math.ceil((e.seconds ?? 60) / 60)} minute(s) before trying again.`;
  if (/CHANNEL_(INVALID|PRIVATE)/.test(text)) return 'The Khazna channel is gone from your Telegram account.';
  if (/CHANNELS_TOO_MUCH/.test(text)) return 'Your Telegram account is in too many channels. Leave one and try again.';
  if (/PASSWORD_HASH_INVALID/.test(text)) return 'That two-step password is not right.';
  if (text) return `Telegram answered: ${text}`;
  return e?.message || 'Something went wrong.';
}
