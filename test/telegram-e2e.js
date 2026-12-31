// END-TO-END against Telegram's official TEST datacenters (throwaway account, no real credentials).
// Exercises the real crypto, index, upload/download and sync, then runs the attacks against the
// real stored messages. Not part of `npm test` (needs network + an api_id).
//
//   1. put your key in  .telegram-test.json :  {"apiId":"1234567","apiHash":"……"}
//      (or set TELEGRAM_API_ID / TELEGRAM_API_HASH)
//   2. node test/telegram-e2e.js
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { createVault } from '../src/crypto.js';
import { PLAIN_CHUNK, decryptChunk, blobKey } from '../src/crypto.js';
import { Drive, NeedPassphrase } from '../src/drive.js';
import { LocalStore } from '../src/local.js';
import { TelegramStore, explain } from '../src/telegram.js';

const root = path.join(import.meta.dirname, '..');
async function creds() {
  if (process.env.TELEGRAM_API_ID) return { apiId: process.env.TELEGRAM_API_ID, apiHash: process.env.TELEGRAM_API_HASH };
  try { return JSON.parse(await fs.readFile(path.join(root, '.telegram-test.json'), 'utf8')); }
  catch { throw new Error('No credentials. Create .telegram-test.json with {"apiId":"…","apiHash":"…"} or set TELEGRAM_API_ID/HASH.'); }
}

const PASS = 'orange-tiger-velvet-canyon-77';
const SECRET = Buffer.from('IBAN MA64 0011 2233 • diary: I still sleep with a nightlight');
const collect = async (it) => { const a = []; for await (const c of it) a.push(c); return Buffer.concat(a); };
const pass = []; const fail = [];
const ok = (cond, msg) => { (cond ? pass : fail).push(msg); console.log(`${cond ? 'PASS' : '*** FAIL'}  ${msg}`); };

const { apiId, apiHash } = await creds();
const dir = path.join(process.env.TEMP || '/tmp', `khazna-e2e-${process.pid}`);
const local = new LocalStore(path.join(dir, 'vault'));
const { header, master } = await createVault(PASS);
await local.saveHeader(header);

const store = new TelegramStore({ apiId, apiHash, testMode: true, onState: (s) => console.log(`  [telegram: ${s}]`) });
let drive;
try {
  console.log('Signing in to a throwaway account on Telegram TEST servers…');
  const user = await store.loginTest({ debug: (m) => console.log(`  [login ${m}]`) });
  ok(!!user.id, `signed in to the test network as a throwaway account (id ${user.id})`);

  drive = new Drive({ store, local, header, master: Buffer.from(master), account: {}, chunksPerPart: 1, pushDelay: 1e9, saveDelay: 1e9 });
  console.log('Creating the real storage channel and first index snapshot…');
  await drive.attach();
  ok(!!store.channel, 'created a real private channel and uploaded the encrypted index');

  // --- real round trips ---
  drive.tree.mkdir('/Private');
  await drive.write('/Private/secret.txt', [SECRET]);
  const big = randomBytes(PLAIN_CHUNK * 2 + 123); // forces a multi-part, multi-message upload
  await drive.write('/big.bin', [big], { size: big.length });
  await drive.sync();
  ok((await collect(drive.read(drive.tree.get('/Private/secret.txt')))).equals(SECRET), 'small file: real upload → real download → correct plaintext');
  const back = await collect(drive.read(drive.tree.get('/big.bin')));
  ok(back.equals(big), `multi-part file (${big.length} bytes over ${drive.tree.get('/big.bin').b.length} messages): round-trips exactly`);

  // --- ATTACK: read every real stored message as the account holder; look for leaks ---
  const fileNode = drive.tree.get('/big.bin');
  let storedBytes = Buffer.alloc(0); const captions = [];
  for await (const m of store.history()) {
    captions.push(m.caption);
    for (let i = 0; i < Math.ceil(m.size / (PLAIN_CHUNK + 16)); i++) storedBytes = Buffer.concat([storedBytes, await store.readChunk(m.id, i)]);
  }
  const haystack = Buffer.concat([storedBytes, Buffer.from(captions.join('\u0000'))]);
  for (const [what, needle] of [['the secret contents', SECRET], ['the file name', Buffer.from('secret.txt')], ['the folder name', Buffer.from('Private')], ['the master key', master], ['the passphrase', Buffer.from(PASS)]]) {
    ok(!haystack.includes(needle), `nothing readable on Telegram: searched real messages for ${what}`);
  }

  // --- ATTACK: flip one bit of the REAL downloaded ciphertext → rejected ---
  const realChunk = await store.readChunk(fileNode.b[0].m, 0);
  const flipped = Buffer.from(realChunk); flipped[10] ^= 1;
  let rejected = false;
  try { decryptChunk(blobKey(master, Buffer.from(fileNode.b[0].i, 'hex')), 0, fileNode.b[0].s <= PLAIN_CHUNK, flipped); } catch (e) { rejected = e.name === 'TamperedError'; }
  ok(rejected, 'a single flipped bit in a real downloaded chunk is rejected by the authentication tag');

  // --- ATTACK: a thief with the SAME test account but a DIFFERENT vault passphrase ---
  const thiefStore = new TelegramStore({ apiId, apiHash, testMode: true, session: store.session, channel: store.channel });
  await thiefStore.resume();
  const thiefVault = await createVault('the thief invents their own passphrase');
  const thiefLocal = new LocalStore(path.join(dir, 'thief'));
  await thiefLocal.saveHeader(thiefVault.header);
  const thiefDrive = new Drive({ store: thiefStore, local: thiefLocal, header: thiefVault.header, master: thiefVault.master, account: { channel: store.channel }, pushDelay: 1e9, saveDelay: 1e9 });
  const err = await thiefDrive.attach().then(() => null, (e) => e);
  ok(err instanceof NeedPassphrase, 'a thief on the same account with a different passphrase is stopped (cannot read the index)');
  await thiefDrive.close();

  // --- ATTACK: delete a real file message → victim detects the hole, does not serve garbage ---
  await store.remove([fileNode.b[0].m]);
  drive.store.locations.delete(fileNode.b[0].m);
  let detected = false;
  try { await collect(drive.read(fileNode)); } catch (e) { detected = e.code === 'EMISSING' || e.name === 'TamperedError'; }
  ok(detected, 'deleting a file message on Telegram is detected on read (no silent corruption)');

  console.log(`\nEND-TO-END (real Telegram test network): ${fail.length === 0 ? `all ${pass.length} checks passed ✓` : `${fail.length} FAILED`}`);
} catch (e) {
  console.error('\nRUN ERROR:', explain(e));
  fail.push(String(e.message));
} finally {
  try { if (store.channel) { await store.deleteChannel(); console.log('Cleaned up: deleted the test channel.'); } } catch (e) { console.log('(cleanup note:', explain(e) + ')'); }
  try { await drive?.close(); } catch {}
  try { await store.close(); } catch {}
  await fs.rm(dir, { recursive: true, force: true }).catch(() => {});
}
process.exit(fail.length ? 1 : 0);
