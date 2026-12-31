// Checks the real Windows drive letter with fake Telegram storage. Not part of `npm test`,
// because it briefly connects a drive letter on this computer.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { Mount, freeLetters } from '../src/mount.js';
import { DavServer } from '../src/webdav.js';
import { FakeCloud, makeDrive, random, tempDir } from './fake.js';

const cleanup = []; const t = { after: (f) => cleanup.unshift(f) };
let mount;
try {
  const drive = await makeDrive(t, new FakeCloud()); const dir = await tempDir(t);
  const dav = new DavServer({ drive, log: console.log }); await dav.listen(); t.after(() => dav.close());
  const letter = (await freeLetters()).at(-1);
  mount = new Mount({ rclone: path.join(import.meta.dirname, '..', 'vendor', 'rclone.exe'), tempDir: path.join(dir, 'm'), log: console.log });
  console.log(`Connecting ${letter}: …`); await mount.mount(dav, letter); console.log(`Connected, ${mount.mode} mode.`);
  const on = (p) => `${letter}:\\${p}`; const data = random(3_000_000); const local = path.join(dir, 'local.bin'); await fs.writeFile(local, data);
  await fs.mkdir(on('صور')); await fs.copyFile(local, on('صور\\photo 1.bin'));
  assert.ok((await fs.readFile(on('صور\\photo 1.bin'))).equals(data)); console.log('Copy in and read back: ok');
  assert.equal(drive.tree.get('/صور/photo 1.bin').s, data.length);
  await fs.rename(on('صور\\photo 1.bin'), on('صور\\renamed.bin')); assert.deepEqual(await fs.readdir(on('صور')), ['renamed.bin']); console.log('Rename and list: ok');
  await fs.rm(on('صور\\renamed.bin')); await fs.rmdir(on('صور')); assert.deepEqual(drive.tree.list('/'), []); console.log('Delete: ok');
  console.log('PASSED');
} finally { await mount?.unmount(); for (const f of cleanup) await f(); }
