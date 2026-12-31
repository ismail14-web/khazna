// Shows the local server as a drive letter.
//   full mode:  rclone + WinFsp, if the person installed them (see scripts/get-drive-tools.js)
//   basic mode: the network-drive support built into Windows, with a file size limit (50 MB
//               unless changed in Windows)
// Programs are started by full path and without a shell, so neither PATH nor a file name can
// smuggle in another command.
import { execFile, spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';

const system32 = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32');
const WINFSP = path.join(process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)', 'WinFsp', 'bin', 'winfsp-x64.dll');

const run = (exe, args, timeout = 60000) => new Promise((resolve) => {
  execFile(exe, args, { windowsHide: true, timeout }, (e, out, err) => resolve({ ok: !e, text: `${out}${err}`.trim() }));
});
const exists = (p) => fs.access(p).then(() => true, () => false);
const sleep = (ms) => new Promise((r) => { setTimeout(r, ms); });

export function checkLetter(letter) {
  if (!/^[D-Z]$/.test(letter)) throw new Error('Choose a drive letter from D to Z.');
  return letter;
}

export async function freeLetters() {
  const all = [...'DEFGHIJKLMNOPQRSTUVWXYZ'];
  // Remembered but disconnected network drives also own their letter.
  const { text } = await run(path.join(system32, 'net.exe'), ['use']);
  const used = await Promise.all(all.map(async (l) => text.includes(` ${l}: `) || exists(`${l}:\\`)));
  return all.filter((_, i) => !used[i]);
}

export class Mount {
  constructor({ rclone, tempDir, log = () => {}, onLost = () => {} }) {
    Object.assign(this, { rclone, tempDir, log, onLost });
    this.letter = null; this.mode = null; this.child = null;
  }

  static mode(rclone) { return existsSync(rclone) && existsSync(WINFSP) ? 'full' : 'basic'; }

  async mount(server, letter) {
    checkLetter(letter);
    if (this.letter) await this.unmount();
    if (!(await freeLetters()).includes(letter)) throw new Error(`${letter}: is already in use. Choose another letter.`);
    if (Mount.mode(this.rclone) === 'full') await this._full(server, letter); else await this._basic(server, letter);
    this.letter = letter;
  }

  async _basic(server, letter) {
    const r = await run(path.join(system32, 'net.exe'), ['use', `${letter}:`, `\\\\127.0.0.1@${server.port}\\${server.secret}`, '/persistent:no']);
    if (!r.ok) {
      this.log(`net use failed: ${r.text.replaceAll(server.secret, '***')}`);
      throw new Error('Windows could not connect the drive. The Windows service "WebClient" may be turned off. You can still use the Files page.');
    }
    this.mode = 'basic';
  }

  async _full(server, letter) {
    await this.clean();
    // rclone may hold a short-lived plain copy of a file that a program edits in place.
    const cache = path.join(this.tempDir, randomUUID());
    await fs.mkdir(cache, { recursive: true });
    const child = spawn(this.rclone, [
      'mount', ':webdav:', `${letter}:`, '--webdav-vendor=other', '--config=NUL', '--volname=Khazna', '--network-mode=false',
      '--vfs-cache-mode=minimal', '--vfs-cache-max-age=1m', '--vfs-write-back=2s', '--vfs-read-chunk-size=8M', '--buffer-size=0',
      '--dir-cache-time=5s', '--poll-interval=0', '--timeout=2h', '--log-level=ERROR', `--cache-dir=${cache}`, `--temp-dir=${cache}`,
    ], {
      windowsHide: true,
      stdio: ['ignore', 'ignore', 'pipe'],
      // The address holds the secret, so it goes through the environment, not the command line.
      env: { SystemRoot: process.env.SystemRoot, TEMP: cache, TMP: cache, RCLONE_WEBDAV_URL: server.url },
    });
    this.child = child;
    let last = ''; let ended = false;
    child.stderr.on('data', (d) => { last = d.toString().replaceAll(server.secret, '***').trim().slice(-300); this.log(`rclone: ${last}`); });
    child.on('error', (e) => { ended = true; last = e.message; });
    child.on('exit', () => { ended = true; if (this.child === child) { this.child = null; this.letter = null; this.mode = null; this.onLost(); } });
    for (let i = 0; i < 240 && !ended; i++) {
      if (await exists(`${letter}:\\`)) { this.mode = 'full'; return; }
      await sleep(250);
    }
    this.child = null; child.kill();
    throw new Error(`The drive did not start. ${last}`);
  }

  async unmount() {
    const { letter, mode, child } = this;
    this.letter = null; this.mode = null; this.child = null;
    if (mode === 'basic' && letter) await run(path.join(system32, 'net.exe'), ['use', `${letter}:`, '/delete', '/y']);
    if (child && child.exitCode === null) { const gone = new Promise((r) => { child.once('exit', r); }); child.kill(); await Promise.race([gone, sleep(5000)]); }
    await this.clean();
  }

  async clean() { await fs.rm(this.tempDir, { recursive: true, force: true }).catch(() => {}); }
}
