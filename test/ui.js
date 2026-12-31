// Drives the real window with fake Telegram storage and saves screenshots.
// Usage: electron test/ui.js --user-data-dir=<empty folder> --shots=<folder>
import { BrowserWindow, app } from 'electron';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { TelegramStore } from '../src/telegram.js';
import { FakeCloud, FakeStore, PASS } from './fake.js';

const shots = app.commandLine.getSwitchValue('shots'); mkdirSync(shots, { recursive: true });
const cloud = new FakeCloud();
for (const k of Object.getOwnPropertyNames(FakeStore.prototype)) if (k !== 'constructor') Object.defineProperty(TelegramStore.prototype, k, Object.getOwnPropertyDescriptor(FakeStore.prototype, k));
TelegramStore.prototype.login = async function login({ onQr, phone, ask }) {
  Object.assign(this, { cloud, sent: 0, failAfter: Infinity });
  if (!phone) { onQr('tg://login?token=AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA'); return new Promise(() => {}); }
  await ask('code'); this.client.onConnectionState.emit('connected'); this.session = 'x'; return { id: 1, name: 'Test account' };
};
await import('../main.js');

// Electron becomes ready only after this file has finished loading, so nothing below may block it.
run();

async function run() {
const sleep = (ms) => new Promise((r) => { setTimeout(r, ms); });
const deadline = setTimeout(() => { console.error('UI check timed out'); app.exit(1); }, 35000);
let win; while (!(win = BrowserWindow.getAllWindows()[0]) || win.webContents.isLoading()) await sleep(100);
win.webContents.on('console-message', (e) => { if (e.level === 'error') console.log('PAGE ERROR', e.message); });
const js = (code) => win.webContents.executeJavaScript(code, true);
const see = async (text) => { for (let i = 0; i < 100; i++) { if ((await js('document.body.innerText')).includes(text)) return; await sleep(100); } throw new Error(`Never saw: ${text}\nPage: ${await js('document.body.innerText')}`); };
const click = (label) => js(`[...document.querySelectorAll('button')].find((b) => b.textContent === ${JSON.stringify(label)}).click()`);
const type = (n, v) => js(`document.querySelectorAll('input:not([type=checkbox])')[${n}].value = ${JSON.stringify(v)}; 0`);
const shot = async (name) => { await sleep(350); writeFileSync(path.join(shots, `${name}.png`), (await win.webContents.capturePage()).toPNG()); };

try {
  await see('Create your vault'); await shot('1-create');
  await type(0, 'short'); await type(1, 'short'); await click('Create vault'); await see('at least 12');
  await type(0, PASS); await type(1, PASS); await click('Create vault');
  await see('recovery code'); await shot('2-recovery'); await js("document.querySelector('#saved').click()"); await click('Continue');
  await see('Connect to Telegram'); await shot('3-key'); await type(0, '1234567'); await type(1, '0123456789abcdef0123456789abcdef'); await click('Continue');
  await see('Phone number'); await click('Show a QR code'); await see('Scan with your phone'); await shot('4-qr');
  await click('Use a phone number instead'); await see('Send code'); await type(0, '+212600000000'); await click('Send code');
  await see('Enter the code'); await type(0, '12345'); await click('Continue'); await see('Nothing here yet');
  const call = (...a) => js(`window.khazna.call(...${JSON.stringify(a)})`);
  await call('mkdir', '/', 'صور العائلة'); await call('mkdir', '/', 'Invoices'); await call('mkdir', '/', '<img src=x onerror=alert(1)>'.replace(/[<>]/g, '_'));
  await see('Invoices'); await js("document.querySelector('tbody input').click()"); await see('1 selected'); await shot('5-files');
  await click('Drive letter'); await see('Turn on'); await shot('6-drive');
  await click('Settings'); await see('Change passphrase'); await shot('7-settings');
  // The window must have no way out, even if its code were replaced by an attacker's.
  const probes = await js(`(async () => ({
    web: await fetch('https://example.com').then(() => 'REACHED', () => 'blocked'),
    local: await fetch('http://127.0.0.1:80').then(() => 'REACHED', () => 'blocked'),
    file: await fetch('file:///C:/Windows/win.ini').then(() => 'REACHED', () => 'blocked'),
    node: typeof require + typeof process,
    paths: await window.khazna.call('uploadPaths', '/', ['C:\\\\Windows\\\\win.ini']).then(() => 'REACHED', () => 'blocked'),
    unknown: await window.khazna.call('constructor').then(() => 'REACHED', () => 'blocked'),
    inline: (() => { const s = document.createElement('script'); s.textContent = 'window.pwned = 1'; document.body.append(s); return window.pwned ? 'REACHED' : 'blocked'; })(),
  }))()`);
  console.log(JSON.stringify(probes));
  if (JSON.stringify(probes).includes('REACHED') || probes.node !== 'undefinedundefined') throw new Error('The window is not isolated.');
  await click('Lock now'); await see('Khazna is locked'); await shot('8-locked');
  await type(0, PASS); await click('Unlock'); await see('Invoices');
  console.log('UI PASSED'); clearTimeout(deadline); app.exit(0);
} catch (e) { console.error(e.message); await shot('failed'); app.exit(1); }
}
