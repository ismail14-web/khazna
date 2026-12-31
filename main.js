// Electron shell around the controller. The window is treated as untrusted: it is sandboxed, can
// load only the files listed below, has no network access at all, and can call only the
// methods in `METHODS`.
import {
  BrowserWindow, Menu, Tray, app, dialog, ipcMain, nativeImage, powerMonitor, protocol, safeStorage, session, shell,
} from 'electron';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import qrcode from 'qrcode-generator';
import { Controller } from './src/controller.js';
import { WindowsHello } from './src/hello.js';
import { LocalStore } from './src/local.js';
import { explain } from './src/telegram.js';

const here = import.meta.dirname;
// Windows shows an .ico best (window, taskbar, tray); other systems use the PNG.
const appIcon = path.join(here, 'renderer', process.platform === 'win32' ? 'icon.ico' : 'icon.png');
const ORIGIN = 'khazna://app';
const FILES = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/app.js': ['app.js', 'text/javascript; charset=utf-8'],
  '/style.css': ['style.css', 'text/css; charset=utf-8'],
  '/icon.png': ['icon.png', 'image/png'],
};
const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'";
const LINKS = { apiKey: 'https://my.telegram.org/apps' };

protocol.registerSchemesAsPrivileged([{ scheme: 'khazna', privileges: { standard: true, secure: true } }]);
app.enableSandbox();
if (!app.requestSingleInstanceLock()) app.exit(0);

let win = null; let tray = null; let control = null; let quitting = false;

const dataDir = app.getPath('userData');
const text = (v, max = 1024) => { if (typeof v !== 'string' || v.length > max) throw new Error('Invalid input.'); return v; };
const folder = (v) => { const s = text(v, 8192); if (!s.startsWith('/')) throw new Error('Invalid folder.'); return s === '/' ? '' : s; };

const METHODS = {
  create: (p) => control.create(text(p)),
  recoverySaved: () => control.recoverySaved(),
  unlock: (p) => control.unlock(text(p)),
  unlockWithHello: async () => { try { await control.unlockWithHello(); } finally { win?.focus(); } },
  lock: () => control.lock(),
  setApiKey: (id, hash) => control.setApiKey(text(id, 20), text(hash, 64)),
  changeApiKey: () => control.changeApiKey(),
  startLogin: (phone) => control.startLogin(phone === null ? null : text(phone, 32)),
  answerLogin: (a) => control.answerLogin(text(a)),
  adopt: (p) => control.adopt(text(p)),
  retry: () => control.retry(),
  list: (f) => control.list(folder(f)),
  mkdir: (f, n) => control.mkdir(folder(f), text(n)),
  rename: (f, n, to) => control.rename(folder(f), text(n), text(to)),
  remove: (f, names) => control.remove(folder(f), [].concat(names).map((n) => text(n))),
  trash: () => control.trash(),
  restore: (id) => control.restore(text(id)),
  clearFailed: () => control.clearFailed(),
  syncNow: () => control.syncNow(),
  rebuild: () => control.rebuild(),
  letters: () => control.letters(),
  mount: (l) => control.mountDrive(text(l, 1)),
  unmount: () => control.unmountDrive(),
  openDrive: () => { if (control.mount.letter) shell.openPath(`${control.mount.letter}:\\`); },
  setSetting: (n, v) => control.setSetting(text(n, 32), v),
  changePassphrase: (a, b) => control.changePassphrase(text(a), text(b)),
  logs: () => control.logs.join('\n'),
  openLink: (name) => { if (Object.hasOwn(LINKS, name)) shell.openExternal(LINKS[name]); },

  pickUpload: async (f, folders) => {
    const r = await dialog.showOpenDialog(win, { title: 'Add to Khazna', properties: [folders ? 'openDirectory' : 'openFile', 'multiSelections'] });
    if (!r.canceled) await control.upload(folder(f), r.filePaths);
  },
  uploadPaths: (f, paths) => {
    if (!Array.isArray(paths) || !paths.every((p) => typeof p === 'string' && path.isAbsolute(p) && !p.startsWith('\\\\'))) throw new Error('Only files on this computer can be added.');
    return control.upload(folder(f), paths);
  },
  download: async (f, name, isFolder) => {
    const r = isFolder
      ? await dialog.showOpenDialog(win, { title: `Save the folder “${text(name)}” in…`, properties: ['openDirectory', 'createDirectory'] })
      : await dialog.showSaveDialog(win, { title: 'Save a copy', defaultPath: path.join(app.getPath('downloads'), path.basename(text(name))) });
    const target = isFolder ? r.filePaths?.[0] && path.join(r.filePaths[0], path.basename(name)) : r.filePath;
    if (r.canceled || !target) return false;
    await control.download(folder(f), name, target);
    return true;
  },
  newChannel: async () => {
    if (await confirm('Create a new Khazna channel?', 'The old channel was deleted, so the files that were in it cannot be recovered. They are removed from the list; your folders stay.', 'Create new channel')) await control.newChannel();
  },
  emptyTrash: async () => {
    if (await confirm('Delete everything in the trash forever?', 'The files are removed from Telegram too. This cannot be undone.', 'Delete forever')) await control.emptyTrash();
  },
  signOut: async () => {
    if (await confirm('Sign out and remove Khazna’s data from this computer?', 'Your encrypted files stay in your Telegram account. To open them again you need your Telegram login and your Khazna passphrase or recovery code.', 'Sign out')) await control.signOut();
  },
};

async function confirm(message, detail, action) {
  const r = await dialog.showMessageBox(win, { type: 'warning', message, detail, buttons: ['Cancel', action], defaultId: 0, cancelId: 0, noLink: true });
  return r.response === 1;
}

function qrMatrix(url) {
  const qr = qrcode(0, 'M');
  qr.addData(url); qr.make();
  return Array.from({ length: qr.getModuleCount() }, (_, y) => Array.from({ length: qr.getModuleCount() }, (_, x) => (qr.isDark(y, x) ? 1 : 0)));
}

function currentView() {
  const v = control.view();
  if (v.login?.qr) v.login = { ...v.login, qr: qrMatrix(v.login.qr) };
  return v;
}

let pending = null;
function changed() {
  pending ??= setTimeout(() => {
    pending = null;
    if (win && !win.isDestroyed()) win.webContents.send('view', currentView());
    tray?.setToolTip(control.mount.letter ? `Khazna: drive ${control.mount.letter}: is on` : 'Khazna');
  }, 60);
}

const trusted = (e) => e.senderFrame && e.senderFrame === win?.webContents.mainFrame && e.senderFrame.url === `${ORIGIN}/`;

ipcMain.handle('view', (e) => (trusted(e) ? currentView() : null));
ipcMain.handle('call', async (e, name, ...args) => {
  if (!trusted(e) || !Object.hasOwn(METHODS, name)) return { error: 'Not allowed.' };
  try { return { value: await METHODS[name](...args) }; } catch (err) { return { error: explain(err) }; }
});

function lockDown() {
  const s = session.defaultSession;
  s.setPermissionRequestHandler((_w, _p, done) => done(false));
  s.setPermissionCheckHandler(() => false);
  s.webRequest.onBeforeRequest((d, done) => done({ cancel: !d.url.startsWith(`${ORIGIN}/`) }));
  s.on('will-download', (e) => e.preventDefault());
  protocol.handle('khazna', async (req) => {
    const url = new URL(req.url);
    const file = url.host === 'app' && Object.hasOwn(FILES, url.pathname) ? FILES[url.pathname] : null;
    if (!file) return new Response('', { status: 404 });
    return new Response(await readFile(path.join(here, 'renderer', file[0])), {
      headers: { 'Content-Type': file[1], 'Content-Security-Policy': CSP, 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store' },
    });
  });
}

app.on('web-contents-created', (_e, c) => {
  c.on('will-navigate', (e) => e.preventDefault());
  c.on('will-attach-webview', (e) => e.preventDefault());
  c.setWindowOpenHandler(() => ({ action: 'deny' }));
});

function show() {
  if (win) { win.show(); win.focus(); return; }
  win = new BrowserWindow({
    width: 1040, height: 720, minWidth: 720, minHeight: 520, title: 'Khazna', icon: appIcon, show: false,
    webPreferences: {
      preload: path.join(here, 'preload.cjs'), sandbox: true, contextIsolation: true, nodeIntegration: false, webviewTag: false, devTools: !app.isPackaged, spellcheck: false,
    },
  });
  win.once('ready-to-show', () => win?.show());
  win.on('close', (e) => { if (!quitting && (control.mount.letter || control.drive?.busy())) { e.preventDefault(); win.hide(); } });
  win.on('closed', () => { win = null; if (!quitting) app.quit(); });
  win.loadURL(`${ORIGIN}/`);
}

app.on('second-instance', () => show());
app.on('window-all-closed', () => {});
app.on('before-quit', (e) => {
  if (quitting || !control) return;
  e.preventDefault();
  quitting = true;
  // Finish saving and take the drive letter down, but never hang on a dead connection.
  Promise.race([control.lock().catch(() => {}), new Promise((r) => { setTimeout(r, 20000); })]).finally(() => app.exit(0));
});

app.whenReady().then(async () => {
  Menu.setApplicationMenu(null);
  lockDown();
  control = new Controller({
    local: new LocalStore(path.join(dataDir, 'vault')),
    safeStorage: safeStorage.isEncryptionAvailable() ? safeStorage : null,
    hello: process.platform === 'win32' ? new WindowsHello() : null,
    rclone: path.join(here, 'vendor', 'rclone.exe'),
    tempDir: path.join(dataDir, 'drive-temp'),
    onChange: changed,
  });
  await control.start();
  show();
  tray = new Tray(nativeImage.createFromPath(appIcon).resize({ width: 16, height: 16 }));
  tray.setToolTip('Khazna');
  tray.setContextMenu(Menu.buildFromTemplate([
    { label: 'Open Khazna', click: show },
    { label: 'Lock now', click: () => control.lock() },
    { type: 'separator' },
    { label: 'Quit', click: () => app.quit() },
  ]));
  tray.on('click', show);
  setInterval(() => {
    const minutes = control.account?.settings?.autoLock;
    if (control.phase === 'open' && minutes && !control.drive.busy() && powerMonitor.getSystemIdleTime() >= minutes * 60) control.lock('Locked because the computer was idle.');
  }, 15000);
}).catch((e) => { dialog.showErrorBox('Khazna could not start', e.message); app.exit(1); });
