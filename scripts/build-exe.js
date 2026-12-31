// Builds dist/Khazna: a folder that starts with Khazna.exe. It is the Electron runtime that the
// project already installs, renamed, with only the app's own files and runtime packages beside it.
// Nothing is downloaded. Run:  node scripts/build-exe.js
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { rcedit } from 'rcedit';

const root = path.join(import.meta.dirname, '..');
const runtime = path.join(root, 'node_modules', 'electron', 'dist');
const out = path.join(root, 'dist', 'Khazna');
const app = path.join(out, 'resources', 'app');

if (!fs.existsSync(path.join(runtime, 'electron.exe'))) throw new Error('Run "npm ci" first: the Electron runtime is missing.');

fs.rmSync(out, { recursive: true, force: true });
fs.cpSync(runtime, out, { recursive: true });
fs.renameSync(path.join(out, 'electron.exe'), path.join(out, 'Khazna.exe'));
// Keep the default-app folder out of the package: the app is loaded from resources/app.
fs.rmSync(path.join(out, 'resources', 'default_app.asar'), { force: true });

// The app's own files.
fs.mkdirSync(app, { recursive: true });
for (const f of ['main.js', 'preload.cjs', 'package.json']) fs.copyFileSync(path.join(root, f), path.join(app, f));
for (const d of ['src', 'renderer']) fs.cpSync(path.join(root, d), path.join(app, d), { recursive: true });

// Runtime packages only (no Electron, no dev tools): the list npm itself reports.
const listing = execFileSync('npm', ['ls', '--omit=dev', '--all', '--parseable'], { cwd: root, encoding: 'utf8', shell: true });
const dirs = listing.split(/\r?\n/).filter((p) => p && p !== root && p.startsWith(root));
for (const dir of dirs) {
  const rel = path.relative(root, dir);
  fs.cpSync(dir, path.join(app, rel), { recursive: true });
}

// Icon and names inside the exe, so Explorer, shortcuts and the taskbar show Khazna (not Electron).
await rcedit(path.join(out, 'Khazna.exe'), {
  icon: path.join(root, 'renderer', 'icon.ico'),
  'version-string': { ProductName: 'Khazna', FileDescription: 'Khazna', InternalName: 'Khazna', OriginalFilename: 'Khazna.exe', CompanyName: '' },
  'file-version': '0.1.0.0',
  'product-version': '0.1.0.0',
});
// Copy of the icon next to the exe, for shortcuts.
fs.copyFileSync(path.join(root, 'renderer', 'icon.ico'), path.join(out, 'Khazna.ico'));

const count = (d) => fs.readdirSync(d, { recursive: true }).length;
console.log(`Built ${path.join(out, 'Khazna.exe')}`);
console.log(`  runtime packages copied: ${dirs.length}, files in folder: ${count(out)}`);
