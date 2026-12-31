// Guards the promises made in the README.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';

const root = path.join(import.meta.dirname, '..');
const source = ['main.js', 'preload.cjs', 'renderer/app.js', ...readdirSync(path.join(root, 'src')).map((f) => `src/${f}`)].map((f) => [f, readFileSync(path.join(root, f), 'utf8')]);
const pkg = JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8'));

test('every package comes from this folder, not from the project around it', () => {
  const require = createRequire(path.join(root, 'main.js'));
  for (const name of [...Object.keys(pkg.dependencies), 'electron']) {
    const sub = name === '@mtcute/core' ? '/client.js' : '';
    assert.ok(require.resolve(name + sub).startsWith(path.join(root, 'node_modules') + path.sep), name);
  }
});

test('the app imports only what package.json declares', () => {
  for (const [file, text] of source) {
    for (const [, name] of text.matchAll(/(?:from|import|require\()\s*'([^'.][^']*)'/g)) {
      const base = name.startsWith('@') ? name.split('/').slice(0, 2).join('/') : name.split('/')[0];
      assert.ok(name.startsWith('node:') || base === 'electron' || pkg.dependencies[base], `${file} imports ${name}`);
    }
  }
  for (const v of Object.values({ ...pkg.dependencies, ...pkg.devDependencies })) assert.match(v, /^\d+\.\d+\.\d+$/, 'exact versions only');
});

test('there is no other way out to the network, and no code from strings', () => {
  for (const [file, text] of source) {
    assert.doesNotMatch(text, /\bfetch\(|XMLHttpRequest|WebSocket|https?\.(get|request)|\beval\(|new Function|innerHTML|insertAdjacentHTML/, file);
    for (const [url] of text.matchAll(/https?:\/\/[^\s'"`)]+/g)) assert.match(url, /^http:\/\/127\.0\.0\.1|^https:\/\/(my|core)\.telegram\.org/, `${file}: ${url}`);
  }
});
