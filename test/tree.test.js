import test from 'node:test';
import assert from 'node:assert/strict';
import { Tree, checkName } from '../src/tree.js';

const file = (s = 5, m = 1) => ({ size: s, blobs: [{ m, i: 'a'.repeat(32), s }] });
const names = (t, p = '/') => t.list(p).map((n) => n.n);
const copyOf = (t) => new Tree(JSON.parse(JSON.stringify(t.toJSON())));

test('unsafe names are refused', () => {
  for (const bad of ['', '.', '..', 'a/b', 'a\\b', 'C:', 'a\0', 'x ', 'x.', 'CON', 'nul.txt', 'com1', 'a|b', '<x>', 'x'.repeat(256)]) assert.throws(() => checkName(bad), undefined, bad);
  for (const ok of ['خزنة.pdf', 'café.txt', '.gitignore', 'a..b', 'console.log']) checkName(ok);
});

test('a hostile index cannot smuggle in unsafe names', () => {
  const t = new Tree([{ id: 'x', t: 'f', p: 'root', n: '..\\..\\evil.exe', m: 1, s: 0, b: [], u: 1 }, { id: 'y', t: 'f', p: 'root', n: 'ok', m: 1, s: 9, b: [], u: 1 }]);
  assert.deepEqual(names(t), [], 'bad name and impossible size are both dropped');
});

test('names ignore case like Windows does', () => {
  const t = new Tree();
  t.mkdir('/Docs'); t.putFile('/docs/A.txt', file());
  assert.equal(t.get('/DOCS/a.TXT').n, 'A.txt');
  assert.throws(() => t.mkdir('/docs'), /exists/);
  t.move('/Docs/A.txt', '/Docs/a.txt');
  assert.deepEqual(names(t, '/Docs'), ['a.txt']);
});

test('folders cannot swallow themselves', () => {
  const t = new Tree(); t.mkdir('/a'); t.mkdir('/a/b');
  assert.throws(() => t.move('/a', '/a/b/c')); assert.throws(() => t.copy('/a', '/a/b/c')); assert.throws(() => t.copy('/', '/a/x'));
});

test('replacing and deleting keep the old file restorable', () => {
  const t = new Tree(); t.mkdir('/d'); t.putFile('/d/x.txt', file(5, 1)); t.putFile('/d/x.txt', file(6, 2));
  assert.equal(t.trash().length, 1);
  t.remove('/d');
  assert.equal(t.trash().length, 2); assert.deepEqual(names(t), []);
  const [newest] = t.trash().filter((n) => n.s === 6);
  t.restore(newest.id);
  assert.equal(t.get('/d/x.txt').s, 6);
  t.restore(t.trash()[0].id);
  assert.deepEqual(names(t, '/d').sort(), ['x (2).txt', 'x.txt']);
});

test('purging never deletes data another file still uses', () => {
  const t = new Tree(); t.putFile('/a', file(5, 7)); t.copy('/a', '/b'); t.remove('/a');
  assert.deepEqual(t.purge(() => true), []);
  t.remove('/b');
  assert.deepEqual(t.purge(() => true), [7]);
});

test('two computers end up with the same drive, whatever the order', () => {
  const a = new Tree(); a.mkdir('/x'); a.mkdir('/y'); a.putFile('/x/f', file());
  const b = copyOf(a);
  a.putFile('/same.txt', file(1, 11)); b.putFile('/same.txt', file(2, 12)); // same name on both
  a.move('/x', '/y/x'); b.move('/y', '/x/y'); // together these would form a loop
  b.remove('/x/f'); a.putFile('/y/x/g', file(3, 13));
  const a2 = copyOf(a); const b2 = copyOf(b);
  a2.merge(copyOf(b).toJSON()); b2.merge(copyOf(a).toJSON());
  const dump = (t) => [...t.nodes.values()].filter((n) => !n.d).map((n) => t.pathOf(n)).sort();
  assert.deepEqual(dump(a2), dump(b2));
  assert.ok(dump(a2).some((p) => p.endsWith('/g')));
  assert.ok(dump(a2).includes('/same.txt') && dump(a2).includes('/same (2).txt'));
  assert.deepEqual(a2.merge(b2.toJSON()), { gained: false, ahead: false });
});
