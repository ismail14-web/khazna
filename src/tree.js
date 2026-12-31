// The index: which folders and files exist, and which encrypted blobs hold their contents.
//
// Nodes have permanent ids and an "updated" stamp `u`. Merging two copies of the index keeps
// the newest version of each node, so two computers can change different things safely.
// Deleting only marks a node; its contents stay restorable from the trash until purged.
import { randomBytes } from 'node:crypto';

export const ROOT = 'root';
const TOMBSTONE_DAYS = 180;
const DAY = 86400000;

export class PathError extends Error {
  constructor(message, code) { super(message); this.name = 'PathError'; this.code = code; }
}

const RESERVED = /^(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])(\..*)?$/i;

export function checkName(name) {
  if (typeof name !== 'string' || !name || name.length > 255 || name === '.' || name === '..'
    // eslint-disable-next-line no-control-regex
    || /[\u0000-\u001f\u007f<>:"/\\|?*]/.test(name) || /[. ]$/.test(name) || RESERVED.test(name)) {
    throw new PathError('Windows does not allow that name.', 'EINVAL');
  }
  return name.normalize('NFC');
}

const fold = (name) => name.normalize('NFC').toLowerCase();
export const splitPath = (p) => String(p).split('/').filter(Boolean);

export class Tree {
  constructor(nodes = []) {
    this.nodes = new Map();
    this.clock = 0;
    this.onChange = () => {};
    for (const n of nodes) if (validNode(n)) { this.nodes.set(n.id, n); this.clock = Math.max(this.clock, n.u); }
    this._reindex();
  }

  _reindex() {
    this.children = new Map();
    // A folder that is missing, deleted or inside itself must not hide its contents.
    for (const n of this.nodes.values()) {
      if (n.d) continue;
      let parent = n.p;
      const seen = new Set([n.id]);
      for (let at = parent; at !== ROOT;) {
        const up = this.nodes.get(at);
        if (!up || up.t !== 'd' || up.d || seen.has(at)) { parent = ROOT; break; }
        seen.add(at); at = up.p;
      }
      if (parent !== n.p) n.p = parent;
    }
    const live = [...this.nodes.values()].filter((n) => !n.d).sort((a, b) => (a.id < b.id ? -1 : 1));
    for (const n of live) {
      const kids = this._kids(n.p);
      // Two computers may create the same name at once: keep both files, visibly.
      if (kids.has(fold(n.n))) n.n = this._freeName(kids, n.n);
      kids.set(fold(n.n), n.id);
    }
  }

  _kids(id) { let k = this.children.get(id); if (!k) this.children.set(id, (k = new Map())); return k; }

  _freeName(kids, name) {
    const dot = name.lastIndexOf('.');
    const [stem, ext] = dot > 0 ? [name.slice(0, dot), name.slice(dot)] : [name, ''];
    for (let i = 2; ; i++) {
      const candidate = `${stem.slice(0, 240 - ext.length)} (${i})${ext}`;
      if (!kids.has(fold(candidate))) return candidate;
    }
  }

  _touch(n) { this.clock = Math.max(Date.now(), this.clock + 1); n.u = this.clock; this.nodes.set(n.id, n); }

  // ---------- reading ----------

  get(path) {
    let node = { id: ROOT, t: 'd', n: '', m: 0 };
    for (const name of splitPath(path)) {
      const id = node.t === 'd' ? this.children.get(node.id)?.get(fold(name)) : undefined;
      if (!id) return null;
      node = this.nodes.get(id);
    }
    return node;
  }

  list(path) {
    const dir = this.get(path);
    if (!dir) throw new PathError('That folder does not exist.', 'ENOENT');
    if (dir.t !== 'd') throw new PathError('That is not a folder.', 'ENOTDIR');
    return [...(this.children.get(dir.id)?.values() ?? [])].map((id) => this.nodes.get(id))
      .sort((a, b) => (a.t === b.t ? a.n.localeCompare(b.n, undefined, { numeric: true }) : a.t === 'd' ? -1 : 1));
  }

  pathOf(node) {
    const names = [];
    for (let n = node; n && n.id !== ROOT; n = this.nodes.get(n.p)) names.unshift(n.n);
    return `/${names.join('/')}`;
  }

  stats() {
    let files = 0; let bytes = 0; let trash = 0; let trashBytes = 0;
    for (const n of this.nodes.values()) {
      if (n.t !== 'f') continue;
      if (!n.d) { files++; bytes += n.s; } else if (n.b?.length) { trash++; trashBytes += n.s; }
    }
    return { files, bytes, trash, trashBytes };
  }

  // ---------- changing ----------

  _parentFor(path) {
    const names = splitPath(path);
    if (!names.length) throw new PathError('The drive itself cannot be changed.', 'EINVAL');
    const name = checkName(names.pop());
    const parent = this.get(names.join('/'));
    if (!parent || parent.t !== 'd') throw new PathError('The parent folder does not exist.', 'ENOPARENT');
    return { parent, name };
  }

  mkdir(path) {
    const { parent, name } = this._parentFor(path);
    if (this._kids(parent.id).has(fold(name))) throw new PathError('Something with that name already exists.', 'EEXIST');
    const node = { id: newId(), t: 'd', p: parent.id, n: name, m: Date.now() };
    this._touch(node);
    this._kids(parent.id).set(fold(name), node.id);
    this.onChange();
    return node;
  }

  /** Throws if a file could not be stored at `path`; called before any upload starts. */
  checkTarget(path) {
    const { parent, name } = this._parentFor(path);
    const existing = this.nodes.get(this._kids(parent.id).get(fold(name)));
    if (existing?.t === 'd') throw new PathError('A folder with that name already exists.', 'EISDIR');
    return { parent, name, existing };
  }

  putFile(path, { size, blobs, mtime = Date.now() }) {
    const { parent, name, existing } = this.checkTarget(path);
    if (existing) this._trash(existing); // the previous version stays restorable
    const node = { id: newId(), t: 'f', p: parent.id, n: name, m: mtime, s: size, b: blobs };
    this._touch(node);
    this._kids(parent.id).set(fold(name), node.id);
    this.onChange();
    return node;
  }

  setMtime(path, mtime) {
    const n = this.get(path);
    if (!n || n.id === ROOT || !Number.isFinite(mtime) || n.m === mtime) return;
    n.m = mtime; this._touch(n); this.onChange();
  }

  move(from, to, overwrite = false) {
    const node = this.get(from);
    if (!node) throw new PathError('That file does not exist.', 'ENOENT');
    if (node.id === ROOT) throw new PathError('The drive itself cannot be moved.', 'EINVAL');
    const { parent, name } = this._parentFor(to);
    for (let at = parent; at && at.id !== ROOT; at = at.p === ROOT ? null : this.nodes.get(at.p)) {
      if (at.id === node.id) throw new PathError('A folder cannot be moved into itself.', 'EINVAL');
    }
    const existing = this.nodes.get(this._kids(parent.id).get(fold(name)));
    if (existing && existing.id !== node.id) {
      if (!overwrite) throw new PathError('Something with that name already exists.', 'EEXIST');
      this._trash(existing);
    }
    this._kids(node.p).delete(fold(node.n));
    node.p = parent.id; node.n = name;
    this._touch(node);
    this._kids(parent.id).set(fold(name), node.id);
    this.onChange();
    return node;
  }

  /** Copies share the encrypted blobs, so nothing is uploaded again. */
  copy(from, to, overwrite = false) {
    const src = this.get(from);
    if (!src) throw new PathError('That file does not exist.', 'ENOENT');
    const target = `/${splitPath(to).join('/')}`.toLowerCase();
    const origin = this.pathOf(src).toLowerCase();
    if (target === origin || target.startsWith(`${origin === '/' ? '' : origin}/`)) throw new PathError('A folder cannot be copied into itself.', 'EINVAL');
    const { parent, name } = this._parentFor(to);
    const existing = this.nodes.get(this._kids(parent.id).get(fold(name)));
    if (existing) {
      if (!overwrite) throw new PathError('Something with that name already exists.', 'EEXIST');
      this._trash(existing);
    }
    const clone = (n, parentId, newName) => {
      const c = { ...n, id: newId(), p: parentId, n: newName, ...(n.b ? { b: n.b.map((x) => ({ ...x })) } : {}) };
      this._touch(c);
      this._kids(parentId).set(fold(newName), c.id);
      if (n.t === 'd') for (const id of [...this._kids(n.id).values()]) { const k = this.nodes.get(id); clone(k, c.id, k.n); }
      return c;
    };
    const made = clone(src, parent.id, name);
    this.onChange();
    return made;
  }

  remove(path) {
    const node = this.get(path);
    if (!node) throw new PathError('That file does not exist.', 'ENOENT');
    if (node.id === ROOT) throw new PathError('The drive itself cannot be deleted.', 'EINVAL');
    this._trash(node);
    this.onChange();
  }

  _trash(node) {
    const from = this.pathOf(node);
    if (node.t === 'd') for (const id of [...this._kids(node.id).values()]) this._trash(this.nodes.get(id));
    this._kids(node.p).delete(fold(node.n));
    node.d = Date.now(); node.o = from;
    this._touch(node);
  }

  // ---------- trash ----------

  trash() {
    return [...this.nodes.values()].filter((n) => n.d && n.t === 'f' && n.b?.length).sort((a, b) => b.d - a.d);
  }

  restore(id) {
    const n = this.nodes.get(id);
    if (!n?.d || !n.b?.length) throw new PathError('That file is no longer in the trash.', 'ENOENT');
    const names = splitPath(n.o); names.pop();
    let at = '';
    for (const name of names) {
      const next = `${at}/${name}`;
      const there = this.get(next);
      if (!there) this.mkdir(next); else if (there.t !== 'd') break;
      at = next;
    }
    const parent = this.get(at);
    const kids = this._kids(parent.id);
    if (kids.has(fold(n.n))) n.n = this._freeName(kids, n.n);
    delete n.d; delete n.o;
    n.p = parent.id;
    this._touch(n);
    kids.set(fold(n.n), n.id);
    this.onChange();
    return n;
  }

  /** Forgets trashed files for good. Returns the Telegram messages nothing refers to any more. */
  purge(shouldPurge) {
    const gone = new Set();
    let changed = false;
    for (const n of this.nodes.values()) {
      if (!n.d) continue;
      if (n.b?.length && shouldPurge(n)) {
        for (const b of n.b) gone.add(b.m);
        n.b = []; n.s = 0; n.n = 'x'; n.o = '/x';
        this._touch(n); changed = true;
      } else if (!n.b?.length && n.d < Date.now() - TOMBSTONE_DAYS * DAY) { this.nodes.delete(n.id); changed = true; }
    }
    for (const n of this.nodes.values()) for (const b of n.b ?? []) gone.delete(b.m);
    if (changed) this.onChange();
    return [...gone];
  }

  /** Drops every file whose stored data no longer exists. Folders and empty files stay. */
  forgetContents() {
    for (const n of this.nodes.values()) {
      if (n.t !== 'f' || !n.b.length) continue;
      Object.assign(n, { d: n.d ?? Date.now(), n: 'x', o: '/x', b: [], s: 0 });
      this._touch(n);
    }
    this._reindex();
    this.onChange();
  }

  // ---------- several computers ----------

  toJSON() { return [...this.nodes.values()]; }

  /** Keeps the newest version of every node. Returns { gained, ahead }. */
  merge(remoteNodes) {
    let gained = false; let ahead = false;
    const seen = new Set();
    for (const r of remoteNodes) {
      if (!validNode(r)) continue;
      seen.add(r.id);
      const mine = this.nodes.get(r.id);
      if (!mine || r.u > mine.u || (r.u === mine.u && JSON.stringify(r) > JSON.stringify(mine))) {
        this.nodes.set(r.id, r); this.clock = Math.max(this.clock, r.u); gained = true;
      } else if (mine.u > r.u) ahead = true;
    }
    if (!ahead) for (const id of this.nodes.keys()) if (!seen.has(id)) { ahead = true; break; }
    if (gained) this._reindex();
    return { gained, ahead };
  }
}

export const newId = () => randomBytes(9).toString('base64url');

function validNode(n) {
  if (!n || typeof n.id !== 'string' || n.id === ROOT || !Number.isFinite(n.u) || typeof n.p !== 'string') return false;
  if (n.t !== 'd' && n.t !== 'f') return false;
  try { checkName(n.n); } catch { return false; }
  if (n.t === 'd') return true;
  return Number.isSafeInteger(n.s) && n.s >= 0 && Array.isArray(n.b)
    && n.b.every((b) => Number.isSafeInteger(b.m) && /^[0-9a-f]{32}$/.test(b.i) && Number.isSafeInteger(b.s) && b.s > 0)
    && n.b.reduce((sum, b) => sum + b.s, 0) === n.s;
}
