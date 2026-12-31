// The local server Windows talks to when Khazna is shown as a drive letter.
//
// It listens on 127.0.0.1 only. Because any program or web page on this computer can reach
// 127.0.0.1, three checks guard it: the address must contain a random secret that changes on
// every mount, the Host header must be exactly ours (stops DNS rebinding), and requests sent by
// a web page (they carry Origin / Sec-Fetch headers) are refused.
import http from 'node:http';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { once } from 'node:events';
import { explain } from './telegram.js';
import { PathError, ROOT, splitPath } from './tree.js';

const XML = { 'Content-Type': 'application/xml; charset=utf-8' };
const MAX_XML = 64 * 1024;
const FREE_SPACE = 2 ** 43; // Telegram reports no limit; Windows needs a number
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const STATUS = { ENOENT: 404, ENOPARENT: 409, EEXIST: 405, EISDIR: 405, ENOTDIR: 409, EINVAL: 400 };

export class DavServer {
  constructor({ drive, log = () => {} }) {
    this.drive = drive; this.log = log;
    this.secret = randomBytes(24).toString('hex');
    this.sockets = new Set();
    this.server = http.createServer({ requestTimeout: 0, headersTimeout: 30000 }, (req, res) => {
      this._handle(req, res).catch((e) => this._fail(req, res, e));
    });
    this.server.on('connection', (s) => { this.sockets.add(s); s.on('close', () => this.sockets.delete(s)); });
  }

  async listen() {
    this.server.listen(0, '127.0.0.1');
    await once(this.server, 'listening');
    this.port = this.server.address().port;
    return this.port;
  }

  get url() { return `http://127.0.0.1:${this.port}/${this.secret}/`; }

  async close() {
    const closed = new Promise((r) => { this.server.close(r); });
    for (const s of this.sockets) s.destroy();
    await closed;
  }

  _fail(req, res, e) {
    if (e instanceof PathError) return this._end(req, res, STATUS[e.code] ?? 400);
    if (!req.destroyed) this.log(`${req.method} failed: ${explain(e)}`);
    if (res.headersSent) return res.destroy(); // never pass off a partial file as complete
    return this._end(req, res, 502);
  }

  _end(req, res, status, headers = {}, body = '') {
    if (res.destroyed) return;
    // Unread upload data would otherwise be taken for the next request.
    if (!req.complete) res.setHeader('Connection', 'close');
    const data = Buffer.from(body);
    res.writeHead(status, { ...(status === 204 ? {} : { 'Content-Length': data.length }), ...headers });
    res.end(req.method === 'HEAD' ? undefined : data);
    if (!req.complete) req.resume();
  }

  /** Splits "/<secret>/a/b" into "/a/b", or returns null if the secret is wrong. */
  _pathFrom(rawPath) {
    const [, given = '', ...rest] = rawPath.split('?')[0].split('/');
    const a = Buffer.from(given); const b = Buffer.from(this.secret);
    if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
    // Decode after splitting, so an encoded slash can never change the folder structure.
    const names = rest.filter(Boolean).map((s) => {
      let name;
      try { name = decodeURIComponent(s); } catch { throw new PathError('Bad path.', 'EINVAL'); }
      if (name.includes('/') || name === '..' || name === '.') throw new PathError('Bad path.', 'EINVAL');
      return name;
    });
    return `/${names.join('/')}`;
  }

  async _handle(req, res) {
    const h = req.headers;
    if (h.host !== `127.0.0.1:${this.port}` || h.origin || h['sec-fetch-mode'] || h['sec-fetch-site']) return this._end(req, res, 403);
    if (!req.url.startsWith('/')) return this._end(req, res, 400);
    const path = this._pathFrom(req.url);
    if (path === null) {
      // Windows probes the server root before it opens the secret folder. Tell it nothing else.
      if (req.method === 'OPTIONS') return this._end(req, res, 200, { DAV: '1,2', 'MS-Author-Via': 'DAV', Allow: 'OPTIONS, PROPFIND' });
      return this._end(req, res, 404);
    }
    switch (req.method) {
      case 'OPTIONS': return this._end(req, res, 200, {
        DAV: '1,2', 'MS-Author-Via': 'DAV', Allow: 'OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, MKCOL, MOVE, COPY, LOCK, UNLOCK',
      });
      case 'PROPFIND': return this._propfind(req, res, path);
      case 'PROPPATCH': return this._proppatch(req, res, path);
      case 'GET': case 'HEAD': return this._get(req, res, path);
      case 'PUT': return this._put(req, res, path);
      case 'DELETE': this.drive.tree.remove(path); return this._end(req, res, 204);
      case 'MKCOL': this.drive.tree.mkdir(path); return this._end(req, res, 201);
      case 'MOVE': case 'COPY': return this._transfer(req, res, path);
      case 'LOCK': return this._lock(req, res, path);
      case 'UNLOCK': return this._end(req, res, 204);
      default: return this._end(req, res, 405);
    }
  }

  async _xmlBody(req) {
    const parts = []; let size = 0;
    for await (const c of req) { size += c.length; if (size > MAX_XML) throw new PathError('Request too large.', 'EINVAL'); parts.push(c); }
    return Buffer.concat(parts).toString('utf8');
  }

  _href(path, dir) {
    const p = splitPath(path).map(encodeURIComponent).join('/');
    return `/${this.secret}/${p}${dir && p ? '/' : ''}`;
  }

  _entry(node, path) {
    const dir = node.t === 'd';
    const time = new Date(node.m || Date.now());
    let props = `<D:displayname>${esc(node.n || 'Khazna')}</D:displayname><D:getlastmodified>${time.toUTCString()}</D:getlastmodified><D:creationdate>${time.toISOString()}</D:creationdate>`;
    if (dir) {
      props += '<D:resourcetype><D:collection/></D:resourcetype>';
      if (node.id === ROOT) props += `<D:quota-used-bytes>${this.drive.tree.stats().bytes}</D:quota-used-bytes><D:quota-available-bytes>${FREE_SPACE}</D:quota-available-bytes>`;
    } else {
      props += `<D:resourcetype/><D:getcontentlength>${node.s}</D:getcontentlength><D:getcontenttype>application/octet-stream</D:getcontenttype><D:getetag>"${node.id}"</D:getetag>`;
    }
    props += '<D:supportedlock><D:lockentry><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry></D:supportedlock>';
    return `<D:response><D:href>${esc(this._href(path, dir))}</D:href><D:propstat><D:prop>${props}</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>`;
  }

  async _propfind(req, res, path) {
    await this._xmlBody(req);
    const node = this.drive.tree.get(path);
    if (!node) return this._end(req, res, 404);
    let xml = this._entry(node, path);
    if (node.t === 'd' && req.headers.depth !== '0') {
      for (const child of this.drive.tree.list(path)) xml += this._entry(child, `${path === '/' ? '' : path}/${child.n}`);
    }
    return this._end(req, res, 207, XML, `<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">${xml}</D:multistatus>`);
  }

  async _proppatch(req, res, path) {
    const body = await this._xmlBody(req);
    const node = this.drive.tree.get(path);
    if (!node) return this._end(req, res, 404);
    const time = /<(?:\w+:)?(?:Win32LastModifiedTime|getlastmodified)[^>]*>([^<]{1,64})</.exec(body);
    if (time) this.drive.tree.setMtime(path, Date.parse(time[1]));
    const names = [...new Set([...body.matchAll(/<(?:\w+:)?(Win32\w{1,40}|getlastmodified)\b/g)].map((m) => m[1]))];
    const props = names.map((n) => (n === 'getlastmodified' ? '<D:getlastmodified/>' : `<Z:${n} xmlns:Z="urn:schemas-microsoft-com:"/>`)).join('');
    return this._end(req, res, 207, XML, `<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:"><D:response><D:href>${esc(this._href(path, node.t === 'd'))}</D:href><D:propstat><D:prop>${props}</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>`);
  }

  async _get(req, res, path) {
    const node = this.drive.tree.get(path);
    if (!node) return this._end(req, res, 404);
    if (node.t === 'd') return this._end(req, res, 405);
    let start = 0; let end = node.s - 1; let status = 200;
    const range = /^bytes=(\d*)-(\d*)$/.exec(req.headers.range ?? '');
    if (range && (range[1] || range[2])) {
      if (range[1]) { start = Number(range[1]); if (range[2]) end = Math.min(end, Number(range[2])); } else start = Math.max(0, node.s - Number(range[2]));
      if (start > end) return this._end(req, res, 416, { 'Content-Range': `bytes */${node.s}` });
      status = 206;
    }
    const headers = {
      'Content-Type': 'application/octet-stream', 'Content-Length': end - start + 1, 'Accept-Ranges': 'bytes',
      'Last-Modified': new Date(node.m).toUTCString(), ETag: `"${node.id}"`, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
      ...(status === 206 ? { 'Content-Range': `bytes ${start}-${end}/${node.s}` } : {}),
    };
    if (req.method === 'HEAD' || node.s === 0) { res.writeHead(status, headers); return res.end(); }
    const stream = this.drive.read(node, start, end);
    // Fetch and verify the first chunk before promising success.
    let next = await stream.next();
    res.writeHead(status, headers);
    while (!next.done && !res.destroyed) {
      if (!res.write(next.value)) await Promise.race([once(res, 'drain'), once(res, 'close')]);
      next = await stream.next();
    }
    return res.end();
  }

  async _put(req, res, path) {
    const existed = !!this.drive.tree.get(path);
    this.drive.tree.checkTarget(path);
    const length = req.headers['content-length'];
    const size = length === undefined ? undefined : Number(length);
    const stop = new AbortController();
    const mtime = Number(req.headers['x-oc-mtime']) * 1000 || Date.now();
    res.on('close', () => { if (!res.writableFinished) stop.abort(new Error('The copy was cancelled.')); });
    await this.drive.write(path, req, { size, mtime, signal: stop.signal });
    return this._end(req, res, existed ? 204 : 201, req.headers['x-oc-mtime'] ? { 'X-OC-Mtime': 'accepted' } : {});
  }

  _transfer(req, res, path) {
    let target;
    try { target = new URL(req.headers.destination ?? '', this.url); } catch { return this._end(req, res, 400); }
    if (target.host !== `127.0.0.1:${this.port}`) return this._end(req, res, 502);
    const to = this._pathFrom(target.pathname);
    if (to === null) return this._end(req, res, 403);
    const { tree } = this.drive;
    const existed = !!tree.get(to);
    const overwrite = req.headers.overwrite !== 'F';
    if (existed && !overwrite) return this._end(req, res, 412);
    if (req.method === 'MOVE') tree.move(path, to, overwrite); else tree.copy(path, to, overwrite);
    return this._end(req, res, existed ? 204 : 201);
  }

  async _lock(req, res, path) {
    await this._xmlBody(req);
    let status = 200;
    // Windows locks a new file before sending it and expects the empty file to exist.
    if (!this.drive.tree.get(path)) { this.drive.tree.putFile(path, { size: 0, blobs: [] }); status = 201; }
    const token = `opaquelocktoken:${randomBytes(16).toString('hex')}`;
    return this._end(req, res, status, { ...XML, 'Lock-Token': `<${token}>` },
      `<?xml version="1.0" encoding="utf-8"?><D:prop xmlns:D="DAV:"><D:lockdiscovery><D:activelock><D:locktype><D:write/></D:locktype><D:lockscope><D:exclusive/></D:lockscope><D:depth>0</D:depth><D:timeout>Second-3600</D:timeout><D:locktoken><D:href>${token}</D:href></D:locktoken></D:activelock></D:lockdiscovery></D:prop>`);
  }
}
