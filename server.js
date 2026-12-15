// ULTRA CHESS — сервер комнат. Только встроенные модули Node.js, зависимости не нужны.
const http = require('http'), fs = require('fs'), path = require('path');
const PORT = process.env.PORT || 3000;
const PUB = path.join(__dirname, 'public');
const INDEX = path.join(PUB, 'index.html');
const rooms = new Map(); // имя комнаты -> Map(id -> {res, n, t})
const OKROOM = /^[a-z0-9-]{1,24}$/, OKID = /^[a-f0-9]{16}$/;
const MIME = { '.html': 'text/html; charset=utf-8', '.htm': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'text/javascript', '.json': 'application/json', '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.svg': 'image/svg+xml', '.ico': 'image/x-icon', '.txt': 'text/plain; charset=utf-8' };
// Отдаёт любой файл из public/ (например googleXXXX.html для подтверждения в Google Search Console).
function serveStatic(reqPath, res) {
  const safe = path.normalize(reqPath).replace(/^(\.\.[\/\\])+/, '');
  const full = path.join(PUB, safe);
  if (!full.startsWith(PUB)) { res.writeHead(400); return res.end('bad path'); }
  fs.readFile(full, (e, b) => {
    if (e) { res.writeHead(404); return res.end('not found'); }
    const type = MIME[path.extname(full).toLowerCase()] || 'application/octet-stream';
    res.writeHead(200, { 'Content-Type': type }); res.end(b);
  });
}

function send(res, ev, data) { res.write('event: ' + ev + '\ndata: ' + JSON.stringify(data) + '\n\n'); }
function announce(room) {
  const r = rooms.get(room); if (!r) return;
  const ids = [...r.keys()];
  for (const c of r.values()) send(c.res, 'peers', ids);
}

http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x'), room = u.searchParams.get('room') || '', id = u.searchParams.get('id') || '';
  if (req.method === 'GET' && u.pathname === '/events') {
    if (!OKROOM.test(room) || !OKID.test(id)) { res.writeHead(400); return res.end('bad request'); }
    let r = rooms.get(room); if (!r) rooms.set(room, r = new Map());
    if (r.size >= 200 && !r.has(id)) { res.writeHead(503); return res.end('room full'); }
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache, no-transform', 'Connection': 'keep-alive', 'X-Accel-Buffering': 'no' });
    const old = r.get(id); if (old) try { old.res.end(); } catch (e) {}
    const c = { res, n: 0, t: Date.now() }; r.set(id, c);
    send(res, 'ready', { id }); announce(room);
    const ping = setInterval(() => res.write(': ping\n\n'), 15000);
    req.on('close', () => {
      clearInterval(ping);
      const cur = rooms.get(room);
      if (cur && cur.get(id) === c) { cur.delete(id); if (!cur.size) rooms.delete(room); else announce(room); }
    });
    return;
  }
  if (req.method === 'POST' && u.pathname === '/emit') {
    const r = rooms.get(room), c = r && r.get(id);
    if (!c) { res.writeHead(404); return res.end('not joined'); }
    const now = Date.now(); if (now - c.t > 1000) { c.t = now; c.n = 0; }
    if (++c.n > 30) { res.writeHead(429); return res.end('too fast'); }
    let body = '', big = false;
    req.on('data', d => { body += d; if (body.length > 4096) { big = true; req.destroy(); } });
    req.on('end', () => {
      if (big) return;
      let m; try { m = JSON.parse(body); } catch (e) { res.writeHead(400); return res.end('bad json'); }
      if (!m || typeof m.topic !== 'string' || !/^[a-z]{1,12}$/.test(m.topic)) { res.writeHead(400); return res.end('bad topic'); }
      for (const x of r.values()) send(x.res, 'msg', { topic: m.topic, data: m.data, peer: id });
      res.writeHead(204); res.end();
    });
    return;
  }
  if (req.method === 'GET' && u.pathname === '/healthz') { res.writeHead(200); return res.end('ok'); }
  if (req.method === 'GET' && u.pathname === '/') { return serveStatic('index.html', res); }
  if (req.method === 'GET' && /^\/[a-zA-Z0-9_.-]+$/.test(u.pathname)) { return serveStatic(u.pathname.slice(1), res); }
  res.writeHead(404); res.end('not found');
}).listen(PORT, () => console.log('ULTRA CHESS: http://localhost:' + PORT));
