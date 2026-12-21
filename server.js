// ULTRA CHESS — сервер: аккаунты (SQLite), роли, баны, журнал, онлайн-комнаты.
// Только встроенные модули Node.js (node:sqlite нужен Node 22+).
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');

const PORT = process.env.PORT || 3000;
const ROOT = __dirname, PUB = path.join(ROOT, 'public'), PRIV = path.join(ROOT, 'private');
const DB_PATH = process.env.DB_PATH || path.join(ROOT, 'data', 'ultra.db');
const PERM = 9999999999999;
const SESSION_MS = 30 * 24 * 3600e3;
const now = () => Date.now();

fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new DatabaseSync(DB_PATH);
db.exec(`PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT, nick TEXT NOT NULL UNIQUE COLLATE NOCASE, pass TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'player', must_change INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL, last_seen INTEGER NOT NULL DEFAULT 0,
  banned_until INTEGER NOT NULL DEFAULT 0, ban_reason TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS sessions(hash TEXT PRIMARY KEY, uid INTEGER NOT NULL, exp INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL DEFAULT '', details TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, from_uid INTEGER NOT NULL, target_uid INTEGER NOT NULL, reason TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open');`);

// ---------- пароли: scrypt с солью, хранится только хеш ----------
function hashPass(p) {
  const salt = crypto.randomBytes(16);
  const h = crypto.scryptSync(p, salt, 64, { N: 16384, r: 8, p: 1 });
  return `s1$${salt.toString('hex')}$${h.toString('hex')}`;
}
function checkPass(p, stored) {
  const [v, sh, hh] = String(stored).split('$');
  if (v !== 's1' || !sh || !hh) return false;
  const h = crypto.scryptSync(p, Buffer.from(sh, 'hex'), 64, { N: 16384, r: 8, p: 1 });
  const want = Buffer.from(hh, 'hex');
  return want.length === h.length && crypto.timingSafeEqual(want, h);
}

// ---------- аккаунт разработчика: пароль берётся из переменной окружения, в коде его нет ----------
function bootstrapDev() {
  const nick = process.env.DEV_NICK || 'Matvik';
  const pw = process.env.DEV_PASSWORD || '';
  if (db.prepare("SELECT id FROM users WHERE role='developer'").get()) return;
  if (pw.length < 8) { console.log('DEV_PASSWORD не задан (минимум 8 символов): аккаунт разработчика не создан'); return; }
  const ex = db.prepare('SELECT id FROM users WHERE nick=?').get(nick);
  if (ex) db.prepare("UPDATE users SET role='developer', must_change=1 WHERE id=?").run(ex.id);
  else db.prepare("INSERT INTO users(nick,pass,role,must_change,created) VALUES(?,?,'developer',1,?)").run(nick, hashPass(pw), now());
  console.log('Аккаунт разработчика готов:', nick, '(при первом входе нужно сменить пароль)');
}
bootstrapDev();

// ---------- помощники ----------
const sha = t => crypto.createHash('sha256').update(t).digest('hex');
function json(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(obj));
}
function readBody(req, max = 4096) {
  return new Promise((ok, bad) => {
    let b = '';
    req.on('data', d => { b += d; if (b.length > max) { req.destroy(); bad(new Error('big')); } });
    req.on('end', () => { try { ok(b ? JSON.parse(b) : {}); } catch (e) { bad(new Error('json')); } });
  });
}
function cookies(req) {
  const o = {};
  (req.headers.cookie || '').split(';').forEach(p => { const i = p.indexOf('='); if (i > 0) o[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim()); });
  return o;
}
function sessionUser(req) {
  const tk = cookies(req).sid;
  if (!tk) return null;
  return db.prepare('SELECT u.* FROM sessions s JOIN users u ON u.id=s.uid WHERE s.hash=? AND s.exp>?').get(sha(tk), now()) || null;
}
const isBanned = u => u.banned_until === PERM || u.banned_until > now();
function setSid(req, res, token) {
  const secure = (req.headers['x-forwarded-proto'] || '').includes('https') ? '; Secure' : '';
  res.setHeader('Set-Cookie', `sid=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_MS / 1000}${secure}`);
}
function newSession(req, res, uid) {
  const token = crypto.randomBytes(32).toString('hex');
  db.prepare('DELETE FROM sessions WHERE exp<?').run(now());
  db.prepare('INSERT INTO sessions(hash,uid,exp) VALUES(?,?,?)').run(sha(token), uid, now() + SESSION_MS);
  setSid(req, res, token);
}
function audit(actor, action, target = '', details = '') {
  db.prepare('INSERT INTO audit(ts,actor,action,target,details) VALUES(?,?,?,?,?)').run(now(), actor, action, target, details);
}
const hits = new Map();
function limited(key, max, windowMs) {
  const t = now(), a = (hits.get(key) || []).filter(x => t - x < windowMs);
  a.push(t); hits.set(key, a);
  return a.length > max;
}
const fails = new Map(); // ник -> [время ошибок], защита от перебора пароля
function sameOrigin(req) {
  const o = req.headers.origin;
  if (!o) return true;
  return o === `https://${req.headers.host}` || o === `http://${req.headers.host}`;
}
function isJson(req) { return (req.headers['content-type'] || '').includes('application/json'); }
const ip = req => (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
const SECURITY = { 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'same-origin' };
function sendFile(res, file, type) {
  fs.readFile(file, (e, b) => {
    if (e) { res.writeHead(404); return res.end('not found'); }
    res.writeHead(200, { 'Content-Type': type, 'Cache-Control': 'no-cache', ...SECURITY }); res.end(b);
  });
}
const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'text/javascript', '.json': 'application/json', '.png': 'image/png', '.jpg': 'image/jpeg', '.svg': 'image/svg+xml', '.ico': 'image/x-icon', '.txt': 'text/plain; charset=utf-8' };
function serveStatic(reqPath, res) {
  const safe = path.normalize(reqPath).replace(/^(\.\.[\/\\])+/, '');
  const full = path.join(PUB, safe);
  if (!full.startsWith(PUB)) { res.writeHead(400); return res.end('bad path'); }
  fs.readFile(full, (e, b) => {
    if (e) { res.writeHead(404); return res.end('not found'); }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(full).toLowerCase()] || 'application/octet-stream', ...SECURITY }); res.end(b);
  });
}
const NICK_RE = /^[\p{L}\p{N}_]{3,16}$/u;

// ---------- комнаты (онлайн-партии, как раньше) ----------
const rooms = new Map();
const OKROOM = /^[a-z0-9-]{1,24}$/, OKID = /^[a-f0-9]{16}$/;
const LIVE = new Map(); // uid -> Set(res): чтобы сразу отключить забаненного
function send(res, ev, data) { res.write('event: ' + ev + '\ndata: ' + JSON.stringify(data) + '\n\n'); }
function announce(room) {
  const r = rooms.get(room); if (!r) return;
  const ids = [...r.keys()];
  for (const c of r.values()) send(c.res, 'peers', ids);
}
function kick(uid) {
  for (const res of LIVE.get(uid) || []) { try { send(res, 'banned', {}); res.end(); } catch (e) {} }
  LIVE.delete(uid);
}

// ---------- действия бана (общие для панели и жалоб) ----------
function applyBan(actor, target, kind, hours, reason) {
  const perm = kind === 'perm';
  const until = perm ? PERM : now() + hours * 3600e3;
  db.prepare('UPDATE users SET banned_until=?, ban_reason=? WHERE id=?').run(until, reason, target.id);
  audit(actor.nick, 'ban', target.nick, `${perm ? 'постоянный' : hours + ' ч'}: ${reason}`);
  kick(target.id);
}
function validBanRules(actor, target, body) {
  if (target.id === actor.id) return 'Нельзя банить себя';
  if (target.role === 'developer') return 'Разработчика банить нельзя';
  if (actor.role === 'moderator' && target.role === 'moderator') return 'Модератор не может банить модератора';
  const reason = String(body.reason || '').trim();
  if (reason.length < 3 || reason.length > 200) return 'Укажите причину (3–200 символов)';
  if (body.kind === 'perm') { if (actor.role !== 'developer') return 'Постоянный бан может выдать только разработчик'; return null; }
  const h = Number(body.hours);
  const max = actor.role === 'developer' ? 8760 : 720;
  if (!Number.isInteger(h) || h < 1 || h > max) return `Срок: от 1 до ${max} ч`;
  return null;
}

// ---------- маршруты ----------
const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://x');
  const p = u.pathname;
  const me = () => sessionUser(req);

  // страницы
  if (req.method === 'GET' && p === '/') {
    const user = me();
    if (!user || user.must_change || isBanned(user)) { res.writeHead(302, { Location: '/login' }); return res.end(); }
    return sendFile(res, path.join(PUB, 'index.html'), MIME['.html']);
  }
  if (req.method === 'GET' && (p === '/login' || p === '/login.html')) return sendFile(res, path.join(PUB, 'login.html'), MIME['.html']);
  if (req.method === 'GET' && p === '/admin') {
    const user = me();
    if (!user || user.must_change || !['developer', 'moderator'].includes(user.role)) { res.writeHead(302, { Location: '/login' }); return res.end(); }
    return sendFile(res, path.join(PRIV, 'admin.html'), MIME['.html']);
  }

  // регистрация и вход
  if (req.method === 'POST' && p === '/api/register') {
    if (!sameOrigin(req) || !isJson(req)) return json(res, 400, { error: 'bad request' });
    if (limited('reg:' + ip(req), Number(process.env.REG_LIMIT) || 10, 3600e3)) return json(res, 429, { error: 'Слишком много регистраций. Попробуйте позже.' });
    let b; try { b = await readBody(req); } catch (e) { return json(res, 400, { error: 'bad request' }); }
    const nick = String(b.nick || '').trim(), pw = String(b.password || '');
    if (!NICK_RE.test(nick)) return json(res, 400, { error: 'Ник: 3–16 символов, буквы, цифры или _' });
    if (pw.length < 8 || pw.length > 100) return json(res, 400, { error: 'Пароль: от 8 до 100 символов' });
    try {
      const r = db.prepare('INSERT INTO users(nick,pass,created) VALUES(?,?,?)').run(nick, hashPass(pw), now());
      newSession(req, res, r.lastInsertRowid);
      return json(res, 200, { ok: true });
    } catch (e) { return json(res, 409, { error: 'Этот ник уже занят' }); }
  }
  if (req.method === 'POST' && p === '/api/login') {
    if (!sameOrigin(req) || !isJson(req)) return json(res, 400, { error: 'bad request' });
    if (limited('login:' + ip(req), 30, 900e3)) return json(res, 429, { error: 'Слишком много попыток. Подождите 15 минут.' });
    let b; try { b = await readBody(req); } catch (e) { return json(res, 400, { error: 'bad request' }); }
    const nick = String(b.nick || '').trim(), pw = String(b.password || '');
    const f = (fails.get(nick.toLowerCase()) || []).filter(x => now() - x < 900e3);
    if (f.length >= 5) return json(res, 429, { error: 'Аккаунт временно заблокирован от перебора. Подождите 15 минут.' });
    const row = db.prepare('SELECT * FROM users WHERE nick=? COLLATE NOCASE').get(nick);
    if (!row || !checkPass(pw, row.pass)) {
      f.push(now()); fails.set(nick.toLowerCase(), f);
      return json(res, 401, { error: 'Неверный ник или пароль' });
    }
    fails.delete(nick.toLowerCase());
    newSession(req, res, row.id);
    return json(res, 200, { ok: true, must_change: !!row.must_change, banned: isBanned(row) });
  }
  if (req.method === 'POST' && p === '/api/logout') {
    const tk = cookies(req).sid;
    if (tk) db.prepare('DELETE FROM sessions WHERE hash=?').run(sha(tk));
    setSid(req, res, ''); return json(res, 200, { ok: true });
  }
  if (req.method === 'GET' && p === '/api/me') {
    const user = me();
    if (!user) return json(res, 401, { error: 'login' });
    db.prepare('UPDATE users SET last_seen=? WHERE id=?').run(now(), user.id);
    return json(res, 200, {
      id: user.id, nick: user.nick, role: user.role, must_change: !!user.must_change,
      banned: isBanned(user) ? { until: user.banned_until === PERM ? null : user.banned_until, permanent: user.banned_until === PERM, reason: user.ban_reason } : null
    });
  }
  if (req.method === 'POST' && p === '/api/password') {
    if (!sameOrigin(req) || !isJson(req)) return json(res, 400, { error: 'bad request' });
    const user = me(); if (!user) return json(res, 401, { error: 'login' });
    let b; try { b = await readBody(req); } catch (e) { return json(res, 400, { error: 'bad request' }); }
    const np = String(b.new || '');
    if (!checkPass(String(b.old || ''), user.pass)) return json(res, 403, { error: 'Текущий пароль неверный' });
    if (np.length < 8 || np.length > 100) return json(res, 400, { error: 'Новый пароль: от 8 до 100 символов' });
    db.prepare('UPDATE users SET pass=?, must_change=0 WHERE id=?').run(hashPass(np), user.id);
    audit(user.nick, 'password', user.nick, 'смена пароля');
    return json(res, 200, { ok: true });
  }

  // онлайн-комнаты: только для вошедших и не забаненных
  if (req.method === 'GET' && p === '/events') {
    const user = me();
    if (!user) return json(res, 401, { error: 'login' });
    if (user.must_change || isBanned(user)) return json(res, 403, { error: 'banned' });
    const room = u.searchParams.get('room') || '', id = u.searchParams.get('id') || '';
    if (!OKROOM.test(room) || !OKID.test(id)) return json(res, 400, { error: 'bad request' });
    let r = rooms.get(room); if (!r) rooms.set(room, r = new Map());
    if (r.size >= 200 && !r.has(id)) return json(res, 503, { error: 'room full' });
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache, no-transform', 'Connection': 'keep-alive', 'X-Accel-Buffering': 'no' });
    const old = r.get(id); if (old) try { old.res.end(); } catch (e) {}
    const c = { res, n: 0, t: Date.now(), uid: user.id }; r.set(id, c);
    if (!LIVE.has(user.id)) LIVE.set(user.id, new Set());
    LIVE.get(user.id).add(res);
    send(res, 'ready', { id }); announce(room);
    const ping = setInterval(() => res.write(': ping\n\n'), 15000);
    const recheck = setInterval(() => {
      const f = db.prepare('SELECT banned_until FROM users WHERE id=?').get(user.id);
      if (!f || f.banned_until === PERM || f.banned_until > now()) { try { send(res, 'banned', {}); res.end(); } catch (e) {} }
    }, 20000);
    req.on('close', () => {
      clearInterval(ping); clearInterval(recheck);
      LIVE.get(user.id)?.delete(res);
      const cur = rooms.get(room);
      if (cur && cur.get(id) === c) { cur.delete(id); if (!cur.size) rooms.delete(room); else announce(room); }
    });
    return;
  }
  if (req.method === 'POST' && p === '/emit') {
    const user = me();
    if (!user) return json(res, 401, { error: 'login' });
    if (user.must_change || isBanned(user)) return json(res, 403, { error: 'banned' });
    const room = u.searchParams.get('room') || '', id = u.searchParams.get('id') || '';
    const r = rooms.get(room), c = r && r.get(id);
    if (!c || c.uid !== user.id) { res.writeHead(404); return res.end('not joined'); }
    const t = now(); if (t - c.t > 1000) { c.t = t; c.n = 0; }
    if (++c.n > 30) { res.writeHead(429); return res.end('too fast'); }
    let b; try { b = await readBody(req, 4096); } catch (e) { res.writeHead(400); return res.end('bad json'); }
    if (!b || typeof b.topic !== 'string' || !/^[a-z]{1,12}$/.test(b.topic)) { res.writeHead(400); return res.end('bad topic'); }
    db.prepare('UPDATE users SET last_seen=? WHERE id=?').run(t, user.id);
    for (const x of r.values()) send(x.res, 'msg', { topic: b.topic, data: b.data, peer: id });
    res.writeHead(204); return res.end();
  }

  // жалобы игроков
  if (req.method === 'POST' && p === '/api/report') {
    const user = me(); if (!user) return json(res, 401, { error: 'login' });
    if (!sameOrigin(req) || !isJson(req)) return json(res, 400, { error: 'bad request' });
    if (limited('rep:' + user.id, 5, 3600e3)) return json(res, 429, { error: 'Слишком много жалоб. Попробуйте позже.' });
    let b; try { b = await readBody(req); } catch (e) { return json(res, 400, { error: 'bad request' }); }
    const t = db.prepare('SELECT * FROM users WHERE nick=? COLLATE NOCASE').get(String(b.nick || ''));
    const reason = String(b.reason || '').trim().slice(0, 200);
    if (!t || t.id === user.id) return json(res, 400, { error: 'Такого игрока нет' });
    if (reason.length < 3) return json(res, 400, { error: 'Опишите причину (минимум 3 символа)' });
    db.prepare('INSERT INTO reports(ts,from_uid,target_uid,reason) VALUES(?,?,?,?)').run(now(), user.id, t.id, reason);
    return json(res, 200, { ok: true });
  }

  // панель: только разработчик и модераторы, каждое действие проверяется на сервере
  if (p.startsWith('/api/admin/')) {
    const actor = me();
    if (!actor || actor.must_change) return json(res, 401, { error: 'login' });
    if (!['developer', 'moderator'].includes(actor.role)) return json(res, 403, { error: 'forbidden' });
    const dev = actor.role === 'developer';
    const q = u.searchParams;

    if (req.method === 'GET' && p === '/api/admin/stats') {
      const cnt = sql => db.prepare(sql).get().c;
      return json(res, 200, {
        total: cnt('SELECT COUNT(*) c FROM users'),
        online: cnt(`SELECT COUNT(*) c FROM users WHERE last_seen>${now() - 120000}`),
        banned: cnt(`SELECT COUNT(*) c FROM users WHERE banned_until=${PERM} OR banned_until>${now()}`),
        staff: cnt("SELECT COUNT(*) c FROM users WHERE role!='player'"),
        reports: cnt("SELECT COUNT(*) c FROM reports WHERE status='open'"),
        role: actor.role
      });
    }
    if (req.method === 'GET' && p === '/api/admin/users') {
      const term = (q.get('q') || '').replace(/[%_]/g, '');
      const rows = db.prepare('SELECT id,nick,role,created,last_seen,banned_until,ban_reason FROM users WHERE nick LIKE ? ORDER BY id DESC LIMIT 100').all('%' + term + '%');
      return json(res, 200, rows);
    }
    if (req.method === 'GET' && p === '/api/admin/user') {
      const t = db.prepare('SELECT id,nick,role,created,last_seen,banned_until,ban_reason FROM users WHERE id=?').get(Number(q.get('id')));
      if (!t) return json(res, 404, { error: 'not found' });
      const log = db.prepare('SELECT ts,actor,action,details FROM audit WHERE target=? ORDER BY id DESC LIMIT 30').all(t.nick);
      const reps = db.prepare("SELECT r.id,r.ts,r.reason,r.status,f.nick AS from_nick FROM reports r JOIN users f ON f.id=r.from_uid WHERE r.target_uid=? ORDER BY r.id DESC LIMIT 20").all(t.id);
      return json(res, 200, { user: t, log, reports: reps });
    }
    if (req.method === 'POST' && p === '/api/admin/ban') {
      if (!sameOrigin(req) || !isJson(req)) return json(res, 400, { error: 'bad request' });
      let b; try { b = await readBody(req); } catch (e) { return json(res, 400, { error: 'bad request' }); }
      const t = db.prepare('SELECT * FROM users WHERE id=?').get(Number(b.id));
      if (!t) return json(res, 404, { error: 'Игрок не найден' });
      const err = validBanRules(actor, t, b);
      if (err) return json(res, 403, { error: err });
      applyBan(actor, t, b.kind === 'perm' ? 'perm' : 'temp', Number(b.hours), String(b.reason).trim());
      return json(res, 200, { ok: true });
    }
    if (req.method === 'POST' && p === '/api/admin/unban') {
      if (!sameOrigin(req) || !isJson(req)) return json(res, 400, { error: 'bad request' });
      let b; try { b = await readBody(req); } catch (e) { return json(res, 400, { error: 'bad request' }); }
      const t = db.prepare('SELECT * FROM users WHERE id=?').get(Number(b.id));
      if (!t) return json(res, 404, { error: 'Игрок не найден' });
      if (!dev && t.banned_until === PERM) return json(res, 403, { error: 'Снять постоянный бан может только разработчик' });
      db.prepare("UPDATE users SET banned_until=0, ban_reason='' WHERE id=?").run(t.id);
      audit(actor.nick, 'unban', t.nick, '');
      return json(res, 200, { ok: true });
    }
    if (req.method === 'GET' && p === '/api/admin/bans') {
      return json(res, 200, db.prepare(`SELECT id,nick,role,banned_until,ban_reason FROM users WHERE banned_until=${PERM} OR banned_until>${now()} ORDER BY banned_until DESC`).all());
    }
    if (req.method === 'GET' && p === '/api/admin/reports') {
      return json(res, 200, db.prepare("SELECT r.id,r.ts,r.reason,f.nick AS from_nick,t.id AS target_id,t.nick AS target_nick FROM reports r JOIN users f ON f.id=r.from_uid JOIN users t ON t.id=r.target_uid WHERE r.status='open' ORDER BY r.id DESC LIMIT 100").all());
    }
    if (req.method === 'POST' && p === '/api/admin/report') {
      if (!sameOrigin(req) || !isJson(req)) return json(res, 400, { error: 'bad request' });
      let b; try { b = await readBody(req); } catch (e) { return json(res, 400, { error: 'bad request' }); }
      const r = db.prepare('SELECT * FROM reports WHERE id=?').get(Number(b.id));
      if (!r || r.status !== 'open') return json(res, 404, { error: 'Жалоба не найдена' });
      const t = db.prepare('SELECT * FROM users WHERE id=?').get(r.target_uid);
      if (b.action === 'ban') {
        const err = validBanRules(actor, t, { kind: 'temp', hours: b.hours, reason: 'По жалобе: ' + r.reason });
        if (err) return json(res, 403, { error: err });
        applyBan(actor, t, 'temp', Number(b.hours), 'По жалобе: ' + r.reason);
        db.prepare("UPDATE reports SET status='resolved' WHERE id=?").run(r.id);
      } else {
        db.prepare("UPDATE reports SET status='dismissed' WHERE id=?").run(r.id);
        audit(actor.nick, 'report_dismiss', t.nick, r.reason);
      }
      return json(res, 200, { ok: true });
    }
    if (req.method === 'GET' && p === '/api/admin/mods') {
      if (!dev) return json(res, 403, { error: 'forbidden' });
      return json(res, 200, db.prepare("SELECT id,nick,role,created FROM users WHERE role!='player' ORDER BY role, nick").all());
    }
    if (req.method === 'POST' && p === '/api/admin/role') {
      if (!dev) return json(res, 403, { error: 'Назначать роли может только разработчик' });
      if (!sameOrigin(req) || !isJson(req)) return json(res, 400, { error: 'bad request' });
      let b; try { b = await readBody(req); } catch (e) { return json(res, 400, { error: 'bad request' }); }
      const t = db.prepare('SELECT * FROM users WHERE id=? OR nick=? COLLATE NOCASE').get(Number(b.id) || -1, String(b.nick || ''));
      if (!t) return json(res, 404, { error: 'Игрок не найден' });
      if (t.id === actor.id || t.role === 'developer') return json(res, 403, { error: 'Эту роль менять нельзя' });
      if (!['player', 'moderator'].includes(b.role)) return json(res, 400, { error: 'Роль: player или moderator' });
      db.prepare('UPDATE users SET role=? WHERE id=?').run(b.role, t.id);
      audit(actor.nick, 'role', t.nick, b.role);
      return json(res, 200, { ok: true });
    }
    if (req.method === 'GET' && p === '/api/admin/log') {
      return json(res, 200, db.prepare('SELECT ts,actor,action,target,details FROM audit ORDER BY id DESC LIMIT 300').all());
    }
    return json(res, 404, { error: 'not found' });
  }

  // служебные
  if (req.method === 'GET' && p === '/healthz') { res.writeHead(200); return res.end('ok'); }
  if (req.method === 'GET' && p === '/index.html') { res.writeHead(302, { Location: '/' }); return res.end(); }
  if (req.method === 'GET' && /^\/[a-zA-Z0-9_.-]+$/.test(p)) return serveStatic(p.slice(1), res);
  res.writeHead(404); res.end('not found');
});

server.listen(PORT, () => console.log('ULTRA CHESS: порт ' + PORT));
