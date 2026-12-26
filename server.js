// نظام حجز المواعيد - يتطلب Node.js 22.13 أو أحدث، بدون مكتبات خارجية
const http = require('http'), fs = require('fs'), crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');
const db = new DatabaseSync(process.env.DB || 'hospital.db');
db.exec(`PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,name TEXT,phone TEXT UNIQUE,pass TEXT,role TEXT);
CREATE TABLE IF NOT EXISTS doctors(id INTEGER PRIMARY KEY,name TEXT,dep TEXT,active INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS appts(id INTEGER PRIMARY KEY,user INTEGER REFERENCES users,doctor INTEGER REFERENCES doctors,date TEXT,time TEXT,UNIQUE(doctor,date,time));`);
const TIMES = ['09:00','09:30','10:00','10:30','11:00','11:30','12:00','13:00','13:30','14:00','14:30','15:00'];
const q = (sql, ...a) => db.prepare(sql).all(...a);
const run = (sql, ...a) => db.prepare(sql).run(...a);
const hash = (p, salt = crypto.randomBytes(16).toString('hex')) => salt + ':' + crypto.scryptSync(p, salt, 32).toString('hex');
const check = (p, h) => {
  const [salt, digest, extra] = String(h || '').split(':');
  if (!salt || !digest || extra || !/^[a-f0-9]{64}$/.test(digest)) return false;
  return crypto.timingSafeEqual(Buffer.from(hash(p, salt).split(':')[1], 'hex'), Buffer.from(digest, 'hex'));
};

const { ADMIN_PHONE, ADMIN_PASSWORD } = process.env;
if (ADMIN_PHONE && ADMIN_PASSWORD && !q('SELECT 1 FROM users WHERE phone=?', ADMIN_PHONE).length)
  run("INSERT INTO users(name,phone,pass,role) VALUES('المدير',?,?,'admin')", ADMIN_PHONE, hash(ADMIN_PASSWORD));
if (!q('SELECT 1 FROM doctors').length)
  for (const [n, d] of [['د. أحمد سالم','الباطنية'],['د. ليلى حسن','الأطفال'],['د. عمر خالد','العظام']])
    run('INSERT INTO doctors(name,dep) VALUES(?,?)', n, d);

const sessions = new Map(), fails = new Map();
const fail = (code, msg) => { throw { code, msg }; };
const need = (u, role) => { if (!u) fail(401, 'سجّل الدخول أولاً'); if (role && u.role !== role) fail(403, 'غير مسموح'); };
const validDate = d => /^\d{4}-\d\d-\d\d$/.test(d) && !isNaN(Date.parse(d + 'T12:00Z')) && new Date(d + 'T12:00Z').toISOString().startsWith(d);

function api(method, url, body, u, res, token) {
  const p = url.pathname.slice(5), id = +url.searchParams.get('id');
  if (method === 'POST' && (p === 'register' || p === 'login')) {
    const phone = String(body.phone || '').trim(), pass = String(body.password || '');
    if (p === 'register') {
      const name = String(body.name || '').trim();
      if (!name || !/^\+?\d{7,15}$/.test(phone) || pass.length < 8) fail(400, 'أدخل الاسم ورقم هاتف صحيحًا وكلمة مرور من 8 أحرف على الأقل');
      if (q('SELECT 1 FROM users WHERE phone=?', phone).length) fail(409, 'الرقم مسجّل من قبل');
      run("INSERT INTO users(name,phone,pass,role) VALUES(?,?,?,'patient')", name, phone, hash(pass));
    }
    let f = fails.get(phone);
    if (!f || Date.now() - f.t > 9e5) f = { n: 0, t: Date.now() };
    if (f.n >= 5) fail(429, 'محاولات كثيرة، انتظر 15 دقيقة');
    const user = q('SELECT * FROM users WHERE phone=?', phone)[0];
    if (!user || !check(pass, user.pass)) { f.n++; fails.set(phone, f); fail(401, 'الرقم أو كلمة المرور غير صحيحة'); }
    fails.delete(phone);
    const t = crypto.randomBytes(32).toString('hex');
    sessions.set(t, { id: user.id, name: user.name, role: user.role, exp: Date.now() + 288e5 });
    res.setHeader('Set-Cookie', `s=${t}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800${process.env.HTTPS ? '; Secure' : ''}`);
    return { name: user.name, role: user.role };
  }
  if (method === 'POST' && p === 'logout') { sessions.delete(token); return {}; }
  if (method === 'GET' && p === 'me') return u ? { name: u.name, role: u.role } : {};
  need(u);
  if (method === 'GET' && p === 'doctors') return q('SELECT id,name,dep FROM doctors WHERE active=1');
  if (method === 'GET' && p === 'taken') return q('SELECT time FROM appts WHERE doctor=? AND date=?', id, url.searchParams.get('date') || '').map(r => r.time);
  if (method === 'GET' && p === 'appts') {
    const sql = `SELECT a.id,a.date,a.time,d.name doctor,d.dep,u.name patient,u.phone FROM appts a JOIN doctors d ON d.id=a.doctor JOIN users u ON u.id=a.user`;
    return u.role === 'admin' ? q(sql + ' ORDER BY date,time') : q(sql + ' WHERE a.user=? ORDER BY date,time', u.id);
  }
  if (method === 'POST' && p === 'appts') {
    const { doctor, date, time } = body;
    if (!validDate(date) || !TIMES.includes(time) || !q('SELECT 1 FROM doctors WHERE id=? AND active=1', +doctor).length) fail(400, 'بيانات غير صحيحة');
    if (new Date(date + 'T' + time) <= new Date() || new Date(date + 'T12:00').getDay() === 5) fail(400, 'هذا الموعد غير متاح');
    try { run('INSERT INTO appts(user,doctor,date,time) VALUES(?,?,?,?)', u.id, +doctor, date, time); }
    catch { fail(409, 'سبق حجز هذا الوقت'); }
    return {};
  }
  if (method === 'DELETE' && p === 'appts') {
    const r = u.role === 'admin' ? run('DELETE FROM appts WHERE id=?', id) : run('DELETE FROM appts WHERE id=? AND user=?', id, u.id);
    if (!r.changes) fail(404, 'الموعد غير موجود');
    return {};
  }
  if (method === 'POST' && p === 'doctors') {
    need(u, 'admin');
    const name = String(body.name || '').trim(), dep = String(body.dep || '').trim();
    if (!name || !dep) fail(400, 'أدخل الاسم والقسم');
    run('INSERT INTO doctors(name,dep) VALUES(?,?)', name, dep); return {};
  }
  fail(404, 'غير موجود');
}

http.createServer((req, res) => {
  let raw = '';
  req.on('data', c => { raw += c; if (raw.length > 1e4) req.destroy(); });
  req.on('end', () => {
    const send = (code, type, data) => { res.writeHead(code, { 'Content-Type': type + '; charset=utf-8', 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Cache-Control': 'no-store' }); res.end(data); };
    try {
      const url = new URL(req.url, 'http://x');
      if (!url.pathname.startsWith('/api/')) return send(200, 'text/html', fs.readFileSync(__dirname + '/public/index.html'));
      const token = /(?:^|; )s=([a-f0-9]+)/.exec(req.headers.cookie || '')?.[1];
      let u = sessions.get(token); if (u && u.exp < Date.now()) { sessions.delete(token); u = null; }
      let body = {};
      try { body = raw ? JSON.parse(raw) || {} : {}; }
      catch { fail(400, 'صيغة الطلب غير صحيحة'); }
      send(200, 'application/json', JSON.stringify(api(req.method, url, body, u, res, token)));
    } catch (e) {
      if (!e.code || typeof e.code !== 'number') console.error(e);
      send(typeof e.code === 'number' ? e.code : 500, 'application/json', JSON.stringify({ error: e.msg || 'حدث خطأ' }));
    }
  });
}).listen(process.env.PORT || 3000, () => console.log('http://localhost:' + (process.env.PORT || 3000)));
