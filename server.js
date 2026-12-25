const express = require('express');
const session = require('express-session');
const Database = require('better-sqlite3');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 3000;
const isProduction = process.env.NODE_ENV === 'production';
const dataDir = process.env.DATA_DIR || path.join(__dirname, 'data');

if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  console.error('SESSION_SECRET must be set to a private value of at least 32 characters.');
  process.exit(1);
}
if (!process.env.ADMIN_PASSWORD || process.env.ADMIN_PASSWORD.length < 12) {
  console.error('Set a private ADMIN_PASSWORD of at least 12 characters.');
  process.exit(1);
}

fs.mkdirSync(dataDir, { recursive: true });
const db = new Database(path.join(dataDir, 'legal-group.sqlite'));
db.pragma('journal_mode = WAL');
db.exec(`
  CREATE TABLE IF NOT EXISTS clients (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    first_name TEXT NOT NULL,
    last_name TEXT NOT NULL,
    middle_name TEXT DEFAULT '',
    phone TEXT NOT NULL,
    telegram TEXT DEFAULT '',
    reason TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Yangi',
    appointment TEXT DEFAULT '',
    address TEXT DEFAULT '',
    note TEXT DEFAULT '',
    payment REAL NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_at TEXT DEFAULT ''
  );
  CREATE TABLE IF NOT EXISTS sessions (
    sid TEXT PRIMARY KEY,
    sess TEXT NOT NULL,
    expire INTEGER NOT NULL
  );
`);

class SQLiteStore extends session.Store {
  constructor(database) { super(); this.db = database; }
  get(sid, cb) {
    try {
      const row = this.db.prepare('SELECT sess, expire FROM sessions WHERE sid=?').get(sid);
      if (!row || row.expire <= Date.now()) return cb(null, null);
      cb(null, JSON.parse(row.sess));
    } catch (e) { cb(e); }
  }
  set(sid, sess, cb) {
    try {
      const expire = sess.cookie && sess.cookie.expires ? new Date(sess.cookie.expires).getTime() : Date.now() + 86400000;
      this.db.prepare('INSERT OR REPLACE INTO sessions(sid,sess,expire) VALUES(?,?,?)')
        .run(sid, JSON.stringify(sess), expire);
      if (cb) cb(null);
    } catch (e) { if (cb) cb(e); }
  }
  destroy(sid, cb) {
    try { this.db.prepare('DELETE FROM sessions WHERE sid=?').run(sid); if (cb) cb(null); }
    catch (e) { if (cb) cb(e); }
  }
}

app.disable('x-powered-by');
if (isProduction) app.set('trust proxy', 1);
app.use(express.json({ limit: '30kb' }));
app.use(express.urlencoded({ extended: false, limit: '30kb' }));
app.use(session({
  name: 'nlgsid',
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  store: new SQLiteStore(db),
  cookie: { httpOnly: true, sameSite: 'lax', secure: isProduction, maxAge: 1000 * 60 * 60 * 8 }
}));

const adminOnly = (req, res, next) => req.session && req.session.admin
  ? next() : res.status(401).json({ error: 'Avval admin sifatida kiring.' });

const clean = (v, max = 500) => String(v || '').trim().slice(0, max);
const insertClient = db.prepare(`
  INSERT INTO clients(first_name,last_name,middle_name,phone,telegram,reason)
  VALUES(@first_name,@last_name,@middle_name,@phone,@telegram,@reason)
`);

app.post('/api/clients', (req, res) => {
  const data = {
    first_name: clean(req.body.first_name, 80),
    last_name: clean(req.body.last_name, 80),
    middle_name: clean(req.body.middle_name, 80),
    phone: clean(req.body.phone, 30),
    telegram: clean(req.body.telegram, 80).replace(/^@/, ''),
    reason: clean(req.body.reason, 2000)
  };
  if (!data.first_name || !data.last_name || !data.phone || !data.reason) {
    return res.status(400).json({ error: 'Majburiy maydonlarni to‘ldiring.' });
  }
  if (!/^[+\d()\-\s]{7,30}$/.test(data.phone)) {
    return res.status(400).json({ error: 'Telefon raqamini tekshiring.' });
  }
  const result = insertClient.run(data);
  res.json({ ok: true, id: result.lastInsertRowid });
});

app.post('/api/admin/login', (req, res) => {
  const username = clean(req.body.username, 100);
  const password = String(req.body.password || '');
  if (username !== (process.env.ADMIN_USERNAME || 'legaladmingroup') ||
      password !== process.env.ADMIN_PASSWORD) {
    return res.status(401).json({ error: 'Login yoki parol noto‘g‘ri.' });
  }
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: 'Kirishda xatolik.' });
    req.session.admin = true;
    res.json({ ok: true });
  });
});

app.post('/api/admin/logout', adminOnly, (req, res) => {
  req.session.destroy(() => res.json({ ok: true }));
});

app.get('/api/admin/me', (req, res) => res.json({ authenticated: !!(req.session && req.session.admin) }));

app.get('/api/admin/clients', adminOnly, (req, res) => {
  const clients = db.prepare('SELECT * FROM clients ORDER BY id DESC').all();
  const stats = db.prepare(`
    SELECT COUNT(*) AS total,
      SUM(CASE WHEN status != 'Tugallandi' THEN 1 ELSE 0 END) AS active,
      SUM(CASE WHEN status = 'Tugallandi' THEN 1 ELSE 0 END) AS completed,
      COALESCE(SUM(CASE WHEN status = 'Tugallandi' THEN payment ELSE 0 END),0) AS income
    FROM clients
  `).get();
  res.json({ clients, stats });
});

app.patch('/api/admin/clients/:id', adminOnly, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id < 1) return res.status(400).json({ error: 'ID noto‘g‘ri.' });
  const current = db.prepare('SELECT * FROM clients WHERE id=?').get(id);
  if (!current) return res.status(404).json({ error: 'Mijoz topilmadi.' });
  const appointment = clean(req.body.appointment, 80);
  const address = clean(req.body.address, 300);
  const note = clean(req.body.note, 2000);
  const payment = Math.max(0, Math.min(1000000000, Number(req.body.payment) || 0));
  const status = req.body.status === 'Tugallandi' ? 'Tugallandi' : 'Jarayonda';
  db.prepare(`UPDATE clients SET appointment=?, address=?, note=?, payment=?, status=?,
    completed_at=CASE WHEN ?='Tugallandi' THEN CURRENT_TIMESTAMP ELSE '' END WHERE id=?`)
    .run(appointment, address, note, payment, status, status, id);
  res.json({ ok: true });
});

app.use(express.static(path.join(__dirname, 'public')));
app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

app.listen(PORT, () => console.log(`NODIRBEK LEGAL GROUP running on port ${PORT}`));
