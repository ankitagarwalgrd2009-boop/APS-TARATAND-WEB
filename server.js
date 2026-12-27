require('dotenv').config();
const express = require('express');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const helmet = require('helmet');
const compression = require('compression');
const rateLimit = require('express-rate-limit');
const multer = require('multer');
const nodemailer = require('nodemailer');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET || 'change-me-in-production';
const isProd = process.env.NODE_ENV === 'production' || process.env.RENDER;

// ---------- DB ----------
const db = new Database('aps.db');
db.pragma('journal_mode = WAL');
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('admin','teacher')),
    name TEXT NOT NULL,
    created_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS notices (
    id TEXT PRIMARY KEY, title TEXT NOT NULL, description TEXT NOT NULL,
    author TEXT, created_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS gallery (
    id TEXT PRIMARY KEY, caption TEXT NOT NULL, url TEXT NOT NULL,
    created_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS team (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, role TEXT NOT NULL,
    description TEXT NOT NULL, created_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS enquiries (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, phone TEXT NOT NULL,
    subject TEXT NOT NULL, message TEXT, created_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS admissions (
    id TEXT PRIMARY KEY,
    student_name TEXT NOT NULL,
    dob TEXT NOT NULL,
    class_applied TEXT NOT NULL,
    parent_name TEXT NOT NULL,
    phone TEXT NOT NULL,
    email TEXT,
    address TEXT NOT NULL,
    previous_school TEXT,
    message TEXT,
    created_at TEXT NOT NULL
  );
`);

function uid() { return Date.now().toString(36) + Math.random().toString(36).slice(2, 8); }

function seedUsers() {
  const count = db.prepare('SELECT COUNT(*) c FROM users').get().c;
  if (count > 0) return;
  const now = new Date().toISOString();
  const adminPass = process.env.ADMIN_PASSWORD || 'aps2025';
  const teacherPass = process.env.TEACHER_PASSWORD || 'teacher123';
  db.prepare('INSERT INTO users (id,username,password_hash,role,name,created_at) VALUES (?,?,?,?,?,?)')
    .run(uid(), 'admin', bcrypt.hashSync(adminPass, 10), 'admin', 'Administrator', now);
  db.prepare('INSERT INTO users (id,username,password_hash,role,name,created_at) VALUES (?,?,?,?,?,?)')
    .run(uid(), 'teacher', bcrypt.hashSync(teacherPass, 10), 'teacher', 'Teacher', now);
  console.log('✅ Seeded users → admin / aps2025 and teacher / teacher123');
}
seedUsers();

// ---------- Email ----------
let transporter = null;
if (process.env.EMAIL_USER && process.env.EMAIL_PASS) {
  transporter = nodemailer.createTransport({
    service: process.env.EMAIL_SERVICE || 'gmail',
    auth: { user: process.env.EMAIL_USER, pass: process.env.EMAIL_PASS }
  });
  console.log('📧 Email enabled →', process.env.EMAIL_TO || 'apstaratand@gmail.com');
} else {
  console.log('⚠️ Email disabled (add EMAIL_USER + EMAIL_PASS in Render env)');
}
async function sendNotification(subject, text) {
  if (!transporter) return;
  try {
    await transporter.sendMail({
      from: `"APS Taratand Website" <${process.env.EMAIL_USER}>`,
      to: process.env.EMAIL_TO || 'apstaratand@gmail.com',
      subject, text
    });
    console.log('📧 Email sent:', subject);
  } catch (e) { console.error('❌ Email failed:', e.message); }
}

// ---------- Middleware ----------
app.set('trust proxy', 1);

app.use(helmet({
  contentSecurityPolicy: false,
  crossOriginEmbedderPolicy: false,
  crossOriginResourcePolicy: { policy: 'cross-origin' }
}));

app.use(compression());
app.use(express.json({ limit: '2mb' }));
app.use(express.urlencoded({ extended: true }));

// CORS — allow Netlify frontend with cookies
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin) res.header('Access-Control-Allow-Origin', origin);
  res.header('Access-Control-Allow-Credentials', 'true');
  res.header('Access-Control-Allow-Headers', 'Content-Type');
  res.header('Access-Control-Allow-Methods', 'GET,POST,PUT,DELETE,OPTIONS');
  if (req.method === 'OPTIONS') return res.sendStatus(200);
  next();
});

app.use(rateLimit({ windowMs: 15 * 60 * 1000, max: 500, standardHeaders: true, legacyHeaders: false }));

app.use(session({
  store: new SQLiteStore({ db: 'sessions.db', dir: '.' }),
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    maxAge: 8 * 60 * 60 * 1000,
    sameSite: isProd ? 'none' : 'lax',
    secure: isProd
  }
}));

// Static
if (!fs.existsSync('uploads')) fs.mkdirSync('uploads');
app.use(express.static(path.join(__dirname, 'public')));
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

// ---------- Auth middleware ----------
function requireAuth(req, res, next) {
  if (req.session && req.session.user) return next();
  res.status(401).json({ error: 'Unauthorized' });
}
function requireAdmin(req, res, next) {
  if (req.session && req.session.user && req.session.user.role === 'admin') return next();
  res.status(403).json({ error: 'Admin access required' });
}

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, max: 20,
  message: { error: 'Too many login attempts. Try again later.' }
});

app.get('/api/health', (req, res) => res.json({ ok: true, service: 'aps-taratand' }));

/* ---------- AUTH ---------- */
app.post('/api/login', loginLimiter, (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: 'Username and password required' });
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  if (!user || !bcrypt.compareSync(password, user.password_hash)) {
    return res.status(401).json({ error: 'Invalid username or password' });
  }
  req.session.user = { id: user.id, username: user.username, role: user.role, name: user.name };
  res.json({ ok: true, role: user.role, name: user.name, username: user.username });
});

app.post('/api/logout', (req, res) => {
  req.session.destroy(() => res.json({ ok: true }));
});

app.get('/api/me', (req, res) => {
  if (req.session && req.session.user) res.json({ loggedIn: true, user: req.session.user });
  else res.json({ loggedIn: false });
});

/* ---------- NOTICES ---------- */
app.get('/api/notices', (req, res) => {
  res.json(db.prepare('SELECT * FROM notices ORDER BY created_at DESC').all());
});
app.post('/api/notices', requireAuth, (req, res) => {
  const { title, description } = req.body || {};
  if (!title || !description) return res.status(400).json({ error: 'Title and description required' });
  const id = uid();
  db.prepare('INSERT INTO notices (id,title,description,author,created_at) VALUES (?,?,?,?,?)')
    .run(id, title, description, req.session.user.name, new Date().toISOString());
  res.json({ id, title, description, author: req.session.user.name });
});
app.delete('/api/notices/:id', requireAuth, (req, res) => {
  db.prepare('DELETE FROM notices WHERE id = ?').run(req.params.id);
  res.json({ ok: true });
});

/* ---------- GALLERY ---------- */
app.get('/api/gallery', (req, res) => {
  res.json(db.prepare('SELECT * FROM gallery ORDER BY created_at DESC').all());
});
app.post('/api/gallery', requireAdmin, (req, res) => {
  const { caption, url } = req.body || {};
  if (!caption || !url) return res.status(400).json({ error: 'Caption and URL required' });
  const id = uid();
  db.prepare('INSERT INTO gallery (id,caption,url,created_at) VALUES (?,?,?,?)')
    .run(id, caption, url, new Date().toISOString());
  res.json({ id, caption, url });
});
app.delete('/api/gallery/:id', requireAdmin, (req, res) => {
  db.prepare('DELETE FROM gallery WHERE id = ?').run(req.params.id);
  res.json({ ok: true });
});

/* ---------- UPLOAD ---------- */
const upload = multer({
  storage: multer.diskStorage({
    destination: 'uploads/',
    filename: (req, file, cb) => {
      const ext = path.extname(file.originalname).toLowerCase();
      cb(null, `${Date.now()}-${Math.random().toString(36).slice(2, 8)}${ext}`);
    }
  }),
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    if (/image\/(jpeg|jpg|png|webp|gif)/.test(file.mimetype)) cb(null, true);
    else cb(new Error('Only image files allowed'));
  }
});

app.post('/api/upload', requireAdmin, upload.single('image'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file uploaded' });
  res.json({ url: '/uploads/' + req.file.filename });
});

app.use((err, req, res, next) => {
  if (err instanceof multer.MulterError) return res.status(400).json({ error: err.message });
  if (err) return res.status(500).json({ error: err.message });
  next();
});

/* ---------- TEAM ---------- */
app.get('/api/team', (req, res) => {
  res.json(db.prepare('SELECT * FROM team ORDER BY created_at ASC').all());
});
app.post('/api/team', requireAdmin, (req, res) => {
  const { name, role, description } = req.body || {};
  if (!name || !role || !description) return res.status(400).json({ error: 'All fields required' });
  const id = uid();
  db.prepare('INSERT INTO team (id,name,role,description,created_at) VALUES (?,?,?,?,?)')
    .run(id, name, role, description, new Date().toISOString());
  res.json({ id, name, role, description });
});
app.delete('/api/team/:id', requireAdmin, (req, res) => {
  db.prepare('DELETE FROM team WHERE id = ?').run(req.params.id);
  res.json({ ok: true });
});

/* ---------- ENQUIRIES ---------- */
app.post('/api/enquiries', (req, res) => {
  const { name, phone, subject, message } = req.body || {};
  if (!name || !phone) return res.status(400).json({ error: 'Name and phone required' });
  const id = uid();
  db.prepare('INSERT INTO enquiries (id,name,phone,subject,message,created_at) VALUES (?,?,?,?,?,?)')
    .run(id, name, phone, subject || 'General', message || '', new Date().toISOString());
  sendNotification(
    `📩 New Enquiry: ${subject || 'General'}`,
    `Name: ${name}\nPhone: ${phone}\nSubject: ${subject || 'General'}\n\nMessage:\n${message || '(no message)'}`
  );
  res.json({ ok: true });
});
app.get('/api/enquiries', requireAdmin, (req, res) => {
  res.json(db.prepare('SELECT * FROM enquiries ORDER BY created_at DESC').all());
});
app.delete('/api/enquiries/:id', requireAdmin, (req, res) => {
  db.prepare('DELETE FROM enquiries WHERE id = ?').run(req.params.id);
  res.json({ ok: true });
});

/* ---------- ADMISSIONS ---------- */
app.post('/api/admissions', (req, res) => {
  const { student_name, dob, class_applied, parent_name, phone, email, address, previous_school, message } = req.body || {};
  if (!student_name || !dob || !class_applied || !parent_name || !phone || !address) {
    return res.status(400).json({ error: 'Please fill in all required fields' });
  }
  const id = uid();
  db.prepare(`INSERT INTO admissions
    (id,student_name,dob,class_applied,parent_name,phone,email,address,previous_school,message,created_at)
    VALUES (?,?,?,?,?,?,?,?,?,?,?)`)
    .run(id, student_name, dob, class_applied, parent_name, phone, email || '', address, previous_school || '', message || '', new Date().toISOString());
  sendNotification(
    `🎓 New Admission: ${student_name}`,
    `Student: ${student_name}\nDOB: ${dob}\nClass: ${class_applied}\nParent: ${parent_name}\nPhone: ${phone}\nEmail: ${email || '—'}\nAddress: ${address}\nPrevious school: ${previous_school || '—'}\n\nMessage:\n${message || '(none)'}`
  );
  res.json({ ok: true, id });
});
app.get('/api/admissions', requireAdmin, (req, res) => {
  res.json(db.prepare('SELECT * FROM admissions ORDER BY created_at DESC').all());
});
app.delete('/api/admissions/:id', requireAdmin, (req, res) => {
  db.prepare('DELETE FROM admissions WHERE id = ?').run(req.params.id);
  res.json({ ok: true });
});

/* ---------- USERS ---------- */
app.get('/api/users', requireAdmin, (req, res) => {
  const users = db.prepare('SELECT id,username,role,name,created_at FROM users ORDER BY created_at ASC').all();
  res.json(users);
});
app.post('/api/users', requireAdmin, (req, res) => {
  const { username, password, name, role } = req.body || {};
  if (!username || !password || !name) return res.status(400).json({ error: 'All fields required' });
  if (password.length < 6) return res.status(400).json({ error: 'Password must be at least 6 characters' });
  const safeRole = role === 'admin' ? 'admin' : 'teacher';
  const exists = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
  if (exists) return res.status(409).json({ error: 'Username already exists' });
  const id = uid();
  db.prepare('INSERT INTO users (id,username,password_hash,role,name,created_at) VALUES (?,?,?,?,?,?)')
    .run(id, username, bcrypt.hashSync(password, 10), safeRole, name, new Date().toISOString());
  res.json({ id, username, role: safeRole, name });
});
app.delete('/api/users/:id', requireAdmin, (req, res) => {
  const target = db.prepare('SELECT * FROM users WHERE id = ?').get(req.params.id);
  if (!target) return res.status(404).json({ error: 'User not found' });
  if (target.username === 'admin') return res.status(400).json({ error: 'Cannot delete primary admin' });
  if (target.id === req.session.user.id) return res.status(400).json({ error: 'Cannot delete yourself' });
  db.prepare('DELETE FROM users WHERE id = ?').run(req.params.id);
  res.json({ ok: true });
});

/* ---------- STATS ---------- */
app.get('/api/stats', requireAdmin, (req, res) => {
  res.json({
    notices: db.prepare('SELECT COUNT(*) c FROM notices').get().c,
    gallery: db.prepare('SELECT COUNT(*) c FROM gallery').get().c,
    team: db.prepare('SELECT COUNT(*) c FROM team').get().c,
    enquiries: db.prepare('SELECT COUNT(*) c FROM enquiries').get().c,
    admissions: db.prepare('SELECT COUNT(*) c FROM admissions').get().c,
    users: db.prepare('SELECT COUNT(*) c FROM users').get().c
  });
});

/* ---------- API 404 ---------- */
app.use('/api', (req, res) => res.status(404).json({ error: 'API route not found' }));

/* ---------- SPA fallback (Express 5 safe) ---------- */
app.use((req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
  console.log(`\n🚀 APS Taratand running → http://localhost:${PORT}`);
  console.log(`   Admin: admin / aps2025`);
  console.log(`   Teacher: teacher / teacher123\n`);
});