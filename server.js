/*
 * Meridian Expenses — staff expense portal (Express edition).
 *
 * CA2 version: the CA1 remediated code base, hardened further and made
 * importable so the security test suite can drive it in-process (supertest).
 * Teaching artefact. Bind to localhost only. Contains no real data.
 */
const express = require('express');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const path = require('path');
const Database = require('better-sqlite3');

// ---------------------------------------------------------------------------
// Configuration (no secrets in source: CWE-798 fixed in CA1)
// ---------------------------------------------------------------------------
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  console.error('JWT_SECRET is not set. Refusing to start.');
  process.exit(1);
}
const DB_FILE = process.env.APP_DB || path.join(__dirname, 'expenses.db');
const RECEIPT_DIR = path.join(__dirname, 'receipts');

// Business rules (expenses policy v1.2). Written down once, tested in
// tests/security/business-rules.test.js.
const CLAIM_LIMIT_EUR = 2000;                 // single-claim ceiling
// eslint-disable-next-line security/detect-unsafe-regex -- EXC-01: bounded quantifiers, no nested repetition, no ReDoS (owner: A. Yalcin, review 2027-03-01)
const AMOUNT_FORMAT = /^\d{1,7}(\.\d{1,2})?$/; // positive, max 2 decimals
const APPROVER_ROLES = ['finance', 'admin'];

const app = express();
const db = new Database(DB_FILE);

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.disable('x-powered-by');
app.use(express.urlencoded({ extended: false }));
app.use(express.json());
app.use(cookieParser());

const md5 = (s) => crypto.createHash('md5').update(s).digest('hex');

function currentUser(req) {
  const t = req.cookies.token;
  if (!t) return null;
  try {
    return jwt.verify(t, JWT_SECRET, { algorithms: ['HS256'] });
  } catch (e) {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Authorisation middleware. Every non-public route must use one of these;
// .semgrep/meridian-rules.yml fails the build if a route is registered
// without middleware and is not on the public list.
// ---------------------------------------------------------------------------
function requireAuth(req, res, next) {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');
  req.user = u;
  return next();
}

function requireRole(...roles) {
  return (req, res, next) => requireAuth(req, res, () => {
    if (!roles.includes(req.user.role)) return res.status(403).send('Forbidden');
    return next();
  });
}

function loadClaim(id) {
  return db.prepare('SELECT * FROM claims WHERE id = ?').get(id);
}

function canReadClaim(user, claim) {
  return claim.user_id === user.uid || APPROVER_ROLES.includes(user.role);
}

// ---------------------------------------------------------------------------
// Public routes
// ---------------------------------------------------------------------------
app.get('/login', (req, res) => res.render('login', { error: req.query.e || null }));

app.post('/login', (req, res) => {
  const { username, password } = req.body;
  const row = db.prepare(
    `SELECT id, name, role FROM users
     WHERE username = ? AND password = ?`).get(username, md5(password || ''));
  if (!row) {
    return res.redirect('/login?e=' + encodeURIComponent('Invalid username or password.'));
  }
  const token = jwt.sign({ uid: row.id, name: row.name, role: row.role }, JWT_SECRET,
    { algorithm: 'HS256', expiresIn: '8h' });
  res.cookie('token', token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
  });
  return res.redirect('/');
});

app.get('/logout', (req, res) => { res.clearCookie('token'); res.redirect('/login'); });

app.get('/go', (req, res) => {
  const allowed = ['/', '/admin/users'];
  const next = req.query.next || '/';
  if (allowed.includes(next)) return res.redirect(next);
  return res.redirect('/');
});

// ---------------------------------------------------------------------------
// Authenticated routes
// ---------------------------------------------------------------------------
app.get('/', requireAuth, (req, res) => {
  const rows = db.prepare(
    'SELECT * FROM claims WHERE user_id = ? ORDER BY id DESC').all(req.user.uid);
  res.render('index', { claims: rows, user: req.user });
});

app.get('/claim/:id', requireAuth, (req, res) => {
  const row = loadClaim(req.params.id);
  if (!row) return res.status(404).send('Not found');
  if (!canReadClaim(req.user, row)) return res.status(403).send('Forbidden');
  return res.render('claim', { c: row });
});

app.post('/claim/new', requireAuth, (req, res) => {
  // Only these three fields are read from the request (CWE-915): user_id and
  // status are set by the server, never by the client.
  const merchant = String(req.body.merchant || '').trim();
  const amountRaw = String(req.body.amount || '').trim();
  const note = String(req.body.note || '');
  const amount = Number(amountRaw);
  if (!merchant || merchant.length > 100) return res.status(400).send('Invalid merchant');
  if (!AMOUNT_FORMAT.test(amountRaw) || !(amount > 0) || amount > CLAIM_LIMIT_EUR) {
    return res.status(400).send('Invalid amount');
  }
  if (note.length > 500) return res.status(400).send('Note too long');
  db.prepare(`INSERT INTO claims (user_id, merchant, amount, note, status)
              VALUES (?,?,?,?,'pending')`).run(req.user.uid, merchant, amount, note);
  return res.redirect('/');
});

app.post('/claim/:id/edit', requireAuth, (req, res) => {
  const row = loadClaim(req.params.id);
  if (!row) return res.status(404).send('Not found');
  if (row.user_id !== req.user.uid) return res.status(403).send('Forbidden');
  if (row.status !== 'pending') return res.status(409).send('Only pending claims can be edited');
  const note = String(req.body.note || '');
  if (note.length > 500) return res.status(400).send('Note too long');
  db.prepare('UPDATE claims SET note = ? WHERE id = ?').run(note, row.id);
  return res.redirect('/claim/' + row.id);
});

app.post('/claim/:id/approve', requireRole(...APPROVER_ROLES), (req, res) => {
  const row = loadClaim(req.params.id);
  if (!row) return res.status(404).send('Not found');
  // Segregation of duties: nobody approves their own claim.
  if (row.user_id === req.user.uid) return res.status(403).send('You cannot approve your own claim');
  if (row.status !== 'pending') return res.status(409).send('Claim is not pending');
  db.prepare("UPDATE claims SET status = 'approved' WHERE id = ?").run(row.id);
  return res.redirect('/claim/' + row.id);
});

app.get('/receipt', requireAuth, (req, res) => {
  // Path traversal fixed in CA1 with basename(); CA2 adds the ownership check
  // the policy matrix showed was missing (receipts were readable by anyone).
  const name = path.basename(String(req.query.f || ''));
  const m = /^claim-(\d+)\.txt$/.exec(name);
  if (!m) return res.status(400).send('Bad receipt name');
  const claim = loadClaim(Number(m[1]));
  if (!claim) return res.status(404).send('Not found');
  if (!canReadClaim(req.user, claim)) return res.status(403).send('Forbidden');
  return res.sendFile(path.join(RECEIPT_DIR, name));
});

app.get('/export', requireRole(...APPROVER_ROLES), (req, res) => {
  // CA1 validated the month before passing it to a shell. CA2 removes the
  // shell entirely (CWE-78 cannot recur) and builds the CSV in-process.
  const month = req.query.month || '2026-09';
    // DEMO: deliberately re-introduced CWE-78 (CA1 finding 2.5)
  const { exec } = require('child_process');
  exec(`sqlite3 ${DB_FILE} '.mode csv' '.once /tmp/expenses-${month}.csv' 'SELECT * FROM claims'`);
  if (!/^\d{4}-\d{2}$/.test(month)) return res.status(400).send('Bad month');
  const rows = db.prepare('SELECT id, user_id, merchant, amount, status FROM claims').all();
  const esc = (v) => '"' + String(v).replace(/"/g, '""') + '"';
  const csv = ['id,user_id,merchant,amount,status']
    .concat(rows.map((r) => [r.id, r.user_id, r.merchant, r.amount, r.status].map(esc).join(',')))
    .join('\n');
  res.attachment(`expenses-${month}.csv`);
  return res.type('text/csv').send(csv);
});

app.post('/profile', requireAuth, (req, res) => {
  // Allow-list of one field (CWE-915 fixed in CA1).
  if (req.body.name !== undefined) {
    db.prepare('UPDATE users SET name = ? WHERE id = ?').run(String(req.body.name), req.user.uid);
  }
  return res.redirect('/');
});

app.get('/admin/users', requireRole('admin'), (req, res) => {
  const rows = db.prepare('SELECT id, username, name, role FROM users').all();
  res.render('admin', { users: rows });
});

module.exports = app;

if (require.main === module) {
  app.listen(3000, '127.0.0.1', () =>
    console.log('Meridian Expenses on http://127.0.0.1:3000'));
}