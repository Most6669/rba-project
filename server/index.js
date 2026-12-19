// Express auth backend (127.0.0.1:3000). Checks the password, loads the user's
// last 50 logins from SQLite, asks the Flask risk API for a score, stores the
// attempt and returns allow / challenge (one-time code) / block.
'use strict';
const path = require('path');
const crypto = require('crypto');
const fs = require('fs');
const express = require('express');
const helmet = require('helmet');
const bcrypt = require('bcrypt'); // native: hashing runs on the libuv thread pool, not the event loop
const { rateLimit } = require('express-rate-limit');
const { UAParser } = require('ua-parser-js');
const { DatabaseSync } = require('node:sqlite');

const PORT = +(process.env.PORT || 3000);
const HOST = process.env.HOST || '127.0.0.1';
const RISK_API = process.env.RISK_API || 'http://127.0.0.1:5000';
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'rba.db');
const ALLOW_TEST_PANEL = process.env.ALLOW_TEST_PANEL === '1';
const IP_MAX = +(process.env.RATE_LIMIT_IP_MAX || 60);        // requests / minute / IP
const ACCOUNT_FAIL_MAX = +(process.env.ACCOUNT_FAIL_MAX || 10); // wrong passwords / 15 min / account
const OTP_TTL_S = 300, OTP_MAX_TRIES = 3, HIST_K = 50;
const OTP_LOG = process.env.OTP_LOG || path.join(__dirname, 'otp.log');

const db = new DatabaseSync(DB_PATH);
db.exec(`
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS logins (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
  ts REAL NOT NULL, ip TEXT, country TEXT, asn TEXT, browser TEXT, os TEXT, device TEXT, rtt REAL,
  success INTEGER NOT NULL, risk REAL, decision TEXT, source TEXT DEFAULT 'live');
CREATE INDEX IF NOT EXISTS logins_user_ts ON logins(user_id, ts);
CREATE TABLE IF NOT EXISTS otps (id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, code_hash TEXT NOT NULL,
  expires REAL NOT NULL, tries INTEGER NOT NULL DEFAULT 0, used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires REAL NOT NULL);
`);
const q = {
  user: db.prepare('SELECT * FROM users WHERE email = ?'),
  hist: db.prepare(`SELECT ts, ip, country, asn, browser, os, device, rtt, success FROM
      (SELECT * FROM logins WHERE user_id = ? AND ts < ? ORDER BY ts DESC LIMIT ${HIST_K}) ORDER BY ts ASC`),
  addLogin: db.prepare(`INSERT INTO logins (user_id, ts, ip, country, asn, browser, os, device, rtt, success, risk, decision)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`),
  addOtp: db.prepare('INSERT INTO otps (id, user_id, code_hash, expires) VALUES (?,?,?,?)'),
  getOtp: db.prepare('SELECT * FROM otps WHERE id = ?'),
  tryOtp: db.prepare('UPDATE otps SET tries = tries + 1 WHERE id = ?'),
  useOtp: db.prepare('UPDATE otps SET used = 1 WHERE id = ?'),
  addSession: db.prepare('INSERT INTO sessions (token_hash, user_id, expires) VALUES (?,?,?)'),
};
const DUMMY_HASH = bcrypt.hashSync('dummy-password-for-timing', 10);
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const now = () => Date.now() / 1000;

// Per-account failure window (in memory; one instance only).
const fails = new Map();
function accountLocked(email) {
  const f = fails.get(email); if (!f) return false;
  if (now() - f.start > 900) { fails.delete(email); return false; }
  return f.n >= ACCOUNT_FAIL_MAX;
}
function recordFail(email) {
  const f = fails.get(email);
  if (!f || now() - f.start > 900) fails.set(email, { n: 1, start: now() }); else f.n++;
}

function contextFromRequest(req) {
  const ua = new UAParser(req.get('user-agent') || '').getResult();
  const ver = (v) => (v ? ' ' + v : '');
  const ctx = {
    ts: now(), ip: req.ip,
    country: 'unknown',          // production: GeoIP lookup (e.g. MaxMind GeoLite2) on req.ip
    asn: 'unknown',
    browser: ua.browser.name ? ua.browser.name + ver(ua.browser.version) : 'unknown',
    os: ua.os.name ? ua.os.name + ver(ua.os.version) : 'unknown',
    device: ua.device.type || 'desktop',
    rtt: null,
  };
  // Test panel: lets the form override the context so scenarios are reproducible.
  const t = req.body.test;
  if (ALLOW_TEST_PANEL && t && typeof t === 'object') {
    for (const k of ['ip', 'country', 'asn', 'browser', 'os', 'device'])
      if (typeof t[k] === 'string' && t[k].length && t[k].length < 100) ctx[k] = t[k];
    if (t.rtt !== undefined && t.rtt !== null && t.rtt !== '' && isFinite(+t.rtt)) ctx.rtt = +t.rtt;
    if (t.ts !== undefined && isFinite(+t.ts)) ctx.ts = +t.ts;
  }
  return ctx;
}

async function score(attempt, history) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 2000);
  try {
    const r = await fetch(RISK_API + '/score', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ attempt, history }), signal: ctl.signal,
    });
    if (!r.ok) throw new Error('risk api ' + r.status);
    return await r.json();
  } finally { clearTimeout(timer); }
}

function issueSession(res, userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  q.addSession.run(sha256(token), userId, now() + 3600);
  return token;
}

const app = express();
app.set('trust proxy', 'loopback'); // Nginx on the same host sets X-Forwarded-For
app.use(helmet());
app.use(express.json({ limit: '10kb' }));
app.use('/api/', rateLimit({ windowMs: 60_000, limit: IP_MAX, standardHeaders: 'draft-7', legacyHeaders: false }));

app.get('/api/health', (req, res) => res.json({ status: 'ok', testPanel: ALLOW_TEST_PANEL }));

app.post('/api/login', async (req, res) => {
  const { email, password } = req.body || {};
  if (typeof email !== 'string' || typeof password !== 'string' || email.length > 254 || password.length > 128) // pragma: allowlist secret
    return res.status(400).json({ error: 'email and password required' });
  if (accountLocked(email)) return res.status(429).json({ error: 'too many failed attempts, try later' });
  const user = q.user.get(email);
  const ok = (await bcrypt.compare(password, user ? user.pw_hash : DUMMY_HASH)) && !!user;
  const ctx = contextFromRequest(req);
  if (!ok) {
    recordFail(email);
    if (user) q.addLogin.run(user.id, ctx.ts, ctx.ip, ctx.country, ctx.asn, ctx.browser, ctx.os, ctx.device, ctx.rtt, 0, null, 'bad_password');
    return res.status(401).json({ error: 'invalid email or password' });
  }
  fails.delete(email);
  const history = q.hist.all(user.id, ctx.ts);
  let risk = null, decision, features = null, modelMs = null;
  try {
    const s = await score({ ...ctx, success: 1 }, history);
    risk = s.risk; decision = s.decision; features = s.features; modelMs = s.model_ms;
  } catch (e) {
    decision = 'challenge'; // fail closed to step-up, never to allow
    console.error('risk api unavailable:', e.message);
  }
  q.addLogin.run(user.id, ctx.ts, ctx.ip, ctx.country, ctx.asn, ctx.browser, ctx.os, ctx.device, ctx.rtt, 1, risk, decision);
  const base = { outcome: decision, risk, features, modelMs, context: ctx };
  if (decision === 'allow') return res.json({ ...base, token: issueSession(res, user.id) });
  if (decision === 'block') {
    console.warn(`BLOCKED login user=${user.id} ip=${ctx.ip} risk=${risk}`);
    return res.status(403).json(base);
  }
  const id = crypto.randomUUID();
  const code = String(crypto.randomInt(0, 1_000_000)).padStart(6, '0');
  q.addOtp.run(id, user.id, sha256(id + code), now() + OTP_TTL_S);
  // Prototype delivery channel: the code is written to a server-side log only.
  fs.appendFileSync(OTP_LOG, `${new Date().toISOString()} challenge=${id} user=${email} code=${code}\n`);
  return res.status(202).json({ ...base, challengeId: id, expiresIn: OTP_TTL_S });
});

app.post('/api/otp', (req, res) => {
  const { challengeId, code } = req.body || {};
  if (typeof challengeId !== 'string' || typeof code !== 'string') return res.status(400).json({ error: 'bad request' });
  const o = q.getOtp.get(challengeId);
  if (!o || o.used) return res.status(401).json({ error: 'invalid code' });
  if (now() > o.expires) { q.useOtp.run(challengeId); return res.status(401).json({ error: 'code expired' }); }
  if (o.tries >= OTP_MAX_TRIES) { q.useOtp.run(challengeId); return res.status(401).json({ error: 'too many attempts' }); }
  q.tryOtp.run(challengeId);
  const a = Buffer.from(sha256(challengeId + code)), b = Buffer.from(o.code_hash);
  if (!crypto.timingSafeEqual(a, b)) return res.status(401).json({ error: 'invalid code' });
  q.useOtp.run(challengeId);
  return res.json({ outcome: 'allow', token: issueSession(res, o.user_id) });
});

// Test-only hook used by the expiry test: age a challenge (needs ALLOW_TEST_PANEL=1).
if (ALLOW_TEST_PANEL) {
  app.post('/api/test/expire-otp', (req, res) => {
    db.prepare('UPDATE otps SET expires = ? WHERE id = ?').run(now() - 1, String(req.body.challengeId));
    res.json({ ok: true });
  });
}

const dist = path.join(__dirname, '..', 'web', 'dist');
if (fs.existsSync(dist)) app.use(express.static(dist));

app.listen(PORT, HOST, () => console.log(`auth backend on ${HOST}:${PORT} (test panel ${ALLOW_TEST_PANEL ? 'ON' : 'off'})`));
