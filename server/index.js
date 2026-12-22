// Express auth backend (127.0.0.1:3000). Checks the password, loads the user's
// last 50 logins (SQLite or DynamoDB, see store.js), asks the Flask risk API for a score, stores the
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
const openStore = require('./store');

const PORT = +(process.env.PORT || 3000);
const HOST = process.env.HOST || '127.0.0.1';
const RISK_API = process.env.RISK_API || 'http://127.0.0.1:5000';
let ALLOW_TEST_PANEL = process.env.ALLOW_TEST_PANEL === '1';
const IP_MAX = +(process.env.RATE_LIMIT_IP_MAX || 60);        // requests / minute / IP
const ACCOUNT_FAIL_MAX = +(process.env.ACCOUNT_FAIL_MAX || 10); // wrong passwords / 15 min / account
const OTP_TTL_S = 300, OTP_MAX_TRIES = 3, HIST_K = 50;
const OTP_LOG = process.env.OTP_LOG || path.join(__dirname, 'otp.log');

const store = openStore(process.env, path.join(__dirname, 'rba.db'));

// Behind CloudFront and a load balancer, settings can change without a restart: every
// server reads them from SSM Parameter Store every 30 s (RBA_PARAM_PREFIX=/rba/).
//   <prefix>rate-limit-ip  requests per minute per IP     <prefix>test-panel  1 = on, 0 = off
let ipMax = IP_MAX;
if (process.env.RBA_PARAM_PREFIX) {
  const { SSMClient, GetParametersCommand } = require('@aws-sdk/client-ssm');
  const ssm = new SSMClient({ region: process.env.AWS_REGION });
  const p = process.env.RBA_PARAM_PREFIX;
  const refresh = () => ssm.send(new GetParametersCommand({ Names: [p + 'rate-limit-ip', p + 'test-panel'] }))
    .then((r) => {
      for (const x of r.Parameters) {
        if (x.Name.endsWith('rate-limit-ip') && +x.Value > 0) ipMax = +x.Value;
        if (x.Name.endsWith('test-panel')) ALLOW_TEST_PANEL = x.Value === '1';
      }
    })
    .catch((e) => console.error('settings from Parameter Store:', e.message));
  refresh(); setInterval(refresh, 30_000).unref();
}

const DUMMY_HASH = bcrypt.hashSync('dummy-password-for-timing', 10);
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const now = () => Date.now() / 1000;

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

async function issueSession(userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  await store.addSession(sha256(token), userId, now() + 3600);
  return token;
}

// Express 4 does not pass errors from async handlers on by itself.
const wrap = (fn) => (req, res, next) => fn(req, res).catch(next);

const app = express();
// Proxies in front of Express that add X-Forwarded-For: Nginx (1), or CloudFront + load balancer + Nginx (3).
app.set('trust proxy', process.env.TRUST_PROXY_HOPS ? +process.env.TRUST_PROXY_HOPS : 'loopback');
// Over plain HTTP (load balancer without CloudFront) the browser must not be told to switch
// every request to HTTPS, or the page loads blank. PLAIN_HTTP=1 turns those two headers off.
const PLAIN_HTTP = process.env.PLAIN_HTTP === '1';
app.use(helmet(PLAIN_HTTP ? {
  strictTransportSecurity: false,
  contentSecurityPolicy: { directives: { upgradeInsecureRequests: null } },
} : {}));
app.use(express.json({ limit: '10kb' }));
app.use('/api/', rateLimit({ windowMs: 60_000, limit: () => ipMax, standardHeaders: 'draft-7', legacyHeaders: false }));

app.get('/api/health', (req, res) => res.json({ status: 'ok', testPanel: ALLOW_TEST_PANEL }));

app.post('/api/login', wrap(async (req, res) => {
  const { email, password } = req.body || {};
  if (typeof email !== 'string' || typeof password !== 'string' || email.length > 254 || password.length > 128) // pragma: allowlist secret
    return res.status(400).json({ error: 'email and password required' });
  if ((await store.failCount(email, now())) >= ACCOUNT_FAIL_MAX) return res.status(429).json({ error: 'too many failed attempts, try later' });
  const user = await store.user(email);
  const ok = (await bcrypt.compare(password, user ? user.pw_hash : DUMMY_HASH)) && !!user;
  const ctx = contextFromRequest(req);
  if (!ok) {
    await store.recordFail(email, now());
    if (user) await store.addLogin(user.id, ctx, 0, null, 'bad_password');
    console.log(JSON.stringify({ event: 'login', decision: 'bad_password' }));
    return res.status(401).json({ error: 'invalid email or password' });
  }
  await store.clearFails(email);
  const history = await store.history(user.id, ctx.ts);
  let risk = null, decision, features = null, modelMs = null;
  try {
    const s = await score({ ...ctx, success: 1 }, history);
    risk = s.risk; decision = s.decision; features = s.features; modelMs = s.model_ms;
  } catch (e) {
    decision = 'challenge'; // fail closed to step-up, never to allow
    console.error('risk api unavailable:', e.message);
  }
  await store.addLogin(user.id, ctx, 1, risk, decision);
  // One JSON line per scored login: CloudWatch Logs turns these into allow/challenge/block metrics.
  console.log(JSON.stringify({ event: 'login', decision, risk, modelMs }));
  const base = { outcome: decision, risk, features, modelMs, context: ctx };
  if (decision === 'allow') return res.json({ ...base, token: await issueSession(user.id) });
  if (decision === 'block') {
    console.warn(`BLOCKED login user=${user.id} ip=${ctx.ip} risk=${risk}`);
    return res.status(403).json(base);
  }
  const id = crypto.randomUUID();
  const code = String(crypto.randomInt(0, 1_000_000)).padStart(6, '0');
  await store.addOtp(id, user.id, sha256(id + code), now() + OTP_TTL_S);
  // Prototype delivery channel: the code is written to a server-side log only.
  fs.appendFileSync(OTP_LOG, `${new Date().toISOString()} challenge=${id} user=${email} code=${code}\n`);
  return res.status(202).json({ ...base, challengeId: id, expiresIn: OTP_TTL_S });
}));

app.post('/api/otp', wrap(async (req, res) => {
  const { challengeId, code } = req.body || {};
  if (typeof challengeId !== 'string' || typeof code !== 'string') return res.status(400).json({ error: 'bad request' });
  const o = await store.getOtp(challengeId);
  if (!o || o.used) return res.status(401).json({ error: 'invalid code' });
  if (now() > o.expires) { await store.useOtp(challengeId); return res.status(401).json({ error: 'code expired' }); }
  if (o.tries >= OTP_MAX_TRIES) { await store.useOtp(challengeId); return res.status(401).json({ error: 'too many attempts' }); }
  await store.tryOtp(challengeId);
  const a = Buffer.from(sha256(challengeId + code)), b = Buffer.from(o.code_hash);
  if (!crypto.timingSafeEqual(a, b)) return res.status(401).json({ error: 'invalid code' });
  await store.useOtp(challengeId);
  return res.json({ outcome: 'allow', token: await issueSession(o.user_id) });
}));

// Demo accounts (test panel only). Each user is listed under the outcome the model gave it
// when the demo data was loaded. The page asks this endpoint which users would still get
// that outcome right now: the real model scores the user's current history (nothing is
// stored), so a user whose history has learned the demo context shows as used.
const SUSPICIOUS = { country: 'RO', asn: '62350', browser: 'Chrome 79.0.3945.192.218', os: 'Mac OS X 10.14.6', device: 'desktop' };
const DEMO = [
  { kind: 'allow', title: 'Usually allowed', note: 'test panel off: your real browser', panel: null,
    users: ['user010', 'user011', 'user013', 'user005', 'user009'] },
  { kind: 'challenge', title: 'Usually asked for a one-time code', note: 'test panel on: suspicious context', panel: SUSPICIOUS,
    users: ['user003', 'user006', 'user012', 'user023', 'user055'] },
  { kind: 'block', title: 'Usually blocked', note: 'test panel on: same suspicious context', panel: SUSPICIOUS,
    users: ['user085', 'user096', 'user037', 'user040', 'user074'] },
];
app.get('/api/demo-users', wrap(async (req, res) => {
  if (!ALLOW_TEST_PANEL) return res.status(404).end();
  const real = contextFromRequest({ get: (h) => req.get(h), ip: req.ip, body: {} });
  const groups = await Promise.all(DEMO.map(async (g) => ({
    ...g,
    users: await Promise.all(g.users.map(async (name) => {
      const email = `${name}@example.com`;
      const user = await store.user(email);
      if (!user) return { name, email, outcome: 'missing', ready: false };
      const ctx = { ...real, ...(g.panel || {}), ts: now() };
      try {
        const s = await score({ ...ctx, success: 1 }, await store.history(user.id, ctx.ts));
        return { name, email, outcome: s.decision, ready: s.decision === g.kind };
      } catch (e) { return { name, email, outcome: 'unknown', ready: true }; }
    })),
  })));
  res.json({ groups });
}));

// Test-only hook used by the expiry test: age a challenge (needs ALLOW_TEST_PANEL=1).
app.post('/api/test/expire-otp', wrap(async (req, res) => {
    if (!ALLOW_TEST_PANEL) return res.status(404).end();
    await store.expireOtp(String(req.body.challengeId), now() - 1);
    res.json({ ok: true });
}));

const dist = path.join(__dirname, '..', 'web', 'dist');
if (fs.existsSync(dist)) app.use(express.static(dist));

app.use((err, req, res, next) => { console.error('request failed:', err.message); res.status(500).json({ error: 'server error' }); });

app.listen(PORT, HOST, () => console.log(`auth backend on ${HOST}:${PORT} (test panel ${ALLOW_TEST_PANEL ? 'ON' : 'off'})`));
