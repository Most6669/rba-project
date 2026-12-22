// Storage for the auth backend. SQLite (one server, the default) or DynamoDB (several
// servers behind a load balancer: STORE=dynamodb, TABLE=<name>). Same async interface.
'use strict';
const HIST_K = 50;

function sqliteStore(dbPath) {
  const { DatabaseSync } = require('node:sqlite');
  const db = new DatabaseSync(dbPath);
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
    expireOtp: db.prepare('UPDATE otps SET expires = ? WHERE id = ?'),
    addSession: db.prepare('INSERT INTO sessions (token_hash, user_id, expires) VALUES (?,?,?)'),
  };
  const fails = new Map(); // one server only, so memory is enough
  return {
    async user(email) { return q.user.get(email) || null; },
    async history(userId, ts) { return q.hist.all(userId, ts); },
    async addLogin(userId, c, success, risk, decision) {
      q.addLogin.run(userId, c.ts, c.ip, c.country, c.asn, c.browser, c.os, c.device, c.rtt, success, risk, decision);
    },
    async addOtp(id, userId, codeHash, expires) { q.addOtp.run(id, userId, codeHash, expires); },
    async getOtp(id) { return q.getOtp.get(id) || null; },
    async tryOtp(id) { q.tryOtp.run(id); },
    async useOtp(id) { q.useOtp.run(id); },
    async expireOtp(id, t) { q.expireOtp.run(t, id); },
    async addSession(hash, userId, expires) { q.addSession.run(hash, userId, expires); },
    async failCount(email, now) {
      const f = fails.get(email);
      if (!f || now - f.start > 900) { fails.delete(email); return 0; }
      return f.n;
    },
    async recordFail(email, now) {
      const f = fails.get(email);
      if (!f || now - f.start > 900) fails.set(email, { n: 1, start: now }); else f.n++;
    },
    async clearFails(email) { fails.delete(email); },
  };
}

// One DynamoDB table, keys pk/sk, expiry attribute "ttl":
//   USER#<email>  PROFILE           pw_hash
//   USER#<email>  LOGIN#<ts>        one login attempt (ts with fixed width, so it sorts)
//   OTP#<id>      OTP               code_hash, expires, tries, used
//   SESSION#<h>   SESSION           user, expires
//   FAIL#<email>  FAIL              n, start (shared lockout window for all servers)
function dynamoStore(table, region) {
  const { DynamoDBClient } = require('@aws-sdk/client-dynamodb');
  const D = require('@aws-sdk/lib-dynamodb');
  const ddb = D.DynamoDBDocumentClient.from(new DynamoDBClient({ region }), { marshallOptions: { removeUndefinedValues: true } });
  const tsKey = (ts) => 'LOGIN#' + ts.toFixed(3).padStart(16, '0');
  const get = async (pk, sk) => (await ddb.send(new D.GetCommand({ TableName: table, Key: { pk, sk } }))).Item || null;
  const day = 86400;
  return {
    async user(email) {
      const u = await get('USER#' + email, 'PROFILE');
      return u ? { id: email, email, pw_hash: u.pw_hash } : null;
    },
    async history(userId, ts) {
      const r = await ddb.send(new D.QueryCommand({
        TableName: table, KeyConditionExpression: 'pk = :p AND sk BETWEEN :a AND :b',
        ExpressionAttributeValues: { ':p': 'USER#' + userId, ':a': 'LOGIN#', ':b': tsKey(ts - 0.0005) },
        ScanIndexForward: false, Limit: HIST_K,
      }));
      return r.Items.reverse().map(({ ts, ip, country, asn, browser, os, device, rtt, success }) =>
        ({ ts, ip, country, asn, browser, os, device, rtt: rtt ?? null, success }));
    },
    async addLogin(userId, c, success, risk, decision) {
      await ddb.send(new D.PutCommand({ TableName: table, Item: {
        pk: 'USER#' + userId, sk: tsKey(c.ts), ts: c.ts, ip: c.ip, country: c.country, asn: c.asn, browser: c.browser,
        os: c.os, device: c.device, rtt: c.rtt ?? undefined, success, risk: risk ?? undefined, decision, source: 'live' } }));
    },
    async addOtp(id, userId, codeHash, expires) {
      await ddb.send(new D.PutCommand({ TableName: table, Item: {
        pk: 'OTP#' + id, sk: 'OTP', user: userId, code_hash: codeHash, expires, tries: 0, used: 0, ttl: Math.ceil(expires + day) } }));
    },
    async getOtp(id) {
      const o = await get('OTP#' + id, 'OTP');
      return o ? { id, user_id: o.user, code_hash: o.code_hash, expires: o.expires, tries: o.tries, used: o.used } : null;
    },
    async tryOtp(id) {
      await ddb.send(new D.UpdateCommand({ TableName: table, Key: { pk: 'OTP#' + id, sk: 'OTP' },
        UpdateExpression: 'ADD tries :one', ExpressionAttributeValues: { ':one': 1 } }));
    },
    async useOtp(id) {
      await ddb.send(new D.UpdateCommand({ TableName: table, Key: { pk: 'OTP#' + id, sk: 'OTP' },
        UpdateExpression: 'SET used = :one', ExpressionAttributeValues: { ':one': 1 } }));
    },
    async expireOtp(id, t) {
      await ddb.send(new D.UpdateCommand({ TableName: table, Key: { pk: 'OTP#' + id, sk: 'OTP' },
        UpdateExpression: 'SET expires = :t', ExpressionAttributeValues: { ':t': t } }));
    },
    async addSession(hash, userId, expires) {
      await ddb.send(new D.PutCommand({ TableName: table, Item: {
        pk: 'SESSION#' + hash, sk: 'SESSION', user: userId, expires, ttl: Math.ceil(expires) } }));
    },
    async failCount(email, now) {
      const f = await get('FAIL#' + email, 'FAIL');
      return f && now - f.start <= 900 ? f.n : 0;
    },
    async recordFail(email, now) {
      try { // same 15-minute window as before, shared by all servers
        await ddb.send(new D.UpdateCommand({ TableName: table, Key: { pk: 'FAIL#' + email, sk: 'FAIL' },
          UpdateExpression: 'ADD n :one', ConditionExpression: 'attribute_exists(pk) AND #s >= :old',
          ExpressionAttributeNames: { '#s': 'start' }, ExpressionAttributeValues: { ':one': 1, ':old': now - 900 } }));
      } catch (e) {
        if (e.name !== 'ConditionalCheckFailedException') throw e;
        await ddb.send(new D.PutCommand({ TableName: table, Item: {
          pk: 'FAIL#' + email, sk: 'FAIL', n: 1, start: now, ttl: Math.ceil(now + 900 + day) } }));
      }
    },
    async clearFails(email) {
      await ddb.send(new D.DeleteCommand({ TableName: table, Key: { pk: 'FAIL#' + email, sk: 'FAIL' } }));
    },
  };
}

module.exports = function open(env, defaultDb) {
  if (env.STORE === 'dynamodb') return dynamoStore(env.TABLE, env.AWS_REGION);
  return sqliteStore(env.DB_PATH || defaultDb);
};
