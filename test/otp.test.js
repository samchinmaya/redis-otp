'use strict';

const { test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const Redis = require('ioredis');
const crypto = require('node:crypto');
const { createOtpService, verifyOtpToken, CHARSETS } = require('../dist/index.js');

const REDIS_URL = process.env.REDIS_URL || 'redis://127.0.0.1:6379/15';
const SECRET = 'test-secret-that-is-at-least-32-chars-long';
let redis;

const svc = (o = {}) =>
  createOtpService({ redis, ...(o.privateKey ? {} : { secret: SECRET }), keyPrefix: 'otptest', resendCooldownSeconds: 0, ...o });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

before(() => { redis = new Redis(REDIS_URL); });
after(() => redis.quit());
beforeEach(async () => {
  const ks = await redis.keys('otptest:*');
  if (ks.length) await redis.del(...ks);
});

test('issues a 6-digit code and stores only a hash with a TTL', async () => {
  const otp = svc();
  const r = await otp.issue('login:alice');
  assert.equal(r.ok, true);
  assert.match(r.code, /^\d{6}$/);

  const stored = await redis.get('otptest:{login:alice}');
  assert.notEqual(stored, r.code);
  assert.match(stored, /^[0-9a-f]{64}$/);
  const ttl = await redis.ttl('otptest:{login:alice}');
  assert.ok(ttl > 290 && ttl <= 300, `ttl was ${ttl}`);
});

test('correct code verifies once, then is gone (single use)', async () => {
  const otp = svc();
  const { code } = await otp.issue('u1');
  assert.deepEqual(await otp.verify('u1', code), { ok: true });
  assert.deepEqual(await otp.verify('u1', code), { ok: false, reason: 'EXPIRED' });
  assert.equal(await redis.exists('otptest:{u1}', 'otptest:{u1}:attempts'), 0);
});

test('wrong code reports attempts left', async () => {
  const otp = svc({ maxAttempts: 3 });
  const { code } = await otp.issue('u2');
  const wrong = code === '000000' ? '111111' : '000000';
  assert.deepEqual(await otp.verify('u2', wrong), { ok: false, reason: 'INVALID', attemptsUsed: 1, attemptsLeft: 2, maxAttempts: 3 });
  assert.deepEqual(await otp.verify('u2', wrong), { ok: false, reason: 'INVALID', attemptsUsed: 2, attemptsLeft: 1, maxAttempts: 3 });
  assert.deepEqual(await otp.verify('u2', code), { ok: true });
});

const wrongFor = (code) => (code === '000000' ? '111111' : '000000');

test('using up all attempts locks the user: right code, verify and new OTP all refused', async () => {
  const otp = svc({ maxAttempts: 2, lockoutSeconds: 900 });
  const { code } = await otp.issue('u3');
  assert.deepEqual(await otp.verify('u3', wrongFor(code)), { ok: false, reason: 'INVALID', attemptsUsed: 1, attemptsLeft: 1, maxAttempts: 2 });
  assert.deepEqual(await otp.verify('u3', wrongFor(code)), { ok: false, reason: 'LOCKED', retryAfter: 900 });

  // the correct code no longer works
  const v = await otp.verify('u3', code);
  assert.equal(v.reason, 'LOCKED');
  assert.ok(v.retryAfter > 890 && v.retryAfter <= 900);

  // can't dodge the lock by asking for a new code
  const i = await otp.issue('u3');
  assert.equal(i.ok, false);
  assert.equal(i.reason, 'LOCKED');

  assert.equal(await redis.exists('otptest:{u3}'), 0, 'OTP is destroyed');
  assert.ok((await otp.lockedFor('u3')) > 890);
});

test('lockout expires on its own, then the user can get a new code', async () => {
  const otp = svc({ maxAttempts: 1, lockoutSeconds: 1 });
  const { code } = await otp.issue('u3b');
  assert.equal((await otp.verify('u3b', wrongFor(code))).reason, 'LOCKED');
  await sleep(1200);
  assert.equal(await otp.lockedFor('u3b'), 0);
  const again = await otp.issue('u3b');
  assert.equal(again.ok, true);
  assert.deepEqual(await otp.verify('u3b', again.code), { ok: true });
});

test('unlock lifts the lockout early', async () => {
  const otp = svc({ maxAttempts: 1 });
  const { code } = await otp.issue('u3c');
  await otp.verify('u3c', wrongFor(code));
  assert.equal((await otp.issue('u3c')).reason, 'LOCKED');
  await otp.unlock('u3c');
  assert.equal((await otp.issue('u3c')).ok, true);
});

test('parallel wrong guesses cannot exceed the attempt limit', async () => {
  const otp = svc({ maxAttempts: 3 });
  const { code } = await otp.issue('u3d');
  const rs = await Promise.all(Array.from({ length: 20 }, () => otp.verify('u3d', wrongFor(code))));
  assert.equal(rs.filter((r) => r.reason === 'INVALID').length, 2);
  assert.equal(rs.filter((r) => r.reason === 'LOCKED').length, 18);
  assert.equal((await otp.verify('u3d', code)).reason, 'LOCKED');
});

test('lockoutSeconds: 0 only destroys the OTP, a new one can be requested', async () => {
  const otp = svc({ maxAttempts: 1, lockoutSeconds: 0 });
  const { code } = await otp.issue('u3e');
  assert.deepEqual(await otp.verify('u3e', wrongFor(code)), { ok: false, reason: 'LOCKED', retryAfter: 0 });
  assert.equal((await otp.verify('u3e', code)).reason, 'EXPIRED');
  assert.equal((await otp.issue('u3e')).ok, true);
});

test('attempt counter expires together with the OTP', async () => {
  const otp = svc({ ttlSeconds: 100 });
  const { code } = await otp.issue('u4');
  await otp.verify('u4', code === '000000' ? '111111' : '000000');
  const pttl = await redis.pttl('otptest:{u4}:attempts');
  assert.ok(pttl > 0 && pttl <= 100_000, `pttl was ${pttl}`);
});

test('OTP auto-expires in Redis after its TTL (no cleanup needed)', async () => {
  const otp = svc({ ttlSeconds: 1 });
  const { code } = await otp.issue('u5');
  await sleep(1200);
  assert.equal(await redis.exists('otptest:{u5}'), 0);
  assert.deepEqual(await otp.verify('u5', code), { ok: false, reason: 'EXPIRED' });
});

test('resend cooldown blocks a second issue', async () => {
  const otp = svc({ resendCooldownSeconds: 60 });
  assert.equal((await otp.issue('u6')).ok, true);
  const r = await otp.issue('u6');
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'COOLDOWN');
  assert.ok(r.retryAfter > 0 && r.retryAfter <= 60);
});

test('re-issuing replaces the old code and resets attempts', async () => {
  const otp = svc({ maxAttempts: 2 });
  const first = await otp.issue('u7');
  const wrong = first.code === '000000' ? '111111' : '000000';
  await otp.verify('u7', wrong);
  const second = await otp.issue('u7');
  if (first.code !== second.code) {
    assert.equal((await otp.verify('u7', first.code)).reason, 'INVALID');
  }
  assert.deepEqual(await otp.verify('u7', second.code), { ok: true });
});

test('a code for one id does not work for another', async () => {
  const otp = svc();
  const { code } = await otp.issue('alice');
  await otp.issue('bob');
  // Force bob's hash to alice's: still must fail because hash is bound to the id.
  await redis.set('otptest:{bob}', await redis.get('otptest:{alice}'), 'EX', 60);
  assert.equal((await otp.verify('bob', code)).ok, false);
});

test('malformed input is rejected without using an attempt', async () => {
  const otp = svc();
  await otp.issue('u8');
  for (const bad of ['12345', '1234567', 'abcdef', 123456, null]) {
    assert.deepEqual(await otp.verify('u8', bad), { ok: false, reason: 'MALFORMED' });
  }
  assert.equal(await redis.exists('otptest:{u8}:attempts'), 0);
});

test('concurrent correct verifies: exactly one succeeds', async () => {
  const otp = svc();
  const { code } = await otp.issue('u9');
  const results = await Promise.all(Array.from({ length: 4 }, () => otp.verify('u9', code)));
  assert.equal(results.filter((r) => r.ok).length, 1);
});

test('revoke deletes the OTP', async () => {
  const otp = svc();
  const { code } = await otp.issue('u10');
  await otp.revoke('u10');
  assert.equal((await otp.verify('u10', code)).reason, 'EXPIRED');
});

test('rejects a weak secret', () => {
  assert.throws(() => createOtpService({ redis, secret: 'short' }), /secret/);
});

// ---- length, charset, attempts status ----

test('length option sets the number of characters', async () => {
  for (const length of [4, 8, 12]) {
    const { code } = await svc({ length }).issue(`len${length}`);
    assert.match(code, new RegExp(`^\\d{${length}}$`));
  }
  assert.throws(() => svc({ length: 3 }), /length/);
  assert.throws(() => svc({ length: 33 }), /length/);
});

test('digits still works as an alias for length', async () => {
  const { code } = await svc({ digits: 8 }).issue('dig8');
  assert.match(code, /^\d{8}$/);
});

test('alphanumeric charset, accepts lowercase input', async () => {
  const otp = svc({ charset: 'alphanumeric', length: 8 });
  const { code } = await otp.issue('an1');
  assert.equal(code.length, 8);
  for (const ch of code) assert.ok(CHARSETS.alphanumeric.includes(ch));
  assert.deepEqual(await otp.verify('an1', code.toLowerCase()), { ok: true });
});

test('custom charset is exact (case-sensitive) and rejects other characters as MALFORMED', async () => {
  const otp = svc({ charset: 'ab', length: 16 });
  const { code } = await otp.issue('cs1');
  assert.match(code, /^[ab]{16}$/);
  assert.equal((await otp.verify('cs1', 'c'.repeat(16))).reason, 'MALFORMED');
  assert.equal((await otp.verify('cs1', code.toUpperCase())).reason, 'MALFORMED');
  assert.deepEqual(await otp.verify('cs1', code), { ok: true });
  assert.throws(() => svc({ charset: 'aa' }), /charset/);
});

test('status reports attempts used and left, expiry, lockout and cooldown', async () => {
  const otp = svc({ maxAttempts: 3, resendCooldownSeconds: 60 });
  const empty = await otp.status('st1');
  assert.deepEqual(empty, { active: false, expiresIn: 0, attemptsUsed: 0, attemptsLeft: 3, maxAttempts: 3, lockedFor: 0, cooldown: 0 });

  const { code } = await otp.issue('st1');
  await otp.verify('st1', wrongFor(code));
  const s = await otp.status('st1');
  assert.equal(s.active, true);
  assert.equal(s.attemptsUsed, 1);
  assert.equal(s.attemptsLeft, 2);
  assert.ok(s.expiresIn > 290);
  assert.ok(s.cooldown > 50);

  await otp.verify('st1', wrongFor(code));
  await otp.verify('st1', wrongFor(code));
  const locked = await otp.status('st1');
  assert.equal(locked.active, false);
  assert.ok(locked.lockedFor > 890);
});

// ---- private key signing ----

const ed = crypto.generateKeyPairSync('ed25519');
const edPem = ed.privateKey.export({ type: 'pkcs8', format: 'pem' });
const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });

test('privateKey (Ed25519): verify returns a signed token that checks out', async () => {
  const otp = svc({ privateKey: edPem });
  const { code } = await otp.issue('sig1');
  const v = await otp.verify('sig1', code);
  assert.equal(v.ok, true);
  assert.equal(typeof v.token, 'string');

  const t = otp.verifyToken(v.token, { subject: 'sig1' });
  assert.equal(t.ok, true);
  assert.equal(t.payload.sub, 'sig1');
  assert.ok(t.payload.exp - t.payload.iat === 600);
  assert.equal(otp.verifyToken(v.token, { subject: 'someone-else' }).reason, 'WRONG_SUBJECT');
});

test('only the private key is configured; the public key is derived and can verify elsewhere', async () => {
  const otp = svc({ privateKey: edPem });
  assert.match(otp.publicKey, /BEGIN PUBLIC KEY/);
  assert.equal(otp.publicKey, ed.publicKey.export({ type: 'spki', format: 'pem' }));
  const { code } = await otp.issue('sig2');
  const { token } = await otp.verify('sig2', code);
  assert.equal(verifyOtpToken(token, otp.publicKey).ok, true); // another service with just the public key
});

test('tampered or foreign tokens are rejected', async () => {
  const otp = svc({ privateKey: edPem });
  const { code } = await otp.issue('sig3');
  const { token } = await otp.verify('sig3', code);
  const [h, p, s] = token.split('.');
  const forged = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(p, 'base64url')), sub: 'admin' })).toString('base64url');
  assert.equal(otp.verifyToken(`${h}.${forged}.${s}`).reason, 'BAD_SIGNATURE');
  assert.equal(otp.verifyToken('nope').reason, 'MALFORMED');

  const other = crypto.generateKeyPairSync('ed25519').publicKey;
  assert.equal(verifyOtpToken(token, other).reason, 'BAD_SIGNATURE');
  // alg confusion: an RS256 header is refused for an Ed25519 key
  const rsHeader = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
  assert.equal(otp.verifyToken(`${rsHeader}.${p}.${s}`).reason, 'BAD_SIGNATURE');
});

test('tokens expire', async () => {
  const otp = svc({ privateKey: edPem, tokenTtlSeconds: 1 });
  const { code } = await otp.issue('sig4');
  const { token } = await otp.verify('sig4', code);
  await sleep(1100);
  assert.equal(otp.verifyToken(token).reason, 'EXPIRED');
});

test('privateKey mode stores a signature digest, wrong codes and lockout still work', async () => {
  const otp = svc({ privateKey: ed.privateKey, maxAttempts: 2 });
  const { code } = await otp.issue('sig5');
  assert.match(await redis.get('otptest:{sig5}'), /^[0-9a-f]{64}$/);
  assert.equal((await otp.verify('sig5', wrongFor(code))).reason, 'INVALID');
  assert.equal((await otp.verify('sig5', wrongFor(code))).reason, 'LOCKED');
});

test('RSA private key works (RS256)', async () => {
  const otp = svc({ privateKey: rsa.privateKey.export({ type: 'pkcs8', format: 'pem' }) });
  const { code } = await otp.issue('rsa1');
  const v = await otp.verify('rsa1', code);
  assert.equal(JSON.parse(Buffer.from(v.token.split('.')[0], 'base64url')).alg, 'RS256');
  assert.equal(verifyOtpToken(v.token, rsa.publicKey).ok, true);
});

test('rejects ECDSA keys, small RSA keys, public keys, and secret+privateKey together', () => {
  const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  assert.throws(() => svc({ privateKey: ec.privateKey }), /ECDSA/);
  const small = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
  assert.throws(() => svc({ privateKey: small.privateKey }), /2048/);
  assert.throws(() => svc({ privateKey: ed.publicKey }), /private key/);
  assert.throws(() => createOtpService({ redis, secret: SECRET, privateKey: edPem }), /either/);
});

test('verifyToken throws in secret mode', () => {
  assert.throws(() => svc().verifyToken('a.b.c'), /privateKey/);
});
