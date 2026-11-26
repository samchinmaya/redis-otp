// npm i express ioredis redis-otp
// OTP_SECRET=$(openssl rand -hex 32) REDIS_URL=redis://localhost:6379 node examples/express.js
'use strict';

const express = require('express');
const Redis = require('ioredis');
const { createOtpService } = require('redis-otp');

const redis = new Redis(process.env.REDIS_URL);
const otp = createOtpService({ redis, secret: process.env.OTP_SECRET });

const app = express();
app.use(express.json());

app.post('/otp/send', async (req, res) => {
  const { email } = req.body;
  const r = await otp.issue(`login:${email}`);
  if (!r.ok) {
    res.set('Retry-After', String(r.retryAfter));
    const error = r.reason === 'LOCKED'
      ? 'Too many wrong codes. Try again later.'
      : 'Please wait before requesting a new code.';
    return res.status(429).json({ error, reason: r.reason, retryAfter: r.retryAfter });
  }

  // await sendEmail(email, `Your code is ${r.code}`);   // send it, never return it in the response
  console.log(`[dev] OTP for ${email}: ${r.code}`);
  res.json({ sent: true, expiresIn: r.expiresIn });
});

app.post('/otp/verify', async (req, res) => {
  const { email, code } = req.body;
  const r = await otp.verify(`login:${email}`, String(code ?? ''));
  if (r.ok) return res.json({ verified: true, token: r.token }); // token is set when using `privateKey`

  switch (r.reason) {
    case 'INVALID': // wrong code, user still has tries left
      return res.status(400).json({
        verified: false, reason: r.reason, attemptsUsed: r.attemptsUsed, attemptsLeft: r.attemptsLeft,
        error: `Incorrect code. ${r.attemptsLeft} of ${r.maxAttempts} attempt(s) left.`,
      });
    case 'LOCKED': // all attempts used: blocked from verifying AND from requesting a new code
      res.set('Retry-After', String(r.retryAfter));
      return res.status(429).json({
        verified: false, reason: r.reason, retryAfter: r.retryAfter,
        error: 'Too many wrong codes. Try again later.',
      });
    case 'EXPIRED':
      return res.status(410).json({ verified: false, reason: r.reason, error: 'Code expired or already used. Request a new one.' });
    default: // MALFORMED
      return res.status(400).json({ verified: false, reason: r.reason, error: 'Enter the code exactly as received.' });
  }
});

app.get('/otp/status', async (req, res) => {
  res.json(await otp.status(`login:${req.query.email}`)); // attempts used/left, expiry, lockout, resend timer
});

app.listen(3000, () => console.log('listening on :3000'));
