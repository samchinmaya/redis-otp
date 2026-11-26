# redis-otp

Generate, hash, store and verify one-time passwords in Node, using Redis as the only store.

Every OTP is saved with a Redis TTL, so it deletes itself when it expires. Nothing goes into your main database and you don't need a cleanup job or a delete endpoint.

## How it works

| Step | What happens |
|---|---|
| Generate | `crypto.randomInt` makes a uniform 6-digit code (cryptographically secure, not `Math.random`). |
| Hash | `HMAC-SHA256(secret, id + ":" + code)`. Only the hash is stored, so a Redis leak doesn't reveal codes, and the server secret stops offline brute-forcing of the 1M possible codes. |
| Save | `SET otp:<id> <hash> EX 300`. Redis removes it after 5 minutes. |
| Compare | `crypto.timingSafeEqual` on the hashes. On success the key is deleted, so each code works once. |
| Wrong code | Returns `INVALID` with `attemptsLeft`. `otp:<id>:attempts` counts tries and shares the OTP's TTL. |
| Lockout | When all attempts are used, the OTP is destroyed and `otp:<id>:lock` is set with `EX 900`. For 15 minutes the user can't verify **or request a new code**, so they can't just resend and keep guessing. Redis removes the lock by itself. |
| Resend cooldown | `otp:<id>:cooldown` with `EX 60` blocks spamming "send code". |

Keys look like `otp:{<id>}`, `otp:{<id>}:attempts` and so on. The `{}` hash tag keeps them in one slot, so it also works with Redis Cluster (`new Cluster(...)`).

Lock checks, attempt counting and the final "consume" step run as Lua scripts, so they're atomic: two parallel requests with the correct code can't both succeed.

## Install

```bash
npm i redis-otp ioredis
# or
bun add redis-otp ioredis
# or
pnpm add redis-otp ioredis
yarn add redis-otp ioredis
```

Works in Node 18+ and Bun, with ESM or CommonJS. TypeScript types are included, no `@types` package needed.

## Usage

TypeScript / ESM:

```ts
import { Redis } from 'ioredis';
import { createOtpService } from 'redis-otp';

const otp = createOtpService({
  redis: new Redis(process.env.REDIS_URL!),
  secret: process.env.OTP_SECRET!, // 32+ chars, e.g. `openssl rand -hex 32`
});

// send
const r = await otp.issue('login:alice@example.com');
if (r.ok) await sendEmail('alice@example.com', r.code); // r.code is plain text: send it, never store or return it
else console.log(r.reason, 'retry in', r.retryAfter, 's'); // 'COOLDOWN' or 'LOCKED'

// verify
const v = await otp.verify('login:alice@example.com', '123456');
if (v.ok) {
  // log the user in
} else if (v.reason === 'INVALID') {
  console.log(`wrong code, ${v.attemptsLeft} tries left`);
} else if (v.reason === 'LOCKED') {
  console.log(`locked for ${v.retryAfter}s`);
}
```

CommonJS:

```js
const Redis = require('ioredis');
const { createOtpService } = require('redis-otp');
```

The result types are discriminated unions, so after checking `reason` TypeScript knows whether `attemptsLeft` or `retryAfter` is there. Exported types: `OtpService`, `OtpServiceOptions`, `IssueResult`, `VerifyResult`, `OtpStatus`, `OtpTokenPayload`, `TokenCheck`.

Use the purpose in the id (`login:`, `reset:`, `verify-phone:`) so a login code can't be used to reset a password.

## Options

| Option | Default | Meaning |
|---|---|---|
| `redis` | required | ioredis client (`Redis` or `Cluster`) |
| `secret` | one of these two | HMAC key, at least 32 characters |
| `privateKey` | one of these two | Ed25519 or RSA private key (PEM or `KeyObject`), see [Signing with a private key](#signing-with-a-private-key) |
| `ttlSeconds` | `300` | how long a code is valid |
| `length` | `6` | number of characters in the code (4 to 32). `digits` still works as an alias |
| `charset` | `'numeric'` | `'numeric'`, `'alphanumeric'`, `'alpha'`, `'hex'`, or your own string such as `'ABC123'` |
| `maxAttempts` | `5` | how many wrong tries are allowed before the code is destroyed and the id locked |
| `resendCooldownSeconds` | `60` | gap between two codes for the same id (`0` turns it off) |
| `lockoutSeconds` | `900` | how long the id is blocked after using all attempts (`0` = only destroy the OTP) |
| `keyPrefix` | `otp` | Redis key namespace |
| `tokenTtlSeconds` | `600` | lifetime of the signed token from `verify()` (privateKey mode) |

The `alphanumeric` set leaves out look-alike characters (0/O, 1/I/L) and accepts lowercase input. Custom charsets are matched exactly. An 8-character alphanumeric code has about 850 billion combinations, against 1 million for 6 digits.

## API

- `issue(id)` → `{ ok: true, code, expiresIn }` or `{ ok: false, reason: 'COOLDOWN' | 'LOCKED', retryAfter }`. Issuing again replaces the previous code and resets attempts (but never lifts a lockout).
- `verify(id, code)` → `{ ok: true, token? }` or `{ ok: false, reason }` where reason is:
  - `INVALID`: wrong code, includes `attemptsUsed`, `attemptsLeft` and `maxAttempts`
  - `LOCKED`: all attempts used, includes `retryAfter` in seconds. Returned on the try that uses the last attempt and on every call until the lock expires, even with the correct code
  - `EXPIRED`: expired, never issued, or already used
  - `MALFORMED` (not a string of the right number of digits; doesn't use an attempt)
- `revoke(id)` deletes the current code.
- `lockedFor(id)` → seconds left on the lockout (0 if not locked).
- `unlock(id)` lifts a lockout early, e.g. from a support/admin tool.
- `status(id)` → `{ active, expiresIn, attemptsUsed, attemptsLeft, maxAttempts, lockedFor, cooldown }`, read-only. Handy for showing "2 of 5 attempts left" or a resend timer in your UI.
- `verifyToken(token, { subject? })` and `publicKey`: privateKey mode only, see below.

Suggested HTTP mapping (used in the example): `INVALID` / `MALFORMED` → 400, `LOCKED` / `COOLDOWN` → 429 with a `Retry-After` header, `EXPIRED` → 410.

`code` must be a string so leading zeros survive (`"012345"`).

See `examples/express.js` for `/otp/send` and `/otp/verify` endpoints.

## Signing with a private key

Instead of a shared `secret`, you can configure only a private key:

```ts
import { createOtpService, verifyOtpToken } from 'redis-otp';

const otp = createOtpService({ redis, privateKey: process.env.OTP_PRIVATE_KEY! }); // PEM

const v = await otp.verify('login:alice@example.com', code);
if (v.ok) res.json({ token: v.token }); // signed proof that this id passed OTP
```

Generate a key once:

```bash
openssl genpkey -algorithm ed25519 -out otp-private.pem
```

What the key does:

1. **Hashing.** Each OTP is stored as `SHA-256(sign(privateKey, "otp:<id>:<code>"))`. Ed25519 and RSA PKCS#1 v1.5 signatures are deterministic, so the same code always gives the same digest, and nobody without the key can brute-force the stored hash. ECDSA keys are refused because their signatures are random.
2. **Verification token.** A successful `verify()` returns a JWT (`EdDSA` for Ed25519, `RS256` for RSA) with `{ sub: id, iat, exp, jti, typ: "otp-verified" }`, valid for `tokenTtlSeconds`. Pass it to the next step of your flow (e.g. "set new password") to prove the user just verified.
3. **Public key derived.** You never configure a public key. `otp.publicKey` gives the PEM derived from the private key, so other services can check tokens with only that:

```ts
const check = verifyOtpToken(token, PUBLIC_KEY_PEM, { subject: 'reset:alice@example.com' });
if (check.ok) console.log(check.payload.sub);
else console.log(check.reason); // 'MALFORMED' | 'BAD_SIGNATURE' | 'EXPIRED' | 'WRONG_SUBJECT'
```

The algorithm is taken from the key, never from the token header, so `alg` confusion attacks don't work. Tokens are stateless: if you need them single-use, store the `jti` in Redis when you accept one.

## Development

```bash
npm install
npm run typecheck
REDIS_URL=redis://127.0.0.1:6379/15 npm test       # Node
REDIS_URL=redis://127.0.0.1:6379/15 npm run test:bun   # Bun
```

The tests run against a real Redis (DB 15, only `otptest:*` keys). `npm run build` writes ESM, CommonJS and `.d.ts` files to `dist/` with tsup.

## Production notes

- Rate-limit `/otp/send` per IP too, since the cooldown is per id only.
- Return the same response whether or not the email/phone exists, to avoid account enumeration.
- If Redis is configured with an eviction policy like `allkeys-lru`, OTP keys can be evicted early under memory pressure. Use `volatile-*` or `noeviction`, or a separate Redis DB/instance.

## License

MIT
