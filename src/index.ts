import { createHmac, randomInt, timingSafeEqual } from 'node:crypto';
import type { Cluster, Redis } from 'ioredis';
import { createSigner, verifyOtpToken, type KeyInput, type OtpTokenPayload, type Signer } from './signing.js';

export { verifyOtpToken };
export type { KeyInput, OtpTokenPayload, TokenCheck } from './signing.js';

/** Built-in character sets. "alphanumeric" leaves out look-alikes (0/O, 1/I/L) and is case-insensitive. */
export const CHARSETS = {
  numeric: '0123456789',
  alphanumeric: 'ABCDEFGHJKMNPQRSTUVWXYZ23456789',
  alpha: 'ABCDEFGHJKMNPQRSTUVWXYZ',
  hex: '0123456789ABCDEF',
} as const;
export type CharsetName = keyof typeof CHARSETS;

/**
 * Lua: count one verification attempt atomically.
 * KEYS: otp, attempts, lock   ARGV: maxAttempts, lockoutSeconds
 * Returns {-2, lockTtl}  if the id is locked out,
 *         {0}            if no OTP exists (expired / never issued / already used),
 *         {-1, lockTtl}  if this attempt goes over the limit (OTP destroyed, id locked),
 *         {1, storedHash, attemptsUsed} otherwise.
 * The attempts key inherits the OTP key's remaining TTL, so it dies with it.
 */
const ATTEMPT_SCRIPT = `
local lockTtl = redis.call('TTL', KEYS[3])
if lockTtl > 0 then return {-2, lockTtl} end
local hash = redis.call('GET', KEYS[1])
if not hash then return {0} end
local n = redis.call('INCR', KEYS[2])
if n == 1 then
  local ttl = redis.call('PTTL', KEYS[1])
  if ttl > 0 then redis.call('PEXPIRE', KEYS[2], ttl) end
end
if n > tonumber(ARGV[1]) then
  redis.call('DEL', KEYS[1], KEYS[2])
  local lockout = tonumber(ARGV[2])
  if lockout > 0 then redis.call('SET', KEYS[3], '1', 'EX', lockout) end
  return {-1, lockout}
end
return {1, hash, n}
`;

/** Lua: consume the OTP only if it is still the one we just matched (single use under concurrency). */
const CONSUME_SCRIPT = `
if redis.call('GET', KEYS[1]) == ARGV[1] then
  redis.call('DEL', KEYS[1], KEYS[2])
  return 1
end
return 0
`;

export interface OtpServiceOptions {
  /** ioredis client (`new Redis()` or `new Cluster()`). */
  redis: Redis | Cluster;
  /**
   * Server-side HMAC secret, at least 32 characters. Keep it in an env var.
   * Give either `secret` or `privateKey`, not both.
   */
  secret?: string;
  /**
   * Ed25519 (recommended) or RSA (>= 2048 bit) private key, as PEM string/Buffer or KeyObject.
   * Used instead of `secret`: OTPs are stored as a hash of a signature, and a successful
   * `verify()` returns a signed token. The public key is derived from it automatically.
   */
  privateKey?: KeyInput;
  /** How long an OTP is valid, in seconds. Default 300. */
  ttlSeconds?: number;
  /** Number of characters in the OTP, 4 to 32. Default 6. */
  length?: number;
  /** @deprecated Use `length`. */
  digits?: number;
  /** "numeric" (default), "alphanumeric", "alpha", "hex", or your own string of allowed characters. */
  charset?: CharsetName | (string & {});
  /** How many wrong tries are allowed before the OTP is destroyed and the id locked. Default 5. */
  maxAttempts?: number;
  /** Minimum seconds between two OTPs for the same id. 0 turns it off. Default 60. */
  resendCooldownSeconds?: number;
  /** Seconds the id stays locked after using all attempts. 0 = only destroy the OTP. Default 900. */
  lockoutSeconds?: number;
  /** Redis key namespace. Default "otp". */
  keyPrefix?: string;
  /** Lifetime of the signed token returned by a successful verify (privateKey only). Default 600. */
  tokenTtlSeconds?: number;
}

export type IssueResult =
  | { ok: true; code: string; expiresIn: number }
  | { ok: false; reason: 'COOLDOWN' | 'LOCKED'; retryAfter: number };

export type VerifyResult =
  /** `token` is present when the service was created with a `privateKey`. */
  | { ok: true; token?: string }
  /** Wrong code; `attemptsUsed` of `maxAttempts` used, `attemptsLeft` remain. */
  | { ok: false; reason: 'INVALID'; attemptsUsed: number; attemptsLeft: number; maxAttempts: number }
  /** All attempts used. Blocks verify and issue until `retryAfter` seconds pass. */
  | { ok: false; reason: 'LOCKED'; retryAfter: number }
  /** EXPIRED also covers "never issued" and "already used". MALFORMED doesn't use an attempt. */
  | { ok: false; reason: 'EXPIRED' | 'MALFORMED' };

export interface OtpStatus {
  /** An OTP is waiting to be verified. */
  active: boolean;
  /** Seconds until the current OTP expires (0 if none). */
  expiresIn: number;
  attemptsUsed: number;
  attemptsLeft: number;
  maxAttempts: number;
  /** Seconds left on the lockout (0 if not locked). */
  lockedFor: number;
  /** Seconds until a new OTP may be issued (0 if allowed now). */
  cooldown: number;
}

export interface OtpService {
  /** Issue a new OTP. Send `code` to the user; never store or return it. Replaces any previous OTP. */
  issue(id: string): Promise<IssueResult>;
  /** Check a code. On success the OTP is deleted (single use). */
  verify(id: string, code: string): Promise<VerifyResult>;
  /** Delete the current OTP. Cooldown and lockout are kept. */
  revoke(id: string): Promise<void>;
  /** Lift a lockout early (e.g. from a support tool). */
  unlock(id: string): Promise<void>;
  /** Seconds left on the lockout, 0 if not locked. */
  lockedFor(id: string): Promise<number>;
  /** Attempts used/left, expiry, lockout and cooldown for an id. Read-only. */
  status(id: string): Promise<OtpStatus>;
  /** Check a token returned by verify() (privateKey mode only). */
  verifyToken(token: string, opts?: { subject?: string }): ReturnType<typeof verifyOtpToken>;
  /** Public key PEM derived from the private key (privateKey mode only), for other services. */
  readonly publicKey: string | undefined;
}

export function createOtpService(opts: OtpServiceOptions): OtpService {
  const {
    redis,
    secret,
    privateKey,
    ttlSeconds = 300,
    maxAttempts = 5,
    resendCooldownSeconds = 60,
    lockoutSeconds = 900,
    keyPrefix = 'otp',
    tokenTtlSeconds = 600,
  } = opts ?? ({} as OtpServiceOptions);
  const length = opts?.length ?? opts?.digits ?? 6;
  const charsetOpt = opts?.charset ?? 'numeric';

  if (!redis) throw new Error('createOtpService: "redis" client is required');

  if (secret !== undefined && privateKey !== undefined) {
    throw new Error('createOtpService: give either "secret" or "privateKey", not both');
  }
  let signer: Signer | undefined;
  if (privateKey !== undefined) {
    signer = createSigner(privateKey);
  } else if (typeof secret !== 'string' || secret.length < 32) {
    throw new Error('createOtpService: "secret" (at least 32 characters) or "privateKey" is required');
  }

  const isPreset = Object.prototype.hasOwnProperty.call(CHARSETS, charsetOpt);
  const charset: string = isPreset ? CHARSETS[charsetOpt as CharsetName] : String(charsetOpt);
  // Presets other than numeric are uppercase-only, so accept lowercase input for them.
  const caseInsensitive = isPreset && charsetOpt !== 'numeric';
  if (new Set(charset).size !== charset.length || charset.length < 2 || [...charset].length !== charset.length) {
    throw new Error('createOtpService: "charset" must have at least 2 unique single-byte characters');
  }
  if (!Number.isInteger(length) || length < 4 || length > 32) {
    throw new Error('createOtpService: "length" must be an integer between 4 and 32');
  }
  for (const [name, v, min] of [
    ['tokenTtlSeconds', tokenTtlSeconds, 1],
    ['ttlSeconds', ttlSeconds, 1],
    ['maxAttempts', maxAttempts, 1],
    ['resendCooldownSeconds', resendCooldownSeconds, 0],
    ['lockoutSeconds', lockoutSeconds, 0],
  ] as const) {
    if (!Number.isInteger(v) || v < min) {
      throw new Error(`createOtpService: "${name}" must be an integer >= ${min}`);
    }
  }

  // The {id} hash tag keeps all keys of one id in the same Redis Cluster slot, so the Lua scripts work there too.
  const keys = (id: string) => {
    const base = `${keyPrefix}:{${id}}`;
    return { otp: base, attempts: `${base}:attempts`, cooldown: `${base}:cooldown`, lock: `${base}:lock` };
  };

  const checkId = (id: unknown): void => {
    if (typeof id !== 'string' || id.length === 0 || id.length > 256) {
      throw new TypeError('OTP id must be a non-empty string (e.g. "login:user@example.com")');
    }
  };

  /**
   * Keyed hash of id:code. HMAC-SHA256 with `secret`, or SHA-256 of a deterministic signature with
   * `privateKey`. Binding the id stops a hash being reused for another user.
   */
  const hash = (id: string, code: string): string =>
    signer
      ? signer.digest(`otp:${id}:${code}`)
      : createHmac('sha256', secret as string).update(`${id}:${code}`).digest('hex');

  /** Cryptographically secure code; each character picked uniformly from the charset. */
  const generateCode = (): string => {
    let out = '';
    for (let i = 0; i < length; i++) out += charset[randomInt(0, charset.length)];
    return out;
  };

  const normalize = (code: unknown): string | null => {
    if (typeof code !== 'string') return null;
    const c = caseInsensitive ? code.trim().toUpperCase() : code;
    if (c.length !== length) return null;
    for (const ch of c) if (!charset.includes(ch)) return null;
    return c;
  };

  async function issue(id: string): Promise<IssueResult> {
    checkId(id);
    const k = keys(id);

    const lockTtl = await redis.ttl(k.lock);
    if (lockTtl > 0) return { ok: false, reason: 'LOCKED', retryAfter: lockTtl };

    if (resendCooldownSeconds > 0) {
      const set = await redis.set(k.cooldown, '1', 'EX', resendCooldownSeconds, 'NX');
      if (set === null) {
        const retryAfter = Math.max(await redis.ttl(k.cooldown), 1);
        return { ok: false, reason: 'COOLDOWN', retryAfter };
      }
    }

    const code = generateCode();
    await redis.multi().set(k.otp, hash(id, code), 'EX', ttlSeconds).del(k.attempts).exec();
    return { ok: true, code, expiresIn: ttlSeconds };
  }

  async function verify(id: string, rawCode: string): Promise<VerifyResult> {
    checkId(id);
    const k = keys(id);

    const lockTtl = await redis.ttl(k.lock);
    if (lockTtl > 0) return { ok: false, reason: 'LOCKED', retryAfter: lockTtl };

    const code = normalize(rawCode);
    if (code === null) return { ok: false, reason: 'MALFORMED' };

    const [status, stored, used] = (await redis.eval(
      ATTEMPT_SCRIPT, 3, k.otp, k.attempts, k.lock, maxAttempts, lockoutSeconds,
    )) as [number, string | number | undefined, number | undefined];

    if (status === -2 || status === -1) return { ok: false, reason: 'LOCKED', retryAfter: Number(stored) };
    if (status === 0) return { ok: false, reason: 'EXPIRED' };

    const storedHash = String(stored);
    const expected = Buffer.from(storedHash, 'hex');
    const actual = Buffer.from(hash(id, code), 'hex');
    const match = expected.length === actual.length && timingSafeEqual(expected, actual);

    if (!match) {
      const attemptsLeft = maxAttempts - Number(used);
      if (attemptsLeft <= 0) {
        // Last allowed try was wrong: burn the OTP and lock the id now, not on the next call.
        const tx = redis.multi().del(k.otp, k.attempts);
        if (lockoutSeconds > 0) tx.set(k.lock, '1', 'EX', lockoutSeconds);
        await tx.exec();
        return { ok: false, reason: 'LOCKED', retryAfter: lockoutSeconds };
      }
      return { ok: false, reason: 'INVALID', attemptsUsed: Number(used), attemptsLeft, maxAttempts };
    }

    const consumed = await redis.eval(CONSUME_SCRIPT, 2, k.otp, k.attempts, storedHash);
    // A concurrent request consumed it first.
    if (consumed !== 1) return { ok: false, reason: 'EXPIRED' };
    return signer ? { ok: true, token: signer.issueToken(id, tokenTtlSeconds) } : { ok: true };
  }

  async function revoke(id: string): Promise<void> {
    checkId(id);
    const k = keys(id);
    await redis.del(k.otp, k.attempts);
  }

  async function unlock(id: string): Promise<void> {
    checkId(id);
    await redis.del(keys(id).lock);
  }

  async function lockedFor(id: string): Promise<number> {
    checkId(id);
    return Math.max(await redis.ttl(keys(id).lock), 0);
  }

  async function status(id: string): Promise<OtpStatus> {
    checkId(id);
    const k = keys(id);
    const [otpTtl, used, lockTtl, cooldownTtl] = await Promise.all([
      redis.ttl(k.otp), redis.get(k.attempts), redis.ttl(k.lock), redis.ttl(k.cooldown),
    ]);
    const attemptsUsed = Math.min(Number(used ?? 0), maxAttempts);
    return {
      active: otpTtl > 0,
      expiresIn: Math.max(otpTtl, 0),
      attemptsUsed,
      attemptsLeft: maxAttempts - attemptsUsed,
      maxAttempts,
      lockedFor: Math.max(lockTtl, 0),
      cooldown: Math.max(cooldownTtl, 0),
    };
  }

  function verifyToken(token: string, o?: { subject?: string }) {
    if (!signer) throw new Error('verifyToken needs the service to be created with "privateKey"');
    return verifyOtpToken(token, signer.publicKey, o);
  }

  return {
    issue, verify, revoke, unlock, lockedFor, status, verifyToken,
    publicKey: signer?.publicKeyPem,
  };
}

export default createOtpService;
