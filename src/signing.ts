import {
  createHash,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from 'node:crypto';

export type KeyInput = string | Buffer | KeyObject;

export interface OtpTokenPayload {
  /** The OTP id that was verified, e.g. "login:alice@example.com". */
  sub: string;
  /** Issued at (unix seconds). */
  iat: number;
  /** Expires at (unix seconds). */
  exp: number;
  /** Unique token id. */
  jti: string;
  /** Always "otp-verified". */
  typ: 'otp-verified';
}

type JwtAlg = 'EdDSA' | 'RS256';

const b64url = (b: Buffer | string) => Buffer.from(b).toString('base64url');

function toPrivateKey(key: KeyInput): KeyObject {
  if (typeof key === 'object' && !Buffer.isBuffer(key)) {
    if (key.type !== 'private') throw new Error('privateKey must be a private key');
    return key;
  }
  return createPrivateKey(key);
}

function toPublicKey(key: KeyInput): KeyObject {
  // Accepts a public key, or a private key from which the public key is derived.
  if (typeof key === 'object' && !Buffer.isBuffer(key)) return key.type === 'public' ? key : createPublicKey(key);
  return createPublicKey(key);
}

/** Only deterministic signature schemes can be used as a keyed hash: Ed25519, Ed448 and RSA PKCS#1 v1.5. */
function algFor(key: KeyObject): { jwt: JwtAlg; digest: string | null } {
  switch (key.asymmetricKeyType) {
    case 'ed25519':
    case 'ed448':
      return { jwt: 'EdDSA', digest: null };
    case 'rsa': {
      const bits = key.asymmetricKeyDetails?.modulusLength ?? 0;
      if (bits < 2048) throw new Error('RSA keys must be at least 2048 bits');
      return { jwt: 'RS256', digest: 'sha256' };
    }
    default:
      throw new Error(
        `Unsupported key type "${key.asymmetricKeyType}". Use an Ed25519 (recommended) or RSA private key. ` +
          'ECDSA keys are not supported because their signatures are not deterministic.',
      );
  }
}

export interface Signer {
  /** Deterministic keyed digest of `data` (hex). Used instead of HMAC when a private key is configured. */
  digest(data: string): string;
  /** Sign a verification token for `sub`. */
  issueToken(sub: string, ttlSeconds: number): string;
  /** PEM of the public key, derived from the private key. Share it with services that only verify tokens. */
  publicKeyPem: string;
  publicKey: KeyObject;
}

export function createSigner(privateKeyInput: KeyInput): Signer {
  const privateKey = toPrivateKey(privateKeyInput);
  const { jwt, digest } = algFor(privateKey);
  const publicKey = createPublicKey(privateKey);

  return {
    digest(data) {
      const sig = cryptoSign(digest, Buffer.from(data), privateKey);
      return createHash('sha256').update(sig).digest('hex');
    },
    issueToken(sub, ttlSeconds) {
      const iat = Math.floor(Date.now() / 1000);
      const payload: OtpTokenPayload = {
        sub, iat, exp: iat + ttlSeconds, jti: randomBytes(16).toString('hex'), typ: 'otp-verified',
      };
      const signingInput = `${b64url(JSON.stringify({ alg: jwt, typ: 'JWT' }))}.${b64url(JSON.stringify(payload))}`;
      const sig = cryptoSign(digest, Buffer.from(signingInput), privateKey);
      return `${signingInput}.${b64url(sig)}`;
    },
    publicKey,
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
  };
}

export type TokenCheck =
  | { ok: true; payload: OtpTokenPayload }
  | { ok: false; reason: 'MALFORMED' | 'BAD_SIGNATURE' | 'EXPIRED' | 'WRONG_SUBJECT' };

/**
 * Check a token issued by `verify()`. Pass the public key (PEM) — or the private key, from which
 * the public key is derived. The algorithm comes from the key, never from the token header.
 */
export function verifyOtpToken(
  token: string,
  key: KeyInput,
  opts: { subject?: string; clockToleranceSeconds?: number } = {},
): TokenCheck {
  const publicKey = toPublicKey(key);
  const { jwt, digest } = algFor(publicKey);

  if (typeof token !== 'string') return { ok: false, reason: 'MALFORMED' };
  const parts = token.split('.');
  if (parts.length !== 3) return { ok: false, reason: 'MALFORMED' };
  const [h, p, s] = parts as [string, string, string];

  let header: { alg?: string };
  let payload: OtpTokenPayload;
  try {
    header = JSON.parse(Buffer.from(h, 'base64url').toString());
    payload = JSON.parse(Buffer.from(p, 'base64url').toString());
  } catch {
    return { ok: false, reason: 'MALFORMED' };
  }
  if (header.alg !== jwt) return { ok: false, reason: 'BAD_SIGNATURE' };
  if (!cryptoVerify(digest, Buffer.from(`${h}.${p}`), publicKey, Buffer.from(s, 'base64url'))) {
    return { ok: false, reason: 'BAD_SIGNATURE' };
  }
  if (payload.typ !== 'otp-verified' || typeof payload.sub !== 'string' || typeof payload.exp !== 'number') {
    return { ok: false, reason: 'MALFORMED' };
  }
  const now = Math.floor(Date.now() / 1000);
  if (now >= payload.exp + (opts.clockToleranceSeconds ?? 0)) return { ok: false, reason: 'EXPIRED' };
  if (opts.subject !== undefined && payload.sub !== opts.subject) return { ok: false, reason: 'WRONG_SUBJECT' };
  return { ok: true, payload };
}
