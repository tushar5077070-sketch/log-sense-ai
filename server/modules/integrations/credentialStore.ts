import crypto from 'node:crypto';

const ALGORITHM = 'aes-256-gcm';
const IV_BYTES = 12;
const EPHEMERAL_MASTER = crypto.randomBytes(32);

export function getEncryptionPersistenceMode(): 'persistent-env' | 'ephemeral-memory' {
  const configured = process.env.SESSION_SECRET?.trim();
  return configured && configured.length >= 16 ? 'persistent-env' : 'ephemeral-memory';
}

function deriveKey(): Buffer {
  const sessionSecret = process.env.SESSION_SECRET?.trim();
  if (sessionSecret && sessionSecret.length >= 16) {
    return crypto
      .createHash('sha256')
      .update(`logsense-integrations-session::${sessionSecret}`)
      .digest();
  }
  return EPHEMERAL_MASTER;
}

/**
 * Encrypts sensitive integration credentials using AES-256-GCM before persisting
 * in SQLite. Never returns plaintext secrets to callers outside backend adapters.
 */
export function encryptCredentials(payload: Record<string, string>): string {
  const iv = crypto.randomBytes(IV_BYTES);
  const key = deriveKey();
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
  const plaintext = Buffer.from(JSON.stringify(payload), 'utf8');
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return [
    'v1',
    iv.toString('base64url'),
    authTag.toString('base64url'),
    encrypted.toString('base64url'),
  ].join(':');
}

export function decryptCredentials(encoded: string | null | undefined): Record<string, string> | null {
  if (!encoded) return null;
  const parts = encoded.split(':');
  if (parts.length !== 4 || parts[0] !== 'v1') return null;
  try {
    const iv = Buffer.from(parts[1], 'base64url');
    const authTag = Buffer.from(parts[2], 'base64url');
    const ciphertext = Buffer.from(parts[3], 'base64url');
    const key = deriveKey();
    const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
    decipher.setAuthTag(authTag);
    const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    const parsed = JSON.parse(decrypted.toString('utf8')) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(parsed)) {
      if (typeof v === 'string') out[k] = v;
    }
    return out;
  } catch {
    return null;
  }
}

export function buildCredentialHint(secretValue: string | undefined, label = 'key'): string {
  if (!secretValue) return 'Configured';
  const trimmed = secretValue.trim();
  if (trimmed.length <= 8) return `${label} ••••`;
  const prefix = trimmed.startsWith('https://hooks.slack.com')
    ? 'webhook'
    : trimmed.slice(0, 4);
  const tail = trimmed.slice(-4);
  return `${prefix}••••${tail}`;
}

export function hashApiKey(rawKey: string): string {
  return crypto.createHash('sha256').update(rawKey, 'utf8').digest('hex');
}

export function generateIngestApiKey(): {
  rawKey: string;
  keyPrefix: string;
  keyHash: string;
} {
  const secretPart = crypto.randomBytes(24).toString('base64url');
  const rawKey = `ls_live_${secretPart}`;
  return {
    rawKey,
    keyPrefix: rawKey.slice(0, 12),
    keyHash: hashApiKey(rawKey),
  };
}

export function timingSafeEqualHex(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}
