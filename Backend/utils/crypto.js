import crypto from 'node:crypto';

function getEncryptionKey() {
  const explicitSecret = process.env.SR_SECRET || process.env.CREDENTIAL_SECRET;
  if (explicitSecret) {
    return crypto.createHash('sha256').update(explicitSecret).digest();
  }
  const jwtFallback = process.env.JWT_SECRET || process.env.SR_TOKEN_SECRET;
  if (process.env.NODE_ENV === 'production') {
    if (!jwtFallback) {
      throw new Error('SR_SECRET (or JWT_SECRET) must be set in production.');
    }
    return crypto.createHash('sha256').update(`sr-credential:${jwtFallback}`).digest();
  }
  const devSecret = jwtFallback
    ? `sr-credential:${jwtFallback}`
    : 'sr-class-dev-credential-secret';
  return crypto.createHash('sha256').update(devSecret).digest();
}

export function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

export function verifyPassword(password, storedHash) {
  if (!storedHash || typeof storedHash !== 'string') return false;
  const [salt, key] = storedHash.split(':');
  if (!salt || !key) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(key, 'hex');
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

export function encryptCredential(plain) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', getEncryptionKey(), iv);
  const encrypted = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('hex')}:${tag.toString('hex')}:${encrypted.toString('hex')}`;
}

export function decryptCredential(payload) {
  if (!payload) return '';
  try {
    const [ivHex, tagHex, dataHex] = payload.split(':');
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      getEncryptionKey(),
      Buffer.from(ivHex, 'hex')
    );
    decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(dataHex, 'hex')),
      decipher.final(),
    ]);
    return decrypted.toString('utf8');
  } catch {
    return '';
  }
}
