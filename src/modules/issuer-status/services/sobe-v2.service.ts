import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';

export class SobeV2Service {
  constructor(private readonly encryptionKeyHex: string) {
    if (!/^[0-9a-fA-F]{64}$/.test(encryptionKeyHex)) throw new Error('INVALID_SOBE_KEY');
  }

  create(credentials: Record<string, unknown>[], ttlHours = 24): { envelope: string; expiresAt: string; bundleHash: string } {
    if (!credentials.length) throw new Error('SOBE_CREDENTIAL_SET_EMPTY');
    const expiresAt = new Date(Date.now() + ttlHours * 60 * 60 * 1000);
    const payload = JSON.stringify({ version: 'SOBE-V2', expiresAt: expiresAt.toISOString(), credentials });
    const bundleHash = createHash('sha256').update(payload).digest('hex');
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', Buffer.from(this.encryptionKeyHex, 'hex'), iv);
    const ciphertext = Buffer.concat([cipher.update(payload, 'utf8'), cipher.final()]);
    const envelope = Buffer.concat([Buffer.from('SOBE2'), iv, cipher.getAuthTag(), ciphertext]).toString('base64');
    return { envelope, expiresAt: expiresAt.toISOString(), bundleHash };
  }

  verify(envelope: string): { valid: boolean; credentials?: Record<string, unknown>[]; expiresAt?: string; errorCode?: string } {
    try {
      const raw = Buffer.from(envelope, 'base64');
      if (!raw.subarray(0, 5).equals(Buffer.from('SOBE2'))) return { valid: false, errorCode: 'INVALID_SOBE_MAGIC' };
      const iv = raw.subarray(5, 17);
      const authTag = raw.subarray(17, 33);
      const ciphertext = raw.subarray(33);
      const decipher = createDecipheriv('aes-256-gcm', Buffer.from(this.encryptionKeyHex, 'hex'), iv);
      decipher.setAuthTag(authTag);
      const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
      const parsed = JSON.parse(plaintext.toString('utf8')) as { version: string; expiresAt: string; credentials: Record<string, unknown>[] };
      plaintext.fill(0);
      if (parsed.version !== 'SOBE-V2') return { valid: false, errorCode: 'INVALID_SOBE_VERSION' };
      if (Date.parse(parsed.expiresAt) <= Date.now()) return { valid: false, errorCode: 'SOBE_EXPIRED' };
      return { valid: true, credentials: parsed.credentials, expiresAt: parsed.expiresAt };
    } catch {
      return { valid: false, errorCode: 'INVALID_SOBE_AUTHENTICATION' };
    }
  }
}
