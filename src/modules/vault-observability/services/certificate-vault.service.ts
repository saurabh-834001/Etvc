import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

const FORBIDDEN_WALLET_ROLES = new Set(['HOLDER_WALLET', 'AUTHORISED_REPRESENTATIVE', 'AUTONOMOUS_AGENT']);

export class CertificateVaultService {
  private readonly masterKey: Buffer;

  constructor(private readonly prisma: any, masterKeyHex: string) {
    if (!masterKeyHex || masterKeyHex.length !== 64) throw new Error('INVALID_VAULT_MASTER_KEY');
    this.masterKey = Buffer.from(masterKeyHex, 'hex');
  }

  assertRoleBoundary(roles: string[]): void {
    if (roles.some((role) => FORBIDDEN_WALLET_ROLES.has(role))) throw new Error('ZERO_TRUST_BOUNDARY_VIOLATION');
  }

  encryptPrivateKey(privateKeyPem: string): { encryptedPrivateKey: string; ivHex: string; authTagHex: string } {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.masterKey, iv);
    const encrypted = Buffer.concat([cipher.update(privateKeyPem, 'utf8'), cipher.final()]);
    return { encryptedPrivateKey: encrypted.toString('base64'), ivHex: iv.toString('hex'), authTagHex: cipher.getAuthTag().toString('hex') };
  }

  decryptPrivateKey(sealed: { encryptedPrivateKey: string; ivHex: string; authTagHex: string }): string {
    const decipher = createDecipheriv('aes-256-gcm', this.masterKey, Buffer.from(sealed.ivHex, 'hex'));
    decipher.setAuthTag(Buffer.from(sealed.authTagHex, 'hex'));
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(sealed.encryptedPrivateKey, 'base64')),
      decipher.final(),
    ]);
    try {
      return plaintext.toString('utf8');
    } finally {
      plaintext.fill(0);
    }
  }
}
