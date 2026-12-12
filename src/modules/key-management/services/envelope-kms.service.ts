import { createCipheriv, createDecipheriv, generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto';

export class EnvelopeKmsService {
  private readonly kek: Buffer;
  private readonly store = new Map<string, { keyId: string; didDocumentId: string; keyRole: string; formatProfile: string; suiteIdentifier: string; publicKeyPem: string; encryptedPrivateKey: string; ivHex: string; authTagHex: string; status: 'ACTIVE' | 'RETIRED' | 'REVOKED' }>();

  constructor(masterKeyHex: string, private readonly prisma?: any) {
    if (!masterKeyHex || masterKeyHex.length !== 64) throw new Error('INVALID_KMS_MASTER_KEY_LENGTH');
    this.kek = Buffer.from(masterKeyHex, 'hex');
  }

  async restoreFromStore(): Promise<void> {
    if (!this.prisma) return;
    const records = await this.prisma.managedKey.findMany({ where: { status: { in: ['ACTIVE', 'RETIRED'] } } });
    for (const record of records) {
      this.store.set(record.keyId, {
        keyId: record.keyId,
        didDocumentId: record.didDocumentId,
        keyRole: record.keyRole,
        formatProfile: record.formatProfile,
        suiteIdentifier: record.suiteIdentifier,
        publicKeyPem: record.publicKeyMultibase,
        encryptedPrivateKey: record.encryptedPrivateKey,
        ivHex: record.ivHex,
        authTagHex: record.authTagHex,
        status: record.status,
      });
    }
  }

  async generateKey(params: { didDocumentId: string; keyRole: string; formatProfile: 'DATA_INTEGRITY_LDP' | 'SD_JWT_JOSE' | 'MDOC_COSE'; suiteIdentifier?: string }) {
    for (const record of this.store.values()) {
      if (record.didDocumentId === params.didDocumentId && record.keyRole === params.keyRole && record.formatProfile === params.formatProfile && record.status === 'ACTIVE') record.status = 'RETIRED';
    }
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const privateDer = Buffer.from(privateKey.export({ type: 'pkcs8', format: 'der' }));
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.kek, iv);
    const encrypted = Buffer.concat([cipher.update(privateDer), cipher.final()]);
    const authTag = cipher.getAuthTag();
    privateDer.fill(0);
    const keyId = `${params.didDocumentId}#key-${params.formatProfile.toLowerCase()}-${randomBytes(4).toString('hex')}`;
    this.store.set(keyId, { keyId, didDocumentId: params.didDocumentId, keyRole: params.keyRole, formatProfile: params.formatProfile, suiteIdentifier: params.suiteIdentifier ?? 'eddsa-rdfc-2022', publicKeyPem, encryptedPrivateKey: encrypted.toString('base64'), ivHex: iv.toString('hex'), authTagHex: authTag.toString('hex'), status: 'ACTIVE' });
    if (this.prisma) {
      await this.prisma.managedKey.updateMany({
        where: { didDocumentId: params.didDocumentId, keyRole: params.keyRole, formatProfile: params.formatProfile, status: 'ACTIVE' },
        data: { status: 'RETIRED', retiredAt: new Date() },
      });
      await this.prisma.managedKey.create({
        data: { keyId, didDocumentId: params.didDocumentId, keyRole: params.keyRole, formatProfile: params.formatProfile, suiteIdentifier: params.suiteIdentifier ?? 'eddsa-rdfc-2022', publicKeyMultibase: publicKeyPem, encryptedPrivateKey: encrypted.toString('base64'), ivHex: iv.toString('hex'), authTagHex: authTag.toString('hex'), status: 'ACTIVE' },
      });
    }
    return { keyId, didDocumentId: params.didDocumentId, keyRole: params.keyRole, formatProfile: params.formatProfile, suiteIdentifier: params.suiteIdentifier ?? 'eddsa-rdfc-2022', publicKeyPem, status: 'ACTIVE' as const };
  }

  signPayload(keyId: string, payload: Buffer): string {
    const record = this.store.get(keyId);
    if (!record) throw new Error('KEY_NOT_FOUND');
    if (record.status !== 'ACTIVE') throw new Error('KEY_NOT_ACTIVE_FOR_SIGNING');
    const decipher = createDecipheriv('aes-256-gcm', this.kek, Buffer.from(record.ivHex, 'hex'));
    decipher.setAuthTag(Buffer.from(record.authTagHex, 'hex'));
    const privateDer = Buffer.concat([decipher.update(Buffer.from(record.encryptedPrivateKey, 'base64')), decipher.final()]);
    try { return sign(null, payload, { key: privateDer, format: 'der', type: 'pkcs8' }).toString('base64url'); }
    finally { privateDer.fill(0); }
  }

  verifyPayload(keyId: string, payload: Buffer, signature: string): boolean {
    const record = this.store.get(keyId);
    return Boolean(record && record.status !== 'REVOKED' && verify(null, payload, record.publicKeyPem, Buffer.from(signature, 'base64url')));
  }
}
