import { createCipheriv, createDecipheriv, generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

export interface HybridSignature {
  suite: 'composite-mldsa65-ed25519-2026';
  ed25519Signature: string;
  mlDsa65Signature: string;
}

export class HybridPqKmsService {
  private readonly kek: Buffer;
  private readonly records = new Map<string, { didDocumentId: string; publicKeyJson: string; sealedPrivateKey: string; ivHex: string; authTagHex: string; status: 'ACTIVE' | 'RETIRED' | 'REVOKED' }>();

  constructor(masterKeyHex: string) {
    if (!/^[0-9a-fA-F]{64}$/.test(masterKeyHex)) throw new Error('INVALID_HYBRID_KMS_MASTER_KEY');
    this.kek = Buffer.from(masterKeyHex, 'hex');
  }

  generateKey(didDocumentId: string): { keyId: string; publicKeyJson: string; status: 'ACTIVE' } {
    for (const record of this.records.values()) {
      if (record.didDocumentId === didDocumentId && record.status === 'ACTIVE') record.status = 'RETIRED';
    }

    const ed = generateKeyPairSync('ed25519');
    const edPublicDer = Buffer.from(ed.publicKey.export({ type: 'spki', format: 'der' }));
    const edPrivateDer = Buffer.from(ed.privateKey.export({ type: 'pkcs8', format: 'der' }));
    const pq = ml_dsa65.keygen();

    const publicKeyJson = JSON.stringify({
      suite: 'composite-mldsa65-ed25519-2026',
      ed25519SpkiBase64: edPublicDer.toString('base64'),
      mlDsa65PublicKeyBase64: Buffer.from(pq.publicKey).toString('base64'),
    });

    const privateKeyJson = JSON.stringify({
      ed25519Pkcs8Base64: edPrivateDer.toString('base64'),
      mlDsa65SecretKeyBase64: Buffer.from(pq.secretKey).toString('base64'),
    });
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.kek, iv);
    const sealed = Buffer.concat([cipher.update(privateKeyJson, 'utf8'), cipher.final()]);
    const authTag = cipher.getAuthTag();
    edPrivateDer.fill(0);

    const keyId = `${didDocumentId}#key-hybrid-${randomBytes(6).toString('hex')}`;
    this.records.set(keyId, {
      didDocumentId,
      publicKeyJson,
      sealedPrivateKey: sealed.toString('base64'),
      ivHex: iv.toString('hex'),
      authTagHex: authTag.toString('hex'),
      status: 'ACTIVE',
    });

    return { keyId, publicKeyJson, status: 'ACTIVE' };
  }

  sign(keyId: string, payload: Buffer): HybridSignature {
    const record = this.records.get(keyId);
    if (!record) throw new Error('HYBRID_KEY_NOT_FOUND');
    if (record.status !== 'ACTIVE') throw new Error('HYBRID_KEY_NOT_ACTIVE');

    const decipher = createDecipheriv('aes-256-gcm', this.kek, Buffer.from(record.ivHex, 'hex'));
    decipher.setAuthTag(Buffer.from(record.authTagHex, 'hex'));
    const privateJson = Buffer.concat([decipher.update(Buffer.from(record.sealedPrivateKey, 'base64')), decipher.final()]);
    try {
      const privateKeys = JSON.parse(privateJson.toString('utf8')) as { ed25519Pkcs8Base64: string; mlDsa65SecretKeyBase64: string };
      const edSignature = sign(null, payload, { key: Buffer.from(privateKeys.ed25519Pkcs8Base64, 'base64'), format: 'der', type: 'pkcs8' });
      const mlSignature = ml_dsa65.sign(payload, Buffer.from(privateKeys.mlDsa65SecretKeyBase64, 'base64'));
      return {
        suite: 'composite-mldsa65-ed25519-2026',
        ed25519Signature: edSignature.toString('base64url'),
        mlDsa65Signature: Buffer.from(mlSignature).toString('base64'),
      };
    } finally {
      privateJson.fill(0);
    }
  }

  verify(keyId: string, payload: Buffer, signature: HybridSignature): boolean {
    const record = this.records.get(keyId);
    if (!record || record.status === 'REVOKED') return false;
    if (signature.suite !== 'composite-mldsa65-ed25519-2026') return false;

    const publicKeys = JSON.parse(record.publicKeyJson) as { ed25519SpkiBase64: string; mlDsa65PublicKeyBase64: string };
    const edValid = verify(null, payload, {
      key: Buffer.from(publicKeys.ed25519SpkiBase64, 'base64'),
      format: 'der',
      type: 'spki',
    }, Buffer.from(signature.ed25519Signature, 'base64url'));
    const pqValid = ml_dsa65.verify(
      Buffer.from(signature.mlDsa65Signature, 'base64'),
      payload,
      Buffer.from(publicKeys.mlDsa65PublicKeyBase64, 'base64'),
    );
    return edValid && pqValid;
  }
}
