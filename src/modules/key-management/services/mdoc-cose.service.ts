import { generateKeyPairSync, createPublicKey } from 'node:crypto';
import { sign as coseSign } from 'cose-js';

export interface MdocCoseEnvelope {
  version: '1.0';
  format: 'mso_mdoc';
  docType: string;
  coseSign1Base64: string;
  payloadBase64: string;
}

export class MdocCoseService {
  async issue(docType: string, claims: Record<string, unknown>, expiresAt: string): Promise<MdocCoseEnvelope & { publicKeyBase64: string; privateKeyBase64: string }> {
    const expires = Date.parse(expiresAt);
    if (!docType || !Number.isFinite(expires) || expires <= Date.now()) throw new Error('INVALID_MDOC_REQUEST');

    const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const publicDer = publicKey.export({ format: 'der', type: 'spki' });
    const privateJwk = privateKey.export({ format: 'jwk' });
    const jwk = publicKey.export({ format: 'jwk' });
    if (!jwk.x || !jwk.y || !privateJwk.d) throw new Error('INVALID_P256_PUBLIC_KEY');

    const payload = Buffer.from(JSON.stringify({ docType, claims, expiresAt: expires, issuedAt: Date.now(), version: '1.0' }));
    const cose = await coseSign.create(
      { p: { alg: 'ES256', kid: 'entitylocker-mdoc' }, u: {} },
      payload,
      {
        key: { d: Buffer.from(privateJwk.d, 'base64url'), x: Buffer.from(jwk.x, 'base64url'), y: Buffer.from(jwk.y, 'base64url') },
        p: { alg: 'ES256', kid: 'entitylocker-mdoc' },
      },
      { encodep: 'empty' },
    );

    return {
      version: '1.0',
      format: 'mso_mdoc',
      docType,
      coseSign1Base64: cose.toString('base64'),
      payloadBase64: payload.toString('base64'),
      publicKeyBase64: publicDer.toString('base64'),
      privateKeyBase64: Buffer.from(privateJwk.d, 'base64url').toString('base64'),
    };
  }

  async verify(envelope: MdocCoseEnvelope, publicKeyDerBase64: string): Promise<{ valid: boolean; payload?: Record<string, unknown>; errorCode?: string }> {
    try {
      const publicKey = createPublicKey({ key: Buffer.from(publicKeyDerBase64, 'base64'), format: 'der', type: 'spki' });
      const jwk = publicKey.export({ format: 'jwk' });
      if (!jwk.x || !jwk.y) return { valid: false, errorCode: 'INVALID_MDOC_PUBLIC_KEY' };
      const verifiedPayload = await coseSign.verify(
        Buffer.from(envelope.coseSign1Base64, 'base64'),
        { key: { x: Buffer.from(jwk.x, 'base64url'), y: Buffer.from(jwk.y, 'base64url'), kid: 'entitylocker-mdoc' } },
      );
      const payload = JSON.parse(verifiedPayload.toString('utf8')) as Record<string, unknown>;
      if (payload.docType !== envelope.docType) return { valid: false, errorCode: 'MDOC_DOC_TYPE_MISMATCH' };
      if (typeof payload.expiresAt !== 'number' || payload.expiresAt <= Date.now()) return { valid: false, errorCode: 'CREDENTIAL_EXPIRED' };
      return { valid: true, payload };
    } catch {
      return { valid: false, errorCode: 'INVALID_COSE_SIGN1_SIGNATURE' };
    }
  }
}
