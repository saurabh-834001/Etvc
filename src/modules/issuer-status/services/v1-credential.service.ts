import { randomUUID, verify as verifySignature, createPublicKey } from 'node:crypto';
import type { EnvelopeKmsService } from '../../key-management/services/envelope-kms.service.js';

export interface V1CredentialInput {
  issuer: string;
  subjectDid: string;
  type: string;
  claims: Record<string, unknown>;
  expiresAt: string;
}

export class V1CredentialService {
  constructor(private readonly kms?: EnvelopeKmsService) {}
  async issue(input: V1CredentialInput): Promise<{ credential: Record<string, unknown>; jwt: string }> {
    const expires = Date.parse(input.expiresAt);
    if (!input.issuer || !input.subjectDid || !input.claims || !Number.isFinite(expires) || expires <= Date.now()) {
      throw new Error('INVALID_V1_CREDENTIAL_REQUEST');
    }

    const credentialId = `urn:uuid:${randomUUID()}`;
    const issuedAt = new Date();
    let keyId: string | undefined;
    let publicKeyPem: string | undefined;
    if (this.kms) {
      const key = await this.kms.generateKey({ didDocumentId: input.issuer, keyRole: 'ASSERTION_METHOD', formatProfile: 'DATA_INTEGRITY_LDP', suiteIdentifier: 'eddsa-rdfc-2022' });
      keyId = key.keyId;
      publicKeyPem = key.publicKeyPem;
    }

    const credential: Record<string, unknown> = {
      '@context': [
        'https://www.w3.org/2018/credentials/v1',
        'https://www.w3.org/2018/credentials/examples/v1',
      ],
      id: credentialId,
      type: ['VerifiableCredential', input.type],
      issuer: input.issuer,
      issuanceDate: issuedAt.toISOString(),
      expirationDate: new Date(expires).toISOString(),
      ...(keyId ? { verificationMethod: `${keyId}`, issuerPublicKey: publicKeyPem } : {}),
      credentialSubject: {
        id: input.subjectDid,
        ...input.claims,
      },
    };

    const jwtPayload = {
      jti: credentialId,
      iss: input.issuer,
      sub: input.subjectDid,
      iat: Math.floor(issuedAt.getTime() / 1000),
      exp: Math.floor(expires / 1000),
      vc: credential,
    };

    if (!keyId || !this.kms) throw new Error('V1_KMS_NOT_CONFIGURED');
    const encodedHeader = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid: keyId })).toString('base64url');
    const encodedPayload = Buffer.from(JSON.stringify(jwtPayload)).toString('base64url');
    const signingInput = `${encodedHeader}.${encodedPayload}`;
    const jwtSignature = this.kms.signPayload(keyId, Buffer.from(signingInput));

    return { credential, jwt: `${signingInput}.${jwtSignature}` };
  }

  verifyJwt(jwt: string): { valid: boolean; credential?: Record<string, unknown>; errorCode?: string } {
    const parts = jwt.split('.');
    if (parts.length !== 3) return { valid: false, errorCode: 'INVALID_V1_JWT_FORMAT' };
    try {
      const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')) as { vc?: Record<string, unknown>; exp?: number };
      const credential = payload.vc;
      if (!credential) return { valid: false, errorCode: 'MISSING_V1_CREDENTIAL' };
      const publicKeyPem = credential.issuerPublicKey;
      if (typeof publicKeyPem !== 'string') return { valid: false, errorCode: 'MISSING_V1_PUBLIC_KEY' };
      const key = createPublicKey(publicKeyPem);
      const valid = verifySignature(null, Buffer.from(`${parts[0]}.${parts[1]}`), key, Buffer.from(parts[2], 'base64url'));
      if (!valid) return { valid: false, errorCode: 'INVALID_V1_SIGNATURE' };
      if (typeof payload.exp === 'number' && payload.exp <= Math.floor(Date.now() / 1000)) return { valid: false, errorCode: 'V1_CREDENTIAL_EXPIRED' };
      return { valid: true, credential };
    } catch {
      return { valid: false, errorCode: 'INVALID_V1_JWT' };
    }
  }

  verifyLegacyCredential(credential: Record<string, unknown>): { valid: boolean; errorCode?: string } {
    const context = credential['@context'];
    if (!Array.isArray(context) || !context.includes('https://www.w3.org/2018/credentials/v1')) {
      return { valid: false, errorCode: 'INVALID_V1_CONTEXT' };
    }
    const issuer = credential.issuer;
    const subject = (credential.credentialSubject as Record<string, unknown> | undefined)?.id;
    if (!issuer || !subject) return { valid: false, errorCode: 'INVALID_V1_SUBJECT_OR_ISSUER' };
    if (typeof credential.expirationDate === 'string' && Date.parse(credential.expirationDate) <= Date.now()) {
      return { valid: false, errorCode: 'V1_CREDENTIAL_EXPIRED' };
    }
    return { valid: true };
  }
}
