import { randomUUID, generateKeyPairSync, sign } from 'node:crypto';

export interface V1CredentialInput {
  issuer: string;
  subjectDid: string;
  type: string;
  claims: Record<string, unknown>;
  expiresAt: string;
}

export class V1CredentialService {
  async issue(input: V1CredentialInput): Promise<{ credential: Record<string, unknown>; jwt: string }> {
    const expires = Date.parse(input.expiresAt);
    if (!input.issuer || !input.subjectDid || !input.claims || !Number.isFinite(expires) || expires <= Date.now()) {
      throw new Error('INVALID_V1_CREDENTIAL_REQUEST');
    }

    const credentialId = `urn:uuid:${randomUUID()}`;
    const issuedAt = new Date();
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
      credentialSubject: {
        id: input.subjectDid,
        ...input.claims,
      },
    };

    const { privateKey } = generateKeyPairSync('ed25519');

    const jwtPayload = {
      jti: credentialId,
      iss: input.issuer,
      sub: input.subjectDid,
      iat: Math.floor(issuedAt.getTime() / 1000),
      exp: Math.floor(expires / 1000),
      vc: credential,
    };

    const encodedHeader = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT' })).toString('base64url');
    const encodedPayload = Buffer.from(JSON.stringify(jwtPayload)).toString('base64url');
    const signingInput = `${encodedHeader}.${encodedPayload}`;
    const jwtSignature = sign(null, Buffer.from(signingInput), privateKey).toString('base64url');

    return { credential, jwt: `${signingInput}.${jwtSignature}` };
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
