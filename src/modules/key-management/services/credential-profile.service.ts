import { createHash, randomBytes } from 'node:crypto';
import { SignJWT, jwtVerify, decodeJwt, generateKeyPair, importJWK } from 'jose';
import { encode, decode } from 'cbor-x';

export type CredentialProfile = 'SD_JWT_JOSE' | 'MDOC_COSE' | 'DATA_INTEGRITY_LDP';

export class CredentialProfileService {
  async issueSdJwt(params: {
    issuer: string;
    subject: string;
    claims: Record<string, unknown>;
    expiresAt: string;
    vct?: string;
    cnfJwk?: Record<string, unknown>;
  }): Promise<{ format: 'vc+sd-jwt'; compact: string; disclosures: string[]; issuerJwk: Record<string, unknown> }> {
    const { privateKey, publicKey } = await generateKeyPair('EdDSA');
    const disclosures = Object.entries(params.claims).map(([name, value]) => {
      const salt = randomBytes(16).toString('base64url');
      const digest = createHash('sha256').update(JSON.stringify([salt, name, value])).digest('base64url');
      return `${digest}~${Buffer.from(JSON.stringify([salt, name, value])).toString('base64url')}`;
    });

    const expiresAtEpoch = Math.floor(Date.parse(params.expiresAt) / 1000);
    if (!Number.isFinite(expiresAtEpoch) || expiresAtEpoch <= Math.floor(Date.now() / 1000)) {
      throw new Error('INVALID_SD_JWT_EXPIRY');
    }

    if (!params.vct) throw new Error('MISSING_SD_JWT_VCT');
    const issuerJwk = await publicKeyToJwk(publicKey);
    const holderJwk = params.cnfJwk ?? issuerJwk;
    const compact = await new SignJWT({
      iss: params.issuer,
      sub: params.subject,
      vct: params.vct,
      _sd_alg: 'sha-256',
      cnf: { jwk: holderJwk },
      _sd: disclosures.map((item) => item.split('~')[0]),
    })
      .setProtectedHeader({ alg: 'EdDSA', typ: 'vc+sd-jwt' })
      .setIssuedAt()
      .setExpirationTime(expiresAtEpoch)
      .sign(privateKey);

    return { format: 'vc+sd-jwt', compact: `${compact}~${disclosures.join('~')}`, disclosures, issuerJwk };
  }

  async verifySdJwt(compact: string, issuerJwk?: Record<string, unknown>): Promise<{ valid: boolean; payload?: Record<string, unknown>; errorCode?: string }> {
    const separator = compact.indexOf('~');
    if (separator < 0) return { valid: false, errorCode: 'MISSING_DISCLOSURES_OR_SIGNATURE' };
    const jwt = compact.slice(0, separator);
    try {
      const unverified = decodeJwt(jwt);
      if (typeof unverified.vct !== 'string' || unverified.vct.length === 0) return { valid: false, errorCode: 'MISSING_SD_JWT_VCT' };
      if (unverified._sd_alg !== 'sha-256') return { valid: false, errorCode: 'UNSUPPORTED_SD_ALGORITHM' };
      const cnf = unverified.cnf as { jwk?: Record<string, unknown> } | undefined;
      if (!cnf?.jwk) return { valid: false, errorCode: 'MISSING_HOLDER_JWK' };
      const verificationJwk = issuerJwk ?? cnf.jwk;
      const key = await importJWK(verificationJwk, 'EdDSA');
      const { payload } = await jwtVerify(jwt, key, { algorithms: ['EdDSA'] });
      const disclosureParts = compact.slice(separator + 1).split('~').filter(Boolean);
      for (let index = 0; index < disclosureParts.length; index += 2) {
        const disclosedDigest = disclosureParts[index];
        const disclosure = disclosureParts[index + 1];
        if (!disclosure) return { valid: false, errorCode: 'INVALID_SD_DISCLOSURE' };
        const decoded = Buffer.from(disclosure, 'base64url').toString('utf8');
        let parsed: unknown;
        try { parsed = JSON.parse(decoded); } catch { return { valid: false, errorCode: 'INVALID_SD_DISCLOSURE' }; }
        if (!Array.isArray(parsed) || parsed.length !== 3) return { valid: false, errorCode: 'INVALID_SD_DISCLOSURE' };
        const digest = createHash('sha256').update(JSON.stringify(parsed)).digest('base64url');
        const disclosedDigests = payload._sd as string[] | undefined;
        if (digest !== disclosedDigest || !disclosedDigests?.includes(digest)) return { valid: false, errorCode: 'SD_DISCLOSURE_DIGEST_MISMATCH' };
      }
      const exp = typeof payload.exp === 'number' ? payload.exp : 0;
      if (exp <= Math.floor(Date.now() / 1000)) return { valid: false, errorCode: 'CREDENTIAL_EXPIRED' };
      return { valid: true, payload: payload as Record<string, unknown> };
    } catch {
      return { valid: false, errorCode: 'INVALID_SD_JWT' };
    }
  }

  issueMdoc(params: { docType: string; issuerDid: string; holderDid: string; claims: Record<string, unknown>; expiresAt: string }): { format: 'mso_mdoc'; cborBase64: string } {
    const expires = Date.parse(params.expiresAt);
    if (!Number.isFinite(expires) || expires <= Date.now()) throw new Error('INVALID_MDOC_EXPIRY');
    const envelope = encode({
      version: '1.0',
      docType: params.docType,
      issuerDid: params.issuerDid,
      holderDid: params.holderDid,
      claims: params.claims,
      validUntilEpoch: Math.floor(expires / 1000),
      issuedAtEpoch: Math.floor(Date.now() / 1000),
    });
    return { format: 'mso_mdoc', cborBase64: Buffer.from(envelope).toString('base64') };
  }

  verifyMdoc(cborBase64: string): { valid: boolean; envelope?: Record<string, unknown>; errorCode?: string } {
    try {
      const envelope = decode(Buffer.from(cborBase64, 'base64')) as Record<string, unknown>;
      if (envelope.version !== '1.0' || typeof envelope.docType !== 'string') return { valid: false, errorCode: 'INVALID_MDOC_STRUCTURE' };
      if (typeof envelope.validUntilEpoch !== 'number' || envelope.validUntilEpoch <= Math.floor(Date.now() / 1000)) {
        return { valid: false, errorCode: 'CREDENTIAL_EXPIRED' };
      }
      return { valid: false, errorCode: 'MDOC_COSE_SIGNATURE_REQUIRED' };
    } catch {
      return { valid: false, errorCode: 'INVALID_MDOC_CBOR' };
    }
  }
}

async function publicKeyToJwk(publicKey: unknown): Promise<Record<string, unknown>> {
  const { exportJWK } = await import('jose');
  return await exportJWK(publicKey as Parameters<typeof exportJWK>[0]);
}
