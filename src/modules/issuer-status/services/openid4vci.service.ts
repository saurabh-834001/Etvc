import { randomBytes, randomUUID, createHash } from 'node:crypto';

export interface CredentialOffer {
  credential_issuer: string;
  credential_configuration_ids: string[];
  grants: {
    'urn:ietf:params:oauth:grant-type:pre-authorized_code': {
      'pre-authorized_code': string;
      tx_code?: {
        input_mode: 'numeric' | 'text';
        length?: number;
        description?: string;
      };
    };
  };
}

export class OpenId4VciService {
  private readonly offers = new Map<string, { credentialConfigurationId: string; subjectDid: string; expiresAt: number; txCodeHash?: string; consumed: boolean }>();

  constructor(private readonly prisma?: any) {}

  async createOffer(params: { credentialIssuer: string; credentialConfigurationId: string; subjectDid: string; txCode?: string; ttlSeconds?: number }): Promise<CredentialOffer> {
    if (!params.credentialIssuer || !params.credentialConfigurationId || !params.subjectDid) throw new Error('INVALID_CREDENTIAL_OFFER');
    const code = randomBytes(32).toString('base64url');
    const txCodeHash = params.txCode ? createHash('sha256').update(params.txCode).digest('hex') : undefined;
    const record = {
      credentialConfigurationId: params.credentialConfigurationId,
      subjectDid: params.subjectDid,
      expiresAt: Date.now() + (params.ttlSeconds ?? 300) * 1000,
      txCodeHash,
      consumed: false,
    };
    this.offers.set(code, record);

    if (this.prisma) {
      await this.prisma.parAuthorizationSession.create({
        data: {
          requestUri: `urn:ietf:params:oauth:pre-authorized-code:${code}`,
          clientId: params.credentialIssuer,
          responseMode: 'credential',
          codeChallenge: randomUUID(),
          codeChallengeMethod: 'NONE',
          nonce: randomUUID(),
          dcqlQueryJson: { credentialConfigurationId: params.credentialConfigurationId, subjectDid: params.subjectDid, txCodeHash },
          expiresAt: new Date(record.expiresAt),
        },
      });
    }

    return {
      credential_issuer: params.credentialIssuer,
      credential_configuration_ids: [params.credentialConfigurationId],
      grants: {
        'urn:ietf:params:oauth:grant-type:pre-authorized_code': {
          'pre-authorized_code': code,
          ...(params.txCode ? { tx_code: { input_mode: 'numeric' as const, length: params.txCode.length } } : {}),
        },
      },
    };
  }

  async exchange(code: string, txCode?: string): Promise<{ credentialConfigurationId: string; subjectDid: string }> {
    if (this.prisma) {
      const stored = await this.prisma.parAuthorizationSession.findUnique({ where: { requestUri: `urn:ietf:params:oauth:pre-authorized-code:${code}` } });
      if (!stored || stored.consumedAt || stored.expiresAt <= new Date()) throw new Error('PRE_AUTHORIZED_CODE_INVALID_EXPIRED_OR_CONSUMED');
      const data = stored.dcqlQueryJson as { credentialConfigurationId: string; subjectDid: string; txCodeHash?: string };
      if (data.txCodeHash) {
        if (!txCode || createHash('sha256').update(txCode).digest('hex') !== data.txCodeHash) throw new Error('INVALID_TRANSACTION_CODE');
      }
      const claimed = await this.prisma.parAuthorizationSession.updateMany({
        where: { requestUri: `urn:ietf:params:oauth:pre-authorized-code:${code}`, consumedAt: null, expiresAt: { gt: new Date() } },
        data: { consumedAt: new Date() },
      });
      if (claimed.count !== 1) throw new Error('PRE_AUTHORIZED_CODE_INVALID_OR_CONSUMED');
      return { credentialConfigurationId: data.credentialConfigurationId, subjectDid: data.subjectDid };
    }

    const record = this.offers.get(code);
    if (!record || record.consumed) throw new Error('PRE_AUTHORIZED_CODE_INVALID_OR_CONSUMED');
    if (record.expiresAt <= Date.now()) throw new Error('PRE_AUTHORIZED_CODE_EXPIRED');
    if (record.txCodeHash) {
      if (!txCode || createHash('sha256').update(txCode).digest('hex') !== record.txCodeHash) throw new Error('INVALID_TRANSACTION_CODE');
    }
    record.consumed = true;
    return { credentialConfigurationId: record.credentialConfigurationId, subjectDid: record.subjectDid };
  }
}
