import { randomBytes, randomUUID, createHash } from 'node:crypto';

export interface CredentialOffer {
  credentialIssuer: string;
  credentialConfigurationIds: string[];
  grants: {
    'urn:ietf:params:oauth:grant-type:pre-authorized_code': {
      'pre-authorized_code': string;
      tx_code_required: boolean;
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
      credentialIssuer: params.credentialIssuer,
      credentialConfigurationIds: [params.credentialConfigurationId],
      grants: {
        'urn:ietf:params:oauth:grant-type:pre-authorized_code': {
          'pre-authorized_code': code,
          tx_code_required: Boolean(params.txCode),
        },
      },
    };
  }

  async exchange(code: string, txCode?: string): Promise<{ credentialConfigurationId: string; subjectDid: string }> {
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
