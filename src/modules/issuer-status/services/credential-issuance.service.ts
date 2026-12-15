
export interface IssuanceRequest {
  credentialConfigurationId: string;
  issuerDid: string;
  subjectDid: string;
  claims: Record<string, unknown>;
  expiresAt: string;
}

export class CredentialIssuanceService {
  constructor(private readonly prisma: any) {}

  async createOffer(request: IssuanceRequest) {
    if (!request.credentialConfigurationId || !request.issuerDid || !request.subjectDid || !request.claims || !request.expiresAt) {
      throw new Error('INVALID_CREDENTIAL_OFFER');
    }
    const expires = Date.parse(request.expiresAt);
    if (!Number.isFinite(expires) || expires <= Date.now()) throw new Error('INVALID_CREDENTIAL_EXPIRY');

    throw new Error('VC2_SECURED_REPRESENTATION_REQUIRED');
  }
}
