import { createHash, randomUUID } from 'node:crypto';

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

    const job = await this.prisma.issuanceJob.create({
      data: { status: 'PENDING', totalItems: 1, succeeded: 0, failed: 0, diagnostics: {} },
    });
    const credentialId = `urn:uuid:${randomUUID()}`;
    const vc = {
      '@context': ['https://www.w3.org/ns/credentials/v2'],
      id: credentialId,
      type: ['VerifiableCredential', request.credentialConfigurationId],
      issuer: request.issuerDid,
      validFrom: new Date().toISOString(),
      validUntil: new Date(expires).toISOString(),
      credentialSubject: { id: request.subjectDid, ...request.claims },
      credentialHash: createHash('sha256').update(JSON.stringify(request)).digest('hex'),
    };

    await this.prisma.issuanceJob.update({
      where: { id: job.id },
      data: { status: 'COMPLETED', succeeded: 1, diagnostics: { credentialId } },
    });

    return {
      issuanceJobId: job.id,
      credentialId,
      credentialOffer: {
        credential_issuer: request.issuerDid,
        credential_configuration_ids: [request.credentialConfigurationId],
        grants: {},
      },
      credential: vc,
    };
  }
}
