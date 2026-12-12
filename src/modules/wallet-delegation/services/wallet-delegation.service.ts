export class WalletDelegationService {
  constructor(private readonly prisma: any) {}

  async storeCredential(input: {
    vcId: string;
    entityDid: string;
    holderDid: string;
    credentialConfigurationId: string;
    issuerDid: string;
    payload: Record<string, unknown>;
    delegationEpochId?: string;
  }) {
    return this.prisma.walletCredential.upsert({
      where: { vcId: input.vcId },
      update: { status: 'ACTIVE', payload: input.payload, delegationEpochId: input.delegationEpochId },
      create: input,
    });
  }

  async createDelegation(input: {
    entityDid: string;
    holderDid: string;
    delegationVcId: string;
    delegationEpochId: string;
    allowedScopes: string[];
  }) {
    if (!input.allowedScopes.length) throw new Error('DELEGATION_REQUIRES_SCOPE');
    return this.prisma.delegationRecord.create({ data: input });
  }

  async revokeDelegation(delegationEpochId: string) {
    await this.prisma.delegationRecord.updateMany({
      where: { delegationEpochId, status: 'ACTIVE' },
      data: { status: 'REVOKED' },
    });
  }

  async listCredentials(entityDid: string, holderDid?: string) {
    return this.prisma.walletCredential.findMany({
      where: { entityDid, ...(holderDid ? { holderDid } : {}) },
      orderBy: { createdAt: 'desc' },
    });
  }
}
