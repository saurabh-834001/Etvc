export class QuorumCeremonyService {
  constructor(private readonly prisma: any) {}

  async create(input: { operation: string; targetId: string; initiatorId: string }) {
    if (!input.operation || !input.targetId || !input.initiatorId) throw new Error('INVALID_CEREMONY_REQUEST');
    return this.prisma.vaultQuorumCeremony.create({
      data: { operation: input.operation, targetId: input.targetId, initiatorId: input.initiatorId, status: 'PENDING' },
    });
  }

  async approve(ceremonyId: string, approverId: string) {
    const ceremony = await this.prisma.vaultQuorumCeremony.findUnique({ where: { ceremonyId } });
    if (!ceremony) throw new Error('CEREMONY_NOT_FOUND');
    if (ceremony.status !== 'PENDING') throw new Error('CEREMONY_NOT_PENDING');
    if (approverId === ceremony.initiatorId) throw new Error('ERR_INITIATOR_CANNOT_APPROVE');
    if (approverId === ceremony.approver1Id || approverId === ceremony.approver2Id) throw new Error('ERR_DUPLICATE_CUSTODIAN_APPROVAL');

    if (!ceremony.approver1Id) {
      return this.prisma.vaultQuorumCeremony.update({ where: { ceremonyId }, data: { approver1Id: approverId, status: 'PENDING' } });
    }
    if (!ceremony.approver2Id) {
      return this.prisma.vaultQuorumCeremony.update({ where: { ceremonyId }, data: { approver2Id: approverId, status: 'APPROVED' } });
    }
    throw new Error('CEREMONY_ALREADY_APPROVED');
  }

  async execute(ceremonyId: string) {
    const ceremony = await this.prisma.vaultQuorumCeremony.findUnique({ where: { ceremonyId } });
    if (!ceremony) throw new Error('CEREMONY_NOT_FOUND');
    if (ceremony.status !== 'APPROVED') throw new Error('QUORUM_NOT_MET');
    return this.prisma.vaultQuorumCeremony.update({
      where: { ceremonyId },
      data: { status: 'EXECUTED', executedAt: new Date() },
    });
  }

  async reject(ceremonyId: string, approverId: string) {
    const ceremony = await this.prisma.vaultQuorumCeremony.findUnique({ where: { ceremonyId } });
    if (!ceremony) throw new Error('CEREMONY_NOT_FOUND');
    if (approverId === ceremony.initiatorId) throw new Error('ERR_INITIATOR_CANNOT_REJECT');
    return this.prisma.vaultQuorumCeremony.update({ where: { ceremonyId }, data: { status: 'REJECTED' } });
  }
}
