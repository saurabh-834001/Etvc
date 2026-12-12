import { createHmac, timingSafeEqual } from 'node:crypto';

export class MakerCheckerService {
  constructor(private readonly prisma: any, private readonly executionSecretKey: string) {
    if (!executionSecretKey || Buffer.byteLength(executionSecretKey, 'utf8') < 32) throw new Error('ERR_INVALID_EXECUTION_SECRET_KEY');
  }

  private signExecutionToken(approvalId: string, payloadHash: string): string {
    return createHmac('sha256', this.executionSecretKey).update(`${approvalId}:${payloadHash}`).digest('hex');
  }

  verifyExecutionToken(approvalId: string, payloadHash: string, token: string): boolean {
    const expected = Buffer.from(this.signExecutionToken(approvalId, payloadHash), 'hex');
    const provided = Buffer.from(token, 'hex');
    return expected.length === provided.length && timingSafeEqual(expected, provided);
  }

  async castApproval(approvalId: string, approverDid: string, payloadHash: string): Promise<{ status: string; executionToken?: string }> {
    const request = await this.prisma.approvalRequest.findUnique({ where: { id: approvalId } });
    if (!request) throw new Error('APPROVAL_REQUEST_NOT_FOUND');
    if (request.initiatorDid === approverDid) throw new Error('ERR_SELF_APPROVAL_FORBIDDEN');
    if (request.approverDids.includes(approverDid)) throw new Error('ERR_DUPLICATE_APPROVAL');
    const approverDids = [...request.approverDids, approverDid];
    const approved = approverDids.length >= request.requiredApprovals;
    await this.prisma.approvalRequest.update({
      where: { id: approvalId },
      data: { approverDids, currentApprovals: approverDids.length, status: approved ? 'APPROVED' : 'PENDING' },
    });
    return approved
      ? { status: 'APPROVED', executionToken: this.signExecutionToken(approvalId, payloadHash) }
      : { status: 'PENDING' };
  }
}
