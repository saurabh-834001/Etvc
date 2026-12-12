export class VerificationAuditService {
  constructor(private readonly prisma: any) {}

  async record(input: {
    presentationSessionId: string;
    parentSessionId?: string;
    delegationEpochId?: string;
    verifierClientId: string;
    overallStatus: boolean;
    errorCode?: string;
    traceSteps: Record<string, unknown>[];
  }) {
    return this.prisma.verificationAuditRecord.create({
      data: {
        presentationSessionId: input.presentationSessionId,
        parentSessionId: input.parentSessionId,
        delegationEpochId: input.delegationEpochId,
        verifierClientId: input.verifierClientId,
        overallStatus: input.overallStatus,
        errorCode: input.errorCode,
        traceSteps: input.traceSteps,
      },
    });
  }
}
