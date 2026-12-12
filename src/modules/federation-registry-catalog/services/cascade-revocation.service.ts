export interface CascadeRevocationResult {
  revokedCredentialIds: string[];
  flaggedHistoricalIds: string[];
  stateSyncTraceLineage: string;
}

export class CascadeRevocationService {
  constructor(private readonly prisma: any, private readonly publishEvent?: (queue: string, event: Record<string, unknown>) => Promise<void>) {}

  async executeCascadeRevocation(params: { rootSubjectIdentifier: string; authoritativeSource: string; reason: string; traceId: string }): Promise<CascadeRevocationResult> {
    const instances = await this.prisma.issuedCredentialInstance.findMany({
      where: { subjectIdentifier: params.rootSubjectIdentifier, status: 'ACTIVE' },
    });
    const revokedCredentialIds: string[] = [];
    const flaggedHistoricalIds: string[] = [];

    for (const instance of instances) {
      if (instance.immutableHistoricalState) {
        await this.prisma.issuedCredentialInstance.update({
          where: { credentialId: instance.credentialId },
          data: { status: 'ENTITY_INACTIVE_POST_ISSUANCE', revocationReason: `POST_ISSUANCE_UPSTREAM_INACTIVATION:${params.authoritativeSource}:${params.reason}` },
        });
        flaggedHistoricalIds.push(instance.credentialId);
      } else {
        await this.prisma.issuedCredentialInstance.update({
          where: { credentialId: instance.credentialId },
          data: { status: 'REVOKED', revocationReason: `CASCADE_REVOKED:${params.authoritativeSource}:${params.reason}` },
        });
        revokedCredentialIds.push(instance.credentialId);
      }
    }

    const lineage = `trace:${params.traceId}:src:${params.authoritativeSource}:revoked:${revokedCredentialIds.length}:historical:${flaggedHistoricalIds.length}`;
    await this.publishEvent?.('q.status.cascade', { rootSubjectIdentifier: params.rootSubjectIdentifier, revokedCredentialIds, flaggedHistoricalIds, stateSyncTraceLineage: lineage });
    return { revokedCredentialIds, flaggedHistoricalIds, stateSyncTraceLineage: lineage };
  }
}
