import { randomUUID } from 'node:crypto';

export class GatewayAuditService {
  constructor(private readonly prisma: any) {}

  async record(input: {
    traceId?: string;
    actorSub: string;
    eventType: string;
    httpMethod: string;
    routePath: string;
    statusCode: number;
    metadata?: Record<string, unknown>;
  }): Promise<{ id: string }> {
    const audit = await this.prisma.gatewayAuditEvent.create({
      data: {
        traceId: input.traceId ?? randomUUID(),
        actorSub: input.actorSub,
        eventType: input.eventType,
        httpMethod: input.httpMethod,
        routePath: input.routePath,
        statusCode: input.statusCode,
        metadataJson: input.metadata ?? {},
      },
    });
    return { id: audit.id };
  }
}
