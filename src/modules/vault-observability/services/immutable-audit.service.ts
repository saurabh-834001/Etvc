import { createHash } from 'node:crypto';

export interface AuditEntry { seqId: number; traceId: string; actorDid: string; action: string; payloadHash: string; previousHash: string; entryHash: string }

export class ImmutableAuditService {
  private readonly ledger: AuditEntry[] = [];
  constructor(private readonly prisma?: any) {}
  private static readonly GENESIS_HASH = '0'.repeat(64);

  append(traceId: string, actorDid: string, action: string, payload: Record<string, unknown>): AuditEntry {
    const seqId = this.ledger.length + 1;
    const previousHash = seqId === 1 ? ImmutableAuditService.GENESIS_HASH : this.ledger.at(-1)!.entryHash;
    const payloadHash = createHash('sha256').update(JSON.stringify(payload)).digest('hex');
    const entryHash = createHash('sha256').update(`${seqId}:${previousHash}:${traceId}:${actorDid}:${action}:${payloadHash}`).digest('hex');
    const entry = { seqId, traceId, actorDid, action, payloadHash, previousHash, entryHash };
    this.ledger.push(entry);
    return entry;
  }

  verifyLedgerIntegrity(): { intact: boolean; corruptedSeqId?: number } {
    let expectedPrevious = ImmutableAuditService.GENESIS_HASH;
    for (const entry of this.ledger) {
      if (entry.previousHash !== expectedPrevious) return { intact: false, corruptedSeqId: entry.seqId };
      const recomputed = createHash('sha256').update(`${entry.seqId}:${entry.previousHash}:${entry.traceId}:${entry.actorDid}:${entry.action}:${entry.payloadHash}`).digest('hex');
      if (recomputed !== entry.entryHash) return { intact: false, corruptedSeqId: entry.seqId };
      expectedPrevious = entry.entryHash;
    }
    return { intact: true };
  }

  async persist(entry: AuditEntry): Promise<void> {
    if (!this.prisma) throw new Error('AUDIT_PRISMA_STORE_NOT_CONFIGURED');
    await this.prisma.immutableAuditLog.create({ data: entry });
  }

  getEntries(): AuditEntry[] { return [...this.ledger]; }
}
