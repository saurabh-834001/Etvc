export type IntegrationSourceStatus = 'PENDING' | 'PROCESSING' | 'COMPLETED' | 'REJECTED' | 'EXPIRED' | 'FAILED' | 'CANCELLED';

export interface IntegrationError {
  httpStatus: number;
  code: string;
  message: string;
  retryable: boolean;
  correlationId: string;
}

export interface IntegrationAdapter {
  readonly sourceId: string;
  readonly apiVersion: string;
  mapStatus(sourceStatus: string): IntegrationSourceStatus;
  mapError(sourceCode: string, correlationId: string, sourceMessage?: string): IntegrationError;
  verifyProof(payload: Record<string, unknown>, publicKey: string): Promise<boolean>;
}

export class IntegrationAdapterRegistry {
  private readonly adapters = new Map<string, IntegrationAdapter>();

  register(adapter: IntegrationAdapter): void {
    this.adapters.set(adapter.sourceId, adapter);
  }

  get(sourceId: string): IntegrationAdapter {
    const adapter = this.adapters.get(sourceId);
    if (!adapter) throw new Error(`INTEGRATION_ADAPTER_NOT_REGISTERED:${sourceId}`);
    return adapter;
  }

  has(sourceId: string): boolean {
    return this.adapters.has(sourceId);
  }
}
