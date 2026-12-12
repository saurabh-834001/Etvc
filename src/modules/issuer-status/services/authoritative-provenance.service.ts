export interface UpstreamValidationResult {
  valid: boolean;
  claims?: Record<string, unknown>;
  errorCode?: string;
}

export interface IAuthoritativeSourceAdapter {
  readonly sourceId: string;
  verifyLiveEntityState(subjectDid: string, registrationId: string): Promise<UpstreamValidationResult>;
}

export class AuthoritativeProvenanceService {
  private readonly adapters = new Map<string, IAuthoritativeSourceAdapter>();

  registerAdapter(adapter: IAuthoritativeSourceAdapter): void {
    this.adapters.set(adapter.sourceId, adapter);
  }

  async validateFailClosed(sourceId: string, subjectDid: string, registrationId: string): Promise<UpstreamValidationResult> {
    const adapter = this.adapters.get(sourceId);
    if (!adapter) return { valid: false, errorCode: 'UPSTREAM_ADAPTER_NOT_REGISTERED' };
    try {
      const result = await adapter.verifyLiveEntityState(subjectDid, registrationId);
      if (!result.valid) return { valid: false, errorCode: result.errorCode ?? 'UPSTREAM_VALIDATION_REJECTED' };
      return result;
    } catch {
      return { valid: false, errorCode: 'UPSTREAM_SOURCE_UNAVAILABLE' };
    }
  }
}
