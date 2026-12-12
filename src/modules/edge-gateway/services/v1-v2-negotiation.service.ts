export type VersionPolicy = 'strict' | 'negotiate-fallback';

export class V1V2NegotiationService {
  resolve(policyHeader: string | undefined, acceptHeader: string | undefined, requestedVersion: 'v1' | 'v2'): {
    policy: VersionPolicy;
    effectiveVersion: 'v1' | 'v2';
  } {
    const policy: VersionPolicy = policyHeader === 'negotiate-fallback' ? 'negotiate-fallback' : 'strict';

    if (requestedVersion === 'v2') {
      if (policy === 'negotiate-fallback' && acceptHeader?.includes('application/json') && !acceptHeader.includes('application/vc+sd-jwt')) {
        return { policy, effectiveVersion: 'v1' };
      }
      return { policy, effectiveVersion: 'v2' };
    }

    return { policy, effectiveVersion: 'v1' };
  }

  assertCompatible(requestedVersion: 'v1' | 'v2', featureProfile: 'V1_LEGACY' | 'V2_MODERN', policyHeader: string | undefined): void {
    if (policyHeader === 'strict' && requestedVersion !== (featureProfile === 'V1_LEGACY' ? 'v1' : 'v2')) {
      const error = new Error('CROSS_VERSION_FEATURE_EXECUTION_DENIED');
      (error as Error & { statusCode: number }).statusCode = 406;
      throw error;
    }
  }
}
