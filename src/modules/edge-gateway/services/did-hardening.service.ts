export interface DidHardeningResult {
  did: string;
  dnssec: 'not_verified' | 'verified';
  dane: 'not_verified' | 'verified';
  dnsOverHttps: boolean;
}

export class DidHardeningService {
  async inspect(did: string): Promise<DidHardeningResult> {
    if (!/^did:web:[a-z0-9.-]+(?::[^:\s]+)*$/i.test(did)) throw new Error('UNSUPPORTED_DID_METHOD');
    return { did, dnssec: 'not_verified', dane: 'not_verified', dnsOverHttps: true };
  }
}
