export interface DidHardeningResult {
  did: string;
  dnssec: 'not_verified' | 'verified';
  dane: 'not_verified' | 'verified';
  dnsOverHttps: boolean;
}

export class DidHardeningService {
  constructor(private readonly fetchImpl: typeof fetch = fetch) {}

  private async dnsQuery(name: string, type: 'SOA' | 'TLSA'): Promise<{ ad: boolean; answers: unknown[] }> {
    const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}&do=1`;
    const response = await this.fetchImpl(url, { headers: { accept: 'application/dns-json' } });
    if (!response.ok) throw new Error('DNS_OVER_HTTPS_QUERY_FAILED');
    const payload = await response.json() as { AD?: boolean; Answer?: unknown[] };
    return { ad: Boolean(payload.AD), answers: payload.Answer ?? [] };
  }

  async inspect(did: string): Promise<DidHardeningResult> {
    if (!/^did:web:[a-z0-9.-]+(?::[^:\s]+)*$/i.test(did)) throw new Error('UNSUPPORTED_DID_METHOD');
    const host = did.slice('did:web:'.length).split(':')[0];
    try {
      const soa = await this.dnsQuery(host, 'SOA');
      const dnssec = soa.ad && soa.answers.length > 0 ? 'verified' : 'not_verified';
      const tlsa = await this.dnsQuery(`_443._tcp.${host}`, 'TLSA');
      const dane = tlsa.answers.length > 0 ? 'verified' : 'not_verified';
      return { did, dnssec, dane, dnsOverHttps: true };
    } catch {
      return { did, dnssec: 'not_verified', dane: 'not_verified', dnsOverHttps: true };
    }
  }
}
