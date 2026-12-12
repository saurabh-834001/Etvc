import { createHash } from 'node:crypto';

export interface ResolvedDidDocument {
  did: string;
  document: Record<string, unknown>;
  resolvedAt: string;
  source: 'cache' | 'did_web_https';
}

export class DidResolverService {
  constructor(private readonly redis: any, private readonly fetchImpl: typeof fetch = fetch) {}

  private getHostAndPath(did: string): URL {
    const match = /^did:web:([^:]+)((?::[^:]+)*)$/.exec(did);
    if (!match) throw new Error('UNSUPPORTED_DID_METHOD');
    const host = decodeURIComponent(match[1]).replace(/%3A/g, ':');
    const path = match[2] ? match[2].slice(1).split(':').map(decodeURIComponent).join('/') : '';
    return new URL(path ? `https://${host}/${path}/did.json` : `https://${host}/.well-known/did.json`);
  }

  async resolve(did: string, ttlSeconds = 300): Promise<ResolvedDidDocument> {
    const cacheKey = `el:did:${createHash('sha256').update(did).digest('hex')}`;
    const cached = await this.redis.get(cacheKey);
    if (cached) {
      return { did, document: JSON.parse(cached), resolvedAt: new Date().toISOString(), source: 'cache' };
    }

    const url = this.getHostAndPath(did);
    const response = await this.fetchImpl(url, { headers: { accept: 'application/did+ld+json, application/did+json' } });
    if (!response.ok) throw new Error(`DID_RESOLUTION_FAILED:${response.status}`);
    const document = await response.json() as Record<string, unknown>;
    if (document.id !== did) throw new Error('DID_DOCUMENT_ID_MISMATCH');
    await this.redis.set(cacheKey, JSON.stringify(document), 'EX', ttlSeconds);
    return { did, document, resolvedAt: new Date().toISOString(), source: 'did_web_https' };
  }

  async invalidate(did: string): Promise<void> {
    const cacheKey = `el:did:${createHash('sha256').update(did).digest('hex')}`;
    await this.redis.del(cacheKey);
  }
}
