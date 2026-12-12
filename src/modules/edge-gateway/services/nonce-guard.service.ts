import { randomBytes } from 'node:crypto';

interface ReplayStore {
  set(key: string, value: string, mode?: string, ttlSeconds?: number, condition?: string): Promise<string | null>;
  get(key: string): Promise<string | null>;
  del(key: string): Promise<number>;
}

export class NonceGuardService {
  constructor(private readonly store: ReplayStore) {}

  async issueCNonce(ttlSeconds = 120): Promise<string> {
    const nonce = randomBytes(24).toString('base64url');
    await this.store.set(`el:c_nonce:${nonce}`, 'ACTIVE', 'EX', ttlSeconds);
    return nonce;
  }

  async consumeCNonce(nonce: string): Promise<boolean> {
    if (!nonce) return false;
    const key = `el:c_nonce:${nonce}`;
    if (await this.store.get(key) !== 'ACTIVE') return false;
    return await this.store.del(key) === 1;
  }

  async consumeDpopJti(jti: string, ttlSeconds = 300): Promise<boolean> {
    if (!jti) return false;
    return await this.store.set(`el:dpop:jti:${jti}`, 'CONSUMED', 'EX', ttlSeconds, 'NX') === 'OK';
  }
}
