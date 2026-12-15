import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { gzipSync, gunzipSync } from 'node:zlib';

export const DEFAULT_SHARD_CAPACITY_BITS = 131072;

export class ShardedStatusListService {
  private readonly allocatedIndices = new Map<string, Set<number>>();
  private readonly bitBuffers = new Map<string, Buffer>();
  private readonly prfSalt: Buffer;

  constructor(private readonly webhookSecret: string, saltHex?: string) {
    this.prfSalt = saltHex ? Buffer.from(saltHex, 'hex') : randomBytes(32);
  }

  allocatePseudoRandomIndex(shardId: string, credentialUuid: string, capacityBits = DEFAULT_SHARD_CAPACITY_BITS): number {
    let used = this.allocatedIndices.get(shardId);
    if (!used) {
      used = new Set<number>();
      this.allocatedIndices.set(shardId, used);
      this.bitBuffers.set(shardId, Buffer.alloc(capacityBits / 8));
    }
    for (let attempt = 0; attempt < 32; attempt++) {
      const candidate = createHmac('sha256', this.prfSalt).update(`${shardId}:${credentialUuid}:${attempt}`).digest().readUInt32BE(0) % capacityBits;
      if (!used.has(candidate)) {
        used.add(candidate);
        return candidate;
      }
    }
    throw new Error('SHARD_CAPACITY_EXHAUSTED');
  }

  setBit(shardId: string, index: number, revoked: boolean): string {
    const buffer = this.bitBuffers.get(shardId) ?? Buffer.alloc(DEFAULT_SHARD_CAPACITY_BITS / 8);
    this.bitBuffers.set(shardId, buffer);
    const byteIndex = Math.floor(index / 8);
    const bitOffset = 7 - (index % 8);
    if (revoked) buffer[byteIndex] |= 1 << bitOffset;
    else buffer[byteIndex] &= ~(1 << bitOffset);
    return gzipSync(buffer).toString('base64url');
  }

  isBitRevoked(encodedGzipBase64Url: string, index: number): boolean {
    const raw = gunzipSync(Buffer.from(encodedGzipBase64Url, 'base64url'));
    const byteIndex = Math.floor(index / 8);
    const bitOffset = 7 - (index % 8);
    return ((raw[byteIndex] >> bitOffset) & 1) === 1;
  }

  createCredentialStatus(params: { credentialId: string; statusPurpose: 'revocation' | 'suspension'; statusListIndex: number; statusListCredential: string }): Record<string, unknown> {
    return {
      id: `${params.credentialId}#status`,
      type: 'BitstringStatusListEntry',
      statusPurpose: params.statusPurpose,
      statusListIndex: String(params.statusListIndex),
      statusListCredential: params.statusListCredential,
    };
  }

  createStatusListCredential(params: { id: string; issuer: string; statusPurpose: 'revocation' | 'suspension'; encodedList: string }): Record<string, unknown> {
    return {
      '@context': ['https://www.w3.org/ns/credentials/v2'],
      id: params.id,
      type: ['VerifiableCredential', 'BitstringStatusListCredential'],
      issuer: params.issuer,
      validFrom: new Date().toISOString(),
      credentialSubject: {
        id: `${params.id}#list`,
        type: 'BitstringStatusList',
        statusPurpose: params.statusPurpose,
        encodedList: params.encodedList,
      },
    };
  }

  verifyWebhookSignature(rawPayload: string, providedHexSignature: string): boolean {
    const expected = createHmac('sha256', this.webhookSecret).update(rawPayload).digest();
    const provided = Buffer.from(providedHexSignature, 'hex');
    return expected.length === provided.length && timingSafeEqual(expected, provided);
  }
}
