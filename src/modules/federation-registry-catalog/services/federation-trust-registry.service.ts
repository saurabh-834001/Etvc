import { createHash } from 'node:crypto';
import { jwtVerify, importJWK, type JWK } from 'jose';
import { EntityIdentifierNormalizerRegistry } from '../normalizers/identifier-normalizer.registry.js';

export interface AccreditationResult {
  isAccredited: boolean;
  resolvedCanonicalEntityIdentifier: string;
  entityType?: string;
  trustRegistryVersionId?: string;
  entitySnapshotHash?: string;
  failureReason?: string;
}

export class FederationTrustRegistryService {
  constructor(private readonly prisma: any, private readonly normalizer: EntityIdentifierNormalizerRegistry, private readonly trustAnchorPublicJwk: JWK) {}

  async verifyTrustMark(trustMarkJwt: string, expectedSub: string): Promise<{ verified: boolean; failureReason?: string }> {
    try {
      const key = await importJWK(this.trustAnchorPublicJwk, this.trustAnchorPublicJwk.alg ?? 'EdDSA');
      const { payload } = await jwtVerify(trustMarkJwt, key, { algorithms: ['EdDSA', 'ES256'] });
      if (payload.sub !== expectedSub) return { verified: false, failureReason: 'Trust Mark subject mismatch' };
      return { verified: true };
    } catch (error) {
      return { verified: false, failureReason: `Cryptographic verification failed: ${error instanceof Error ? error.message : 'invalid_jwt'}` };
    }
  }

  async verifyIssuerAccreditation(rawIssuerId: string, credentialConfigurationId: string): Promise<AccreditationResult> {
    const canonicalId = this.normalizer.normalize(rawIssuerId);
    const catalog = await this.prisma.credentialCatalogEntry.findUnique({ where: { credentialConfigurationId } });
    if (!catalog || catalog.status !== 'ACTIVE') {
      return { isAccredited: false, resolvedCanonicalEntityIdentifier: canonicalId, failureReason: `Credential configuration ${credentialConfigurationId} is not ACTIVE` };
    }

    const entry = await this.prisma.federationTrustRegistryEntry.findFirst({
      where: { OR: [{ entityIdentifier: canonicalId }, { identifierAliases: { has: canonicalId } }] },
    });
    if (!entry || entry.status !== 'ACTIVE') {
      return { isAccredited: false, resolvedCanonicalEntityIdentifier: canonicalId, failureReason: 'Entity not found or not ACTIVE in Federation Trust Registry' };
    }
    if (!entry.authorizedConfigs.includes(credentialConfigurationId)) {
      return { isAccredited: false, resolvedCanonicalEntityIdentifier: entry.entityIdentifier, failureReason: `Entity ${entry.entityIdentifier} is not accredited for credential configuration ${credentialConfigurationId}` };
    }

    const trustMark = await this.verifyTrustMark(entry.trustMarkJwt, entry.entityIdentifier);
    if (!trustMark.verified) {
      return { isAccredited: false, resolvedCanonicalEntityIdentifier: entry.entityIdentifier, failureReason: trustMark.failureReason };
    }

    return {
      isAccredited: true,
      resolvedCanonicalEntityIdentifier: entry.entityIdentifier,
      entityType: entry.entityType,
      trustRegistryVersionId: entry.trustRegistryVersionId,
      entitySnapshotHash: createHash('sha256').update(JSON.stringify(entry.entityConfiguration)).digest('hex'),
    };
  }
}
