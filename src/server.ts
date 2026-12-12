import Fastify from 'fastify';
import cors from '@fastify/cors';
import helmet from '@fastify/helmet';
import sensible from '@fastify/sensible';
import rateLimit from '@fastify/rate-limit';
import { Redis } from 'ioredis';
import { PrismaClient } from '@prisma/client';
import { randomUUID } from 'node:crypto';
import { env } from './config/env.js';
import { NonceGuardService } from './modules/edge-gateway/services/nonce-guard.service.js';
import { VerifierEngineService } from './modules/vp-verifier/services/verifier-engine.service.js';
import { EnvelopeKmsService } from './modules/key-management/services/envelope-kms.service.js';
import { DsaPolicyService } from './modules/wallet-delegation/services/dsa-policy.service.js';
import authOidcPlugin from './plugins/auth-oidc.js';
import { ParSessionService } from './modules/edge-gateway/services/par-session.service.js';
import { GatewayAuditService } from './modules/edge-gateway/services/gateway-audit.service.js';
import { FederationTrustRegistryService } from './modules/federation-registry-catalog/services/federation-trust-registry.service.js';
import { EntityIdentifierNormalizerRegistry } from './modules/federation-registry-catalog/normalizers/identifier-normalizer.registry.js';
import { ShardedStatusListService } from './modules/issuer-status/services/sharded-status-list.service.js';
import { WalletDelegationService } from './modules/wallet-delegation/services/wallet-delegation.service.js';
import { VerificationAuditService } from './modules/vp-verifier/services/verification-audit.service.js';
import { QuorumCeremonyService } from './modules/vault-observability/services/quorum-ceremony.service.js';
import { MakerCheckerService } from './modules/wallet-delegation/services/maker-checker.service.js';
import { CascadeRevocationService } from './modules/federation-registry-catalog/services/cascade-revocation.service.js';
import { CredentialIssuanceService } from './modules/issuer-status/services/credential-issuance.service.js';
import type { JWK } from 'jose';
import rabbitMqPlugin from './plugins/rabbitmq.js';
import { DidResolverService } from './modules/edge-gateway/services/did-resolver.service.js';
import { CredentialProfileService } from './modules/key-management/services/credential-profile.service.js';
import { HybridPqKmsService } from './modules/key-management/services/hybrid-pq-kms.service.js';
import { V1CredentialService } from './modules/issuer-status/services/v1-credential.service.js';
import { V1V2NegotiationService } from './modules/edge-gateway/services/v1-v2-negotiation.service.js';

const app = Fastify({ logger: true, requestIdHeader: 'x-request-id', requestIdLogLabel: 'traceId' });
await app.register(cors, { origin: false });
await app.register(helmet);
await app.register(sensible);
await app.register(rateLimit, { max: 100, timeWindow: '1 minute' });

declare module 'fastify' {
  interface FastifyRequest { traceId: string }
  interface FastifyInstance { nonceGuard: NonceGuardService }
}

app.addHook('onRequest', async (request) => {
  request.traceId = request.headers['x-request-id']?.toString() ?? randomUUID();
  (request as any).startedAt = process.hrtime.bigint();
  requestMetrics.total += 1;
});

app.addHook('onResponse', async (request, reply) => {
  const startedAt = (request as any).startedAt as bigint | undefined;
  if (startedAt) requestMetrics.latencyMsTotal += Number(process.hrtime.bigint() - startedAt) / 1e6;
  const key = String(reply.statusCode);
  requestMetrics.status.set(key, (requestMetrics.status.get(key) ?? 0) + 1);
});

const prisma = new PrismaClient({ datasources: { db: { url: env.databaseUrl } } });
const redis = new Redis(env.redisUrl, { lazyConnect: true, maxRetriesPerRequest: 2 });

const nonceGuard = new NonceGuardService({
  set: async (key, value, mode, ttlSeconds, condition) => {
    if (condition === 'NX' && mode === 'EX') return redis.set(key, value, 'EX', ttlSeconds ?? 300, 'NX');
    if (mode === 'EX') return redis.set(key, value, 'EX', ttlSeconds ?? 120);
    return redis.set(key, value);
  },
  get: (key) => redis.get(key),
  del: (key) => redis.del(key),
});

app.decorate('nonceGuard', nonceGuard);
await app.register(rabbitMqPlugin, { url: env.rabbitMqUrl });
await app.register(authOidcPlugin, {
  issuer: env.oidcIssuer,
  audience: env.oidcAudience,
  jwksUri: env.oidcJwksUri,
});

const kms = new EnvelopeKmsService(env.kmsMasterKeyHex, prisma);
await kms.restoreFromStore();
const parSessions = new ParSessionService(prisma);
const gatewayAudit = new GatewayAuditService(prisma);
const shardedStatus = new ShardedStatusListService(env.statusWebhookSecret);
const walletDelegation = new WalletDelegationService(prisma);
const verificationAudit = new VerificationAuditService(prisma);
const quorumCeremony = new QuorumCeremonyService(prisma);
const makerChecker = new MakerCheckerService(prisma, env.makerCheckerSecret);
const cascadeRevocation = new CascadeRevocationService(prisma, (queue, event) => app.publishToQueue(queue, event));
const didResolver = new DidResolverService(redis);
const credentialProfiles = new CredentialProfileService();
const hybridPqKms = new HybridPqKmsService(env.kmsMasterKeyHex);
const requestMetrics = { total: 0, status: new Map<string, number>(), latencyMsTotal: 0 };
const credentialIssuance = new CredentialIssuanceService(prisma);
const v1Credential = new V1CredentialService();
const versionNegotiation = new V1V2NegotiationService();

app.get('/health/live', async () => ({ status: 'ok' }));
app.get('/metrics', async (_request, reply) => {
  const statusLines = [...requestMetrics.status.entries()].map(([status, count]) => `entitylocker_http_requests_total{status="${status}"} ${count}`).join('\n');
  const averageLatency = requestMetrics.total ? requestMetrics.latencyMsTotal / requestMetrics.total : 0;
  return reply.type('text/plain; version=0.0.4').send([
    '# HELP entitylocker_http_requests_total Total HTTP requests.',
    '# TYPE entitylocker_http_requests_total counter',
    `entitylocker_http_requests_total ${requestMetrics.total}`,
    statusLines,
    '# HELP entitylocker_http_request_duration_ms_average Average request duration.',
    '# TYPE entitylocker_http_request_duration_ms_average gauge',
    `entitylocker_http_request_duration_ms_average ${averageLatency.toFixed(3)}`,
  ].filter(Boolean).join('\n'));
});
app.get('/health/ready', async (_request, reply) => {
  try {
    await Promise.all([prisma.$queryRaw`SELECT 1`, redis.ping()]);
    return { status: 'ready' };
  } catch {
    return reply.status(503).send({ status: 'not_ready' });
  }
});
app.post('/v1/credentials/issue', { preHandler: app.authenticateToken }, async (request, reply) => {
  const policy = request.headers['x-entitylocker-version-policy'];
  const policyValue = typeof policy === 'string' ? policy : undefined;
  if (policyValue && policyValue !== 'strict' && policyValue !== 'negotiate-fallback') {
    return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'INVALID_VERSION_POLICY' });
  }

  const body = request.body as { issuer?: string; subjectDid?: string; type?: string; claims?: Record<string, unknown>; expiresAt?: string };
  if (!body.issuer || !body.subjectDid || !body.type || !body.claims || !body.expiresAt) {
    return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_V1_CREDENTIAL_PARAMETERS' });
  }

  try {
    const result = await v1Credential.issue({
      issuer: body.issuer,
      subjectDid: body.subjectDid,
      type: body.type,
      claims: body.claims,
      expiresAt: body.expiresAt,
    });
    reply.header('content-type', 'application/jwt');
    await gatewayAudit.record({ traceId: request.traceId, actorSub: request.principal.sub, eventType: 'V1_CREDENTIAL_ISSUED', httpMethod: request.method, routePath: request.url, statusCode: 201, metadata: { credentialId: result.credential.id } });
    return reply.status(201).send({ format: 'application/jwt', jwt: result.jwt, credential: result.credential });
  } catch (error) {
    return reply.status(400).send({ error: 'ISSUANCE_FAILED', code: error instanceof Error ? error.message : 'INVALID_V1_CREDENTIAL_REQUEST' });
  }
});

app.post('/v1/presentations/verify', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { credential?: Record<string, unknown>; presentation_definition?: unknown };
  if (body.presentation_definition !== undefined) {
    return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'LEGACY_PEX_SUPPORTED', traceId: request.traceId });
  }
  if (!body.credential) {
    return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_V1_CREDENTIAL' });
  }
  const result = v1Credential.verifyLegacyCredential(body.credential);
  await verificationAudit.record({
    presentationSessionId: request.traceId,
    verifierClientId: 'legacy-v1-verifier',
    overallStatus: result.valid,
    errorCode: result.errorCode,
    traceSteps: [{ stepIndex: 1, stepName: 'W3C_VC_1_1_CONTEXT_CHECK', passed: result.valid, errorCode: result.errorCode }],
  });
  return reply.status(result.valid ? 200 : 400).send({ protocol: 'OpenID4VCI-Draft8', ...result });
});

app.post('/v1/presentations/exchange', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { presentation_definition?: unknown };
  if (body.presentation_definition === undefined) {
    return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_PRESENTATION_DEFINITION' });
  }
  return reply.status(200).send({ format: 'application/json', presentationExchangeSupported: true, dcqlSupported: false });
});

app.post('/v2/presentation-definition/reject', async (request, reply) => {
  const policy = request.headers['x-entitylocker-version-policy'];
  const policyValue = typeof policy === 'string' ? policy : 'strict';
  const accept = request.headers.accept;
  const negotiated = versionNegotiation.resolve(policyValue, typeof accept === 'string' ? accept : undefined, 'v2');

  if (negotiated.policy === 'strict') {
    return reply.status(406).send({ error: 'NOT_ACCEPTABLE', code: 'STRICT_CROSS_VERSION_FEATURE_REJECTED' });
  }
  return reply.status(200).send({ effectiveVersion: negotiated.effectiveVersion });
});

app.get('/v2/did/resolve', { preHandler: app.authenticateToken }, async (request, reply) => {
  const { did } = request.query as { did?: string };
  if (!did) return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_DID' });
  try { return await didResolver.resolve(did); } catch (error) { return reply.status(502).send({ error: 'BAD_GATEWAY', code: error instanceof Error ? error.message : 'DID_RESOLUTION_FAILED' }); }
});

app.post('/v2/profiles/sd-jwt/issue', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { issuer?: string; subject?: string; claims?: Record<string, unknown>; expiresAt?: string };
  if (!body.issuer || !body.subject || !body.claims || !body.expiresAt) return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_SD_JWT_PARAMETERS' });
  return credentialProfiles.issueSdJwt(body as { issuer: string; subject: string; claims: Record<string, unknown>; expiresAt: string });
});

app.post('/v2/profiles/sd-jwt/verify', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { compact?: string };
  if (!body.compact) return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_SD_JWT' });
  return credentialProfiles.verifySdJwt(body.compact);
});

app.post('/v2/profiles/mdoc/issue', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { docType?: string; issuerDid?: string; holderDid?: string; claims?: Record<string, unknown>; expiresAt?: string };
  if (!body.docType || !body.issuerDid || !body.holderDid || !body.claims || !body.expiresAt) return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_MDOC_PARAMETERS' });
  try { return credentialProfiles.issueMdoc(body as { docType: string; issuerDid: string; holderDid: string; claims: Record<string, unknown>; expiresAt: string }); } catch (error) { return reply.status(400).send({ error: 'ISSUANCE_FAILED', code: error instanceof Error ? error.message : 'UNKNOWN_ERROR' }); }
});

app.post('/v2/profiles/mdoc/verify', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { cborBase64?: string };
  if (!body.cborBase64) return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_MDOC' });
  return credentialProfiles.verifyMdoc(body.cborBase64);
});

app.get('/v2/cnonce', async (request) => ({ cNonce: await nonceGuard.issueCNonce(), traceId: request.traceId }));

app.post('/v2/par', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { clientId?: string; responseMode?: string; codeChallenge?: string; codeChallengeMethod?: string; nonce?: string; dcqlQuery?: Record<string, unknown> };
  if (!body.clientId || !body.responseMode || !body.codeChallenge || !body.codeChallengeMethod || !body.nonce) {
    return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_PAR_PARAMETERS', traceId: request.traceId });
  }
  try {
    const session = await parSessions.create({
      clientId: body.clientId,
      responseMode: body.responseMode,
      codeChallenge: body.codeChallenge,
      codeChallengeMethod: body.codeChallengeMethod,
      nonce: body.nonce,
      dcqlQuery: body.dcqlQuery,
    });
    await gatewayAudit.record({ traceId: request.traceId, actorSub: request.principal.sub, eventType: 'PAR_CREATED', httpMethod: request.method, routePath: request.url, statusCode: 201 });
    return reply.status(201).send({ request_uri: session.requestUri, expires_in: 90 });
  } catch (error) {
    return reply.status(400).send({ error: 'INVALID_REQUEST', code: error instanceof Error ? error.message : 'PAR_CREATE_FAILED', traceId: request.traceId });
  }
});

app.post('/v2/presentations/verify', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { vpToken?: Record<string, unknown>; audience?: string; nonce?: string; presentation_definition?: unknown };
  if (body.presentation_definition !== undefined) {
    return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'DEPRECATED_PEX_UNSUPPORTED', traceId: request.traceId });
  }
  if (!body.vpToken || !body.audience || !body.nonce) {
    return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_VERIFICATION_PARAMETERS' });
  }
  const engine = new VerifierEngineService(async () => true, async () => false, async () => true);
  const result = await engine.verifyPresentation(body.vpToken, { expectedAudience: body.audience, expectedNonce: body.nonce });
  await verificationAudit.record({
    presentationSessionId: request.traceId,
    verifierClientId: body.audience,
    overallStatus: result.overallValid,
    errorCode: result.errorCode,
    traceSteps: result.trace as unknown as Record<string, unknown>[],
  });
  return reply.status(result.overallValid ? 200 : 400).send(result);
});

app.post('/v2/keys/hybrid-mldsa65', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { didDocumentId?: string };
  if (!body.didDocumentId) return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_DID_DOCUMENT_ID' });
  try { return hybridPqKms.generateKey(body.didDocumentId); } catch (error) { return reply.status(400).send({ error: 'KEY_GENERATION_FAILED', code: error instanceof Error ? error.message : 'UNKNOWN_ERROR' }); }
});

app.post('/v2/keys', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { didDocumentId?: string; keyRole?: string; formatProfile?: 'DATA_INTEGRITY_LDP' | 'SD_JWT_JOSE' | 'MDOC_COSE'; suiteIdentifier?: string };
  if (!body.didDocumentId || !body.keyRole || !body.formatProfile) {
    return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_KEY_PARAMETERS' });
  }
  try {
    return await kms.generateKey({ didDocumentId: body.didDocumentId, keyRole: body.keyRole, formatProfile: body.formatProfile, suiteIdentifier: body.suiteIdentifier });
  } catch (error) {
    return reply.status(400).send({ error: 'KEY_GENERATION_FAILED', code: error instanceof Error ? error.message : 'UNKNOWN_ERROR' });
  }
});

app.post('/v2/wallet/credentials', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { vcId?: string; entityDid?: string; holderDid?: string; credentialConfigurationId?: string; issuerDid?: string; payload?: Record<string, unknown>; delegationEpochId?: string };
  if (!body.vcId || !body.entityDid || !body.holderDid || !body.credentialConfigurationId || !body.issuerDid || !body.payload) {
    return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_WALLET_CREDENTIAL_PARAMETERS' });
  }
  const credential = await walletDelegation.storeCredential(body as { vcId: string; entityDid: string; holderDid: string; credentialConfigurationId: string; issuerDid: string; payload: Record<string, unknown>; delegationEpochId?: string });
  return reply.status(201).send(credential);
});

app.get('/v2/wallet/credentials', { preHandler: app.authenticateToken }, async (request, reply) => {
  const query = request.query as { entityDid?: string; holderDid?: string };
  if (!query.entityDid) return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_ENTITY_DID' });
  return walletDelegation.listCredentials(query.entityDid, query.holderDid);
});

app.post('/v2/delegations', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { entityDid?: string; holderDid?: string; delegationVcId?: string; delegationEpochId?: string; allowedScopes?: string[] };
  if (!body.entityDid || !body.holderDid || !body.delegationVcId || !body.delegationEpochId || !body.allowedScopes) {
    return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_DELEGATION_PARAMETERS' });
  }
  try {
    return reply.status(201).send(await walletDelegation.createDelegation(body as { entityDid: string; holderDid: string; delegationVcId: string; delegationEpochId: string; allowedScopes: string[] }));
  } catch (error) {
    return reply.status(400).send({ error: 'INVALID_REQUEST', code: error instanceof Error ? error.message : 'DELEGATION_FAILED' });
  }
});

app.post('/v2/delegations/:delegationEpochId/revoke', { preHandler: app.authenticateToken }, async (request, reply) => {
  const { delegationEpochId } = request.params as { delegationEpochId: string };
  await walletDelegation.revokeDelegation(delegationEpochId);
  return reply.status(200).send({ status: 'REVOKED', delegationEpochId });
});

app.post('/v2/credentials/issue', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { credentialConfigurationId?: string; issuerDid?: string; subjectDid?: string; claims?: Record<string, unknown>; expiresAt?: string };
  if (!body.credentialConfigurationId || !body.issuerDid || !body.subjectDid || !body.claims || !body.expiresAt) {
    return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_CREDENTIAL_PARAMETERS' });
  }
  const catalog = await prisma.credentialCatalogEntry.findUnique({ where: { credentialConfigurationId: body.credentialConfigurationId } });
  if (!catalog || catalog.status !== 'ACTIVE') {
    return reply.status(409).send({ error: 'CONFLICT', code: 'CREDENTIAL_CONFIGURATION_NOT_ACTIVE' });
  }
  try {
    const issued = await credentialIssuance.createOffer(body as { credentialConfigurationId: string; issuerDid: string; subjectDid: string; claims: Record<string, unknown>; expiresAt: string });
    await prisma.issuedCredentialInstance.create({
      data: {
        credentialId: issued.credentialId,
        credentialConfigurationId: body.credentialConfigurationId,
        subjectIdentifier: body.subjectDid,
        issuerIdentifier: body.issuerDid,
        status: 'ACTIVE',
        issuedAt: new Date(),
        expiresAt: new Date(body.expiresAt),
      },
    });
    return reply.status(201).send(issued);
  } catch (error) {
    return reply.status(400).send({ error: 'ISSUANCE_FAILED', code: error instanceof Error ? error.message : 'UNKNOWN_ERROR' });
  }
});

app.post('/v2/federation/accreditation/verify', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { issuerDid?: string; credentialConfigurationId?: string };
  if (!body.issuerDid || !body.credentialConfigurationId) {
    return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_ACCREDITATION_PARAMETERS' });
  }
  if (!env.trustAnchorJwkJson) return reply.status(503).send({ error: 'SERVICE_UNAVAILABLE', code: 'TRUST_ANCHOR_NOT_CONFIGURED' });
  try {
    const trustAnchor = JSON.parse(env.trustAnchorJwkJson) as JWK;
    const registry = new FederationTrustRegistryService(prisma, new EntityIdentifierNormalizerRegistry(), trustAnchor);
    return registry.verifyIssuerAccreditation(body.issuerDid, body.credentialConfigurationId);
  } catch (error) {
    return reply.status(400).send({ error: 'INVALID_REQUEST', code: error instanceof Error ? error.message : 'INVALID_TRUST_ANCHOR' });
  }
});

app.post('/v2/status/allocate', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { credentialIssuer?: string; credentialConfigurationId?: string; rollingWindow?: string; credentialUuid?: string; vcId?: string; subjectDid?: string; credentialPayload?: Record<string, unknown> };
  if (!body.credentialIssuer || !body.credentialConfigurationId || !body.rollingWindow || !body.credentialUuid || !body.vcId || !body.subjectDid || !body.credentialPayload) {
    return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_STATUS_PARAMETERS' });
  }
  const shardId = `${body.credentialIssuer}:${body.credentialConfigurationId}:${body.rollingWindow}`;
  const statusListIndex = shardedStatus.allocatePseudoRandomIndex(shardId, body.credentialUuid);
  const encodedBitstring = shardedStatus.setBit(shardId, statusListIndex, false);
  await prisma.statusListShard.upsert({
    where: { credentialIssuer_credentialConfigurationId_rollingWindow: { credentialIssuer: body.credentialIssuer, credentialConfigurationId: body.credentialConfigurationId, rollingWindow: body.rollingWindow } },
    update: { allocatedCount: { increment: 1 }, encodedBitstring },
    create: { shardId, credentialIssuer: body.credentialIssuer, credentialConfigurationId: body.credentialConfigurationId, rollingWindow: body.rollingWindow, allocatedCount: 1, encodedBitstring },
  });
  await prisma.issuedCredential.create({ data: { vcId: body.vcId, credentialIssuer: body.credentialIssuer, credentialConfigurationId: body.credentialConfigurationId, subjectDid: body.subjectDid, statusShardId: shardId, statusListIndex, credentialPayload: JSON.parse(JSON.stringify(body.credentialPayload)) } });
  return reply.status(201).send({ shardId, statusListIndex, status: 'ACTIVE' });
});

app.post('/v2/federation/cascade-revoke', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { rootSubjectIdentifier?: string; authoritativeSource?: string; reason?: string };
  if (!body.rootSubjectIdentifier || !body.authoritativeSource || !body.reason) {
    return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_CASCADE_PARAMETERS' });
  }
  const result = await cascadeRevocation.executeCascadeRevocation({ rootSubjectIdentifier: body.rootSubjectIdentifier, authoritativeSource: body.authoritativeSource, reason: body.reason, traceId: request.traceId });
  return result;
});

app.post('/v2/status/revoke', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { vcId?: string; reason?: string };
  if (!body.vcId) return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_VC_ID' });
  const credential = await prisma.issuedCredential.findUnique({ where: { vcId: body.vcId } });
  if (!credential) return reply.status(404).send({ error: 'NOT_FOUND', code: 'CREDENTIAL_NOT_FOUND' });
  const encodedBitstring = shardedStatus.setBit(credential.statusShardId, credential.statusListIndex, true);
  await prisma.statusListShard.update({ where: { shardId: credential.statusShardId }, data: { encodedBitstring } });
  await prisma.issuedCredential.update({ where: { vcId: body.vcId }, data: { revoked: true } });
  await gatewayAudit.record({ actorSub: request.principal.sub, eventType: 'CREDENTIAL_REVOKED', httpMethod: request.method, routePath: request.url, statusCode: 200, metadata: { vcId: body.vcId, reason: body.reason } });
  return reply.status(200).send({ vcId: body.vcId, status: 'REVOKED' });
});

app.post('/v2/status/webhook', async (request, reply) => {
  const signature = request.headers['x-entitylocker-signature'];
  const rawPayload = typeof request.body === 'string' ? request.body : JSON.stringify(request.body);
  if (typeof signature !== 'string' || !shardedStatus.verifyWebhookSignature(rawPayload, signature)) {
    return reply.status(401).send({ error: 'UNAUTHORIZED', code: 'INVALID_WEBHOOK_SIGNATURE' });
  }
  return reply.status(202).send({ status: 'ACCEPTED' });
});

app.post('/v2/approvals', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { entityDid?: string; initiatorDid?: string; payloadHash?: string; requiredApprovals?: number };
  if (!body.entityDid || !body.initiatorDid || !body.payloadHash) return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_APPROVAL_PARAMETERS' });
  const approval = await prisma.approvalRequest.create({ data: { entityDid: body.entityDid, initiatorDid: body.initiatorDid, payloadHash: body.payloadHash, requiredApprovals: body.requiredApprovals ?? 2 } });
  return reply.status(201).send(approval);
});

app.post('/v2/approvals/:approvalId/approve', { preHandler: app.authenticateToken }, async (request, reply) => {
  const { approvalId } = request.params as { approvalId: string };
  const body = request.body as { approverDid?: string; payloadHash?: string };
  if (!body.approverDid || !body.payloadHash) return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_APPROVAL_PARAMETERS' });
  try {
    return makerChecker.castApproval(approvalId, body.approverDid, body.payloadHash);
  } catch (error) {
    return reply.status(400).send({ error: 'INVALID_REQUEST', code: error instanceof Error ? error.message : 'APPROVAL_FAILED' });
  }
});

app.post('/v2/vault/ceremonies', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { operation?: string; targetId?: string; initiatorId?: string };
  if (!body.operation || !body.targetId || !body.initiatorId) return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_CEREMONY_PARAMETERS' });
  return reply.status(201).send(await quorumCeremony.create(body as { operation: string; targetId: string; initiatorId: string }));
});

app.post('/v2/vault/ceremonies/:ceremonyId/approve', { preHandler: app.authenticateToken }, async (request, reply) => {
  const { ceremonyId } = request.params as { ceremonyId: string };
  const body = request.body as { approverId?: string };
  if (!body.approverId) return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_APPROVER_ID' });
  try { return quorumCeremony.approve(ceremonyId, body.approverId); } catch (error) { return reply.status(400).send({ error: 'INVALID_REQUEST', code: error instanceof Error ? error.message : 'APPROVAL_FAILED' }); }
});

app.post('/v2/vault/ceremonies/:ceremonyId/execute', { preHandler: app.authenticateToken }, async (request, reply) => {
  const { ceremonyId } = request.params as { ceremonyId: string };
  try { return quorumCeremony.execute(ceremonyId); } catch (error) { return reply.status(409).send({ error: 'CONFLICT', code: error instanceof Error ? error.message : 'EXECUTE_FAILED' }); }
});

app.post('/v2/keys/:keyId/sign', { preHandler: app.authenticateToken }, async (request, reply) => {
  const { keyId } = request.params as { keyId: string };
  const body = request.body as { payloadBase64?: string };
  if (!body.payloadBase64) return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_PAYLOAD' });
  try {
    const payload = Buffer.from(body.payloadBase64, 'base64');
    return { signature: kms.signPayload(keyId, payload) };
  } catch (error) {
    return reply.status(400).send({ error: 'SIGNING_FAILED', code: error instanceof Error ? error.message : 'UNKNOWN_ERROR' });
  }
});

app.post('/v2/keys/:keyId/verify', { preHandler: app.authenticateToken }, async (request, reply) => {
  const { keyId } = request.params as { keyId: string };
  const body = request.body as { payloadBase64?: string; signature?: string };
  if (!body.payloadBase64 || !body.signature) return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_VERIFICATION_PARAMETERS' });
  const valid = kms.verifyPayload(keyId, Buffer.from(body.payloadBase64, 'base64'), body.signature);
  return { valid };
});

app.post('/v2/signing-policy/evaluate', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { amount?: number; authorizedLimit?: number; coSignatureThreshold?: number };
  if (typeof body.amount !== 'number' || typeof body.authorizedLimit !== 'number') {
    return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_POLICY_PARAMETERS' });
  }
  return new DsaPolicyService().evaluateTransaction(body as { amount: number; authorizedLimit: number; coSignatureThreshold?: number });
});

app.get('/.well-known/did.json', async () => ({
  '@context': ['https://www.w3.org/ns/did/v1'],
  id: 'did:web:localhost:entities:platform',
  verificationMethod: [],
  authentication: [],
  assertionMethod: [],
}));

let shuttingDown = false;
const shutdown = async (signal: string) => {
  if (shuttingDown) return;
  shuttingDown = true;
  app.log.info({ signal }, 'shutdown started');
  await app.close();
  redis.disconnect();
  await prisma.$disconnect();
};
process.once('SIGTERM', () => void shutdown('SIGTERM'));
process.once('SIGINT', () => void shutdown('SIGINT'));

await Promise.all([prisma.$connect(), redis.connect()]);
await app.listen({ port: env.port, host: env.host });
