import Fastify from 'fastify';
import cors from '@fastify/cors';
import helmet from '@fastify/helmet';
import sensible from '@fastify/sensible';
import rateLimit from '@fastify/rate-limit';
import { Redis } from 'ioredis';
import { PrismaClient } from '@prisma/client';
import { PrismaPg } from '@prisma/adapter-pg';
import { randomUUID } from 'node:crypto';
import formbody from '@fastify/formbody';
import { jwtVerify, importJWK } from 'jose';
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
import { OpenId4VciService } from './modules/issuer-status/services/openid4vci.service.js';
import { OpenId4VpSessionService } from './modules/edge-gateway/services/openid4vp-session.service.js';
import { Rfc9162MerkleService } from './modules/issuer-status/services/rfc9162-merkle.service.js';
import { BbsStatusService } from './modules/issuer-status/services/bbs-status.service.js';
import { SobeV2Service } from './modules/issuer-status/services/sobe-v2.service.js';
import { DidHardeningService } from './modules/edge-gateway/services/did-hardening.service.js';
import { MdocCoseService } from './modules/key-management/services/mdoc-cose.service.js';
import { CertificateChainService } from './modules/vault-observability/services/certificate-chain.service.js';
import { V1CredentialService } from './modules/issuer-status/services/v1-credential.service.js';
import { V1V2NegotiationService } from './modules/edge-gateway/services/v1-v2-negotiation.service.js';
import { ImmutableAuditService } from './modules/vault-observability/services/immutable-audit.service.js';
import { DgftAdapter, formatDidVerificationMethodId } from './integrations/dgft/dgft-adapter.service.js';
import { DgftIntegrationService, DgftIntegrationError } from './integrations/dgft/dgft-integration.service.js';
import { IntegrationAdapterRegistry } from './modules/external-integration-registry/services/integration-adapter.registry.js';
import { PlatformObservabilityService } from './modules/vault-observability/services/platform-observability.service.js';

const app = Fastify({ logger: true, requestIdHeader: 'x-request-id' });
await app.register(cors, { origin: false });
await app.register(helmet);
await app.register(sensible);
await app.register(formbody);
await app.register(rateLimit, { max: 100, timeWindow: '1 minute' });

declare module 'fastify' {
  interface FastifyRequest { traceId: string }
  interface FastifyInstance { nonceGuard: NonceGuardService }
}

const observability = new PlatformObservabilityService();

app.addHook('onRequest', async (request, reply) => {
  request.traceId = request.headers['x-request-id']?.toString() ?? randomUUID();
  reply.header('x-trace-id', request.traceId);
  (request as any).startedAt = process.hrtime.bigint();
  request.log.info({ event: 'http_request_started', traceId: request.traceId, method: request.method, route: observability.normalizeRoute(request.routeOptions.url ?? request.url), remoteAddress: request.ip }, 'HTTP request started');
});

app.addHook('onError', async (request, reply, error) => {
  (request as any).errorCode = error instanceof Error ? error.message : 'INTERNAL_ERROR';
  request.log.error({ event: 'http_request_error', traceId: request.traceId, method: request.method, route: observability.normalizeRoute(request.routeOptions.url ?? request.url), statusCode: reply.statusCode, errorCode: (request as any).errorCode, errorName: error.name }, 'HTTP request failed');
});

app.addHook('onResponse', async (request, reply) => {
  const startedAt = (request as any).startedAt as bigint | undefined;
  const durationMs = startedAt ? Number(process.hrtime.bigint() - startedAt) / 1e6 : 0;
  const correlationId = reply.getHeader('x-correlation-id')?.toString();
  const errorCode = (request as any).errorCode;
  observability.observeRequest({ method: request.method, route: request.routeOptions.url ?? request.url, statusCode: reply.statusCode, durationMs, traceId: request.traceId, correlationId, errorCode });
  request.log.info({ event: 'http_request_completed', traceId: request.traceId, correlationId, method: request.method, route: observability.normalizeRoute(request.routeOptions.url ?? request.url), statusCode: reply.statusCode, durationMs: Number(durationMs.toFixed(3)), errorCode }, 'HTTP request completed');
});

const prismaAdapter = new PrismaPg({ connectionString: env.databaseUrl });
const prisma = new PrismaClient({ adapter: prismaAdapter });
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

app.setErrorHandler(async (error, request, reply) => {
  const correlationId = reply.getHeader('x-correlation-id')?.toString() ?? request.traceId;
  reply.header('x-trace-id', request.traceId);
  reply.header('x-correlation-id', correlationId);
  const statusCode = reply.statusCode >= 400 ? reply.statusCode : 500;
  const errorName = error instanceof Error ? error.name : 'UnknownError';
  const errorCode = error instanceof Error ? error.message : 'INTERNAL_ERROR';
  request.log.error({ event: 'unhandled_request_error', traceId: request.traceId, correlationId, method: request.method, route: observability.normalizeRoute(request.routeOptions.url ?? request.url), statusCode, errorName, errorCode }, 'Unhandled request error');
  return reply.status(statusCode).send({ error: { code: error instanceof Error ? error.message : 'INTERNAL_ERROR', message: 'Request could not be completed.', retryable: statusCode >= 500, trace_id: request.traceId, correlation_id: correlationId } });
});
await app.register(authOidcPlugin, {
  issuer: env.oidcIssuer,
  audience: env.oidcAudience,
  jwksUri: env.oidcJwksUri,
});

app.addHook('preHandler', async (request, reply) => {
  if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(request.method)) return;
  if (request.url === '/v2/status/webhook' || request.url.startsWith('/UAT_CP/') || request.url.startsWith('/.well-known/')) return;
  await app.authenticateToken(request, reply);
  if (reply.sent) return;
  if (request.principal.authMethod !== 'DPOP_BOUND_JWT') {
    return reply.status(403).send({ error: 'FORBIDDEN', code: 'DPOP_REQUIRED', traceId: request.traceId });
  }
  const privilegedRoles = ['ENTITY_ADMIN', 'ISSUER', 'VERIFIER', 'CUSTODIAN', 'OPERATOR'];
  if (!request.principal.roles.some((role) => privilegedRoles.includes(role))) {
    return reply.status(403).send({ error: 'FORBIDDEN', code: 'INSUFFICIENT_ROLE_SCOPE', traceId: request.traceId });
  }
  if (request.principal.tenantId && typeof request.body === 'object' && request.body) {
    const body = request.body as Record<string, unknown>;
    const tenantRef = body.tenantDid ?? body.entityDid ?? body.subjectDid;
    if (typeof tenantRef === 'string' && tenantRef !== request.principal.tenantId) {
      return reply.status(403).send({ error: 'FORBIDDEN', code: 'TENANT_MISMATCH', traceId: request.traceId });
    }
  }
});

const kms = new EnvelopeKmsService(env.kmsMasterKeyHex, prisma);
await kms.restoreFromStore();
const parSessions = new ParSessionService(prisma);
const gatewayAudit = new GatewayAuditService(prisma);
const shardedStatus = new ShardedStatusListService(env.statusWebhookSecret, env.statusPrfSaltHex);
const walletDelegation = new WalletDelegationService(prisma);
const verificationAudit = new VerificationAuditService(prisma);
const quorumCeremony = new QuorumCeremonyService(prisma);
const makerChecker = new MakerCheckerService(prisma, env.makerCheckerSecret);
const cascadeRevocation = new CascadeRevocationService(prisma, (queue, event) => app.publishToQueue(queue, event));
const didResolver = new DidResolverService(redis);
const credentialProfiles = new CredentialProfileService();
const hybridPqKms = new HybridPqKmsService(env.kmsMasterKeyHex);
const credentialIssuance = new CredentialIssuanceService(prisma);

async function verifyPresentationProof(vpToken: Record<string, unknown>): Promise<boolean> {
  const proof = vpToken.proof as { jws?: string; verificationMethod?: string } | undefined;
  const holder = typeof vpToken.holder === 'string' ? vpToken.holder : '';
  if (!proof?.jws || !holder.startsWith('did:web:') || !proof.verificationMethod) return false;
  try {
    const resolved = await didResolver.resolve(holder);
    const methods = (resolved.document.verificationMethod ?? []) as Array<{ id?: string; publicKeyJwk?: JWK; publicKeyPem?: string }>;
    const method = methods.find((candidate) => candidate.id === proof.verificationMethod);
    if (!method?.publicKeyJwk) return false;
    const key = await importJWK(method.publicKeyJwk, method.publicKeyJwk.alg ?? 'EdDSA');
    await jwtVerify(proof.jws, key, { algorithms: ['EdDSA', 'ES256', 'ES384'] });
    return true;
  } catch {
    return false;
  }
}
const openId4Vci = new OpenId4VciService(prisma);
const openId4Vp = new OpenId4VpSessionService(prisma);
const rfc9162Merkle = new Rfc9162MerkleService();
const bbsStatus = new BbsStatusService();
const sobe = new SobeV2Service(env.kmsMasterKeyHex);
const didHardening = new DidHardeningService();
const mdocCose = new MdocCoseService();
const certificateChain = new CertificateChainService();
const v1Credential = new V1CredentialService(kms);
const versionNegotiation = new V1V2NegotiationService();
const dgftAdapter = new DgftAdapter();
const integrationRegistry = new IntegrationAdapterRegistry();
integrationRegistry.register(dgftAdapter);
const dgftIntegration = new DgftIntegrationService(prisma, dgftAdapter);
const immutableAudit = new ImmutableAuditService(prisma);


app.get('/health/live', async () => ({ status: 'ok' }));
app.get('/metrics', { preHandler: app.authenticateToken }, async (_request, reply) => {
  return reply.type('text/plain; version=0.0.4').send(observability.prometheus());
});
app.get('/v2/categories', async () => {
  return prisma.credentialCategory.findMany({ where: { status: 'ACTIVE' }, orderBy: { code: 'asc' } });
});

app.post('/v2/categories', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { code?: string; name?: string; description?: string; formatProfile?: 'DATA_INTEGRITY_LDP' | 'SD_JWT_JOSE' | 'MDOC_COSE'; hotRetentionDays?: number; coldRetentionDays?: number };
  if (!body.code || !body.name || !body.formatProfile) return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_CATEGORY_PARAMETERS' });
  try {
    const category = await prisma.credentialCategory.create({
      data: { code: body.code.toUpperCase(), name: body.name, description: body.description, formatProfile: body.formatProfile, hotRetentionDays: body.hotRetentionDays ?? 365, coldRetentionDays: body.coldRetentionDays ?? 3650 },
    });
    return reply.status(201).send(category);
  } catch (error) {
    return reply.status(409).send({ error: 'CONFLICT', code: error instanceof Error ? error.message : 'CATEGORY_CREATE_FAILED' });
  }
});

app.get('/v2/categories/:code/credentials', { preHandler: app.authenticateToken }, async (request, reply) => {
  const { code } = request.params as { code: string };
  const query = request.query as { tenantDid?: string; cursor?: string; limit?: string };
  if (!query.tenantDid) return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_TENANT_DID' });
  const limit = Math.min(Math.max(Number(query.limit ?? 50), 1), 200);
  const category = await prisma.credentialCategory.findUnique({ where: { code: code.toUpperCase() } });
  if (!category) return reply.status(404).send({ error: 'NOT_FOUND', code: 'CATEGORY_NOT_FOUND' });
  const credentials = await prisma.walletCredential.findMany({
    take: limit + 1,
    ...(query.cursor ? { cursor: { id: query.cursor }, skip: 1 } : {}),
    where: { tenantDid: query.tenantDid, categoryId: category.id },
    orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
  });
  const hasMore = credentials.length > limit;
  const items = hasMore ? credentials.slice(0, limit) : credentials;
  return { items, nextCursor: hasMore ? items.at(-1)?.id : null, hasMore };
});

function sendDgftError(reply: any, error: unknown, traceId: string) {
  if (error instanceof DgftIntegrationError) {
    reply.header('Retry-After', error.retryable ? '5' : '0');
    reply.header('x-correlation-id', error.correlationId || traceId);
    return reply.status(error.httpStatus).send({ error: { code: error.code, message: error.message, retryable: error.retryable, correlation_id: error.correlationId || traceId } });
  }
  const correlationId = randomUUID();
  reply.header('x-correlation-id', correlationId);
  return reply.status(503).send({ error: { code: 'TEMPORARILY_UNAVAILABLE', message: 'A DGFT dependency is temporarily unavailable.', retryable: true, correlation_id: correlationId } });
}

function requireWalletAttestation(request: any, reply: any): boolean {
  const attestation = typeof request.headers['x-dgft-wallet-attestation'] === 'string' ? request.headers['x-dgft-wallet-attestation'] : '';
  const compactJwt = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(attestation);
  const pemAttestation = attestation.includes('BEGIN CERTIFICATE');
  if (!compactJwt && !pemAttestation) {
    reply.header('x-correlation-id', request.traceId);
    reply.status(401).send({ error: { code: 'WALLET_AUTHENTICATION_FAILED', message: 'Wallet attestation or mTLS identity is required.', retryable: false, correlation_id: request.traceId } });
    return false;
  }
  return true;
}

app.post('/UAT_CP/btn/wallet-connections', { preHandler: app.authenticateToken }, async (request, reply) => {
  const idempotencyKey = typeof request.headers['idempotency-key'] === 'string' ? request.headers['idempotency-key'] : '';
  try { return reply.status(201).send(await dgftIntegration.createConnection(request.principal.sub, request.body as Record<string, unknown>, idempotencyKey)); }
  catch (error) { return sendDgftError(reply, error, request.traceId); }
});

app.get('/UAT_CP/btn/wallet-connections/:id', async (request, reply) => {
  if (!requireWalletAttestation(request, reply)) return;
  try { return await dgftIntegration.getConnection((request.params as { id: string }).id); }
  catch (error) { return sendDgftError(reply, error, request.traceId); }
});

app.post('/UAT_CP/btn/wallet-connections/:id/challenge', async (request, reply) => {
  if (!requireWalletAttestation(request, reply)) return;
  const idempotencyKey = typeof request.headers['idempotency-key'] === 'string' ? request.headers['idempotency-key'] : '';
  try { return await dgftIntegration.requestChallenge((request.params as { id: string }).id, idempotencyKey, request.body as Record<string, unknown>); }
  catch (error) { return sendDgftError(reply, error, request.traceId); }
});

app.post('/UAT_CP/btn/wallet-connections/:id/complete', async (request, reply) => {
  if (!requireWalletAttestation(request, reply)) return;
  const idempotencyKey = typeof request.headers['idempotency-key'] === 'string' ? request.headers['idempotency-key'] : '';
  try { return await dgftIntegration.completeConnection((request.params as { id: string }).id, idempotencyKey, request.body as Record<string, unknown>); }
  catch (error) { return sendDgftError(reply, error, request.traceId); }
});

app.get('/UAT_CP/btn/wallet-connections/:id/status', { preHandler: app.authenticateToken }, async (request, reply) => {
  reply.header('Cache-Control', 'no-store');
  try { return await dgftIntegration.getStatus((request.params as { id: string }).id, request.principal.sub); }
  catch (error) { return sendDgftError(reply, error, request.traceId); }
});

app.get('/UAT_CP/iec/:iec/did.json', async (request, reply) => {
  const { iec } = request.params as { iec: string };
  const normalizedIec = iec.toUpperCase();
  if (!/^[A-Z0-9]{10,15}$/.test(normalizedIec)) return reply.status(404).send({ error: { code: 'TRANSACTION_NOT_FOUND', message: 'IEC DID was not found.', retryable: false, correlation_id: request.traceId } });
  const didId = `did:web:www.egtf.dgft.gov.in:UAT_CP:iec:${normalizedIec}`;
  const connection = await prisma.dgftWalletConnection.findFirst({ where: { iec: normalizedIec, status: 'CONNECTED', keyStatus: 'ACTIVE' }, orderBy: { completedAt: 'desc' } });
  const verificationMethod = connection?.keyId && connection.publicKeyMultibase ? [{ id: formatDidVerificationMethodId(didId, connection.keyId), type: 'Ed25519VerificationKey2020', controller: didId, publicKeyMultibase: connection.publicKeyMultibase }] : [];
  return { '@context': ['https://www.w3.org/ns/did/v1'], id: didId, verificationMethod, authentication: verificationMethod.map((method) => method.id), assertionMethod: verificationMethod.map((method) => method.id) };
});

app.post('/UAT_CP/btn/dia-issuance/offers', { preHandler: app.authenticateToken }, async (request, reply) => {
  const idempotencyKey = typeof request.headers['idempotency-key'] === 'string' ? request.headers['idempotency-key'] : '';
  try { return reply.status(201).send(await dgftIntegration.createOffer(request.principal.sub, request.body as Record<string, unknown>, idempotencyKey)); }
  catch (error) { return sendDgftError(reply, error, request.traceId); }
});

app.get('/UAT_CP/oid4vci/offers/:offerId', async (request, reply) => {
  try { return await dgftIntegration.getOffer((request.params as { offerId: string }).offerId); }
  catch (error) { return sendDgftError(reply, error, request.traceId); }
});

app.get('/.well-known/openid-credential-issuer', async () => ({
  credential_issuer: 'https://www.egtf.dgft.gov.in/UAT_CP/oid4vci',
  authorization_servers: ['https://www.egtf.dgft.gov.in/UAT_CP/oid4vci'],
  credential_endpoint: 'https://www.egtf.dgft.gov.in/UAT_CP/oid4vci/credential',
  nonce_endpoint: 'https://www.egtf.dgft.gov.in/UAT_CP/oid4vci/nonce',
  notification_endpoint: 'https://www.egtf.dgft.gov.in/UAT_CP/oid4vci/notification',
  credential_configurations_supported: { IEC_DIA: { format: 'dc+sd-jwt', scope: 'iec_dia', cryptographic_binding_methods_supported: ['jwk'], credential_signing_alg_values_supported: ['EdDSA'], proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['EdDSA'] } }, display: [{ name: 'IEC DIA Credential', locale: 'en' }] } },
  display: [{ name: 'DGFT IEC DIA Credential Issuer', locale: 'en' }],
}));

app.get('/.well-known/oauth-authorization-server', async () => ({
  issuer: 'https://www.egtf.dgft.gov.in/UAT_CP/oid4vci',
  token_endpoint: 'https://www.egtf.dgft.gov.in/UAT_CP/oid4vci/token',
  grant_types_supported: ['urn:ietf:params:oauth:grant-type:pre-authorized_code'],
  token_endpoint_auth_methods_supported: ['none'],
}));

app.post('/UAT_CP/oid4vci/token', async (request, reply) => {
  const body = request.body as Record<string, string>;
  if (body.grant_type !== 'urn:ietf:params:oauth:grant-type:pre-authorized_code') {
    return sendDgftError(reply, new DgftIntegrationError(400, 'PROOF_CONTEXT_INVALID', 'Unsupported grant type.', false, request.traceId), request.traceId);
  }
  try { return await dgftIntegration.redeemToken(String(body.pre_authorized_code ?? ''), String(body.tx_code ?? '')); }
  catch (error) { return sendDgftError(reply, error, request.traceId); }
});

app.post('/UAT_CP/oid4vci/nonce', async (request, reply) => {
  const authorization = typeof request.headers.authorization === 'string' ? request.headers.authorization : '';
  if (!authorization.startsWith('Bearer ')) return sendDgftError(reply, new DgftIntegrationError(401, 'WALLET_AUTHENTICATION_FAILED', 'A valid bearer access token is required.', false, request.traceId), request.traceId);
  try { return await dgftIntegration.issueNonce(authorization.slice(7)); }
  catch (error) { return sendDgftError(reply, error, request.traceId); }
});

app.post('/UAT_CP/oid4vci/credential', async (request, reply) => {
  const authorization = typeof request.headers.authorization === 'string' ? request.headers.authorization : '';
  const idempotencyKey = typeof request.headers['idempotency-key'] === 'string' ? request.headers['idempotency-key'] : '';
  if (!authorization.startsWith('Bearer ')) return sendDgftError(reply, new DgftIntegrationError(401, 'WALLET_AUTHENTICATION_FAILED', 'A valid bearer access token is required.', false, request.traceId), request.traceId);
  try { return await dgftIntegration.issueCredential(authorization.slice(7), idempotencyKey, request.body as Record<string, unknown>); }
  catch (error) { return sendDgftError(reply, error, request.traceId); }
});

app.post('/UAT_CP/oid4vci/notification', async (request, reply) => {
  return reply.status(202).send({ status: 'ACCEPTED' });
});

app.post('/UAT_CP/btn/dia-issuance/:id/complete', async (request, reply) => {
  if (!requireWalletAttestation(request, reply)) return;
  const idempotencyKey = typeof request.headers['idempotency-key'] === 'string' ? request.headers['idempotency-key'] : '';
  try { return await dgftIntegration.completeIssuance((request.params as { id: string }).id, idempotencyKey, request.body as Record<string, unknown>); }
  catch (error) { return sendDgftError(reply, error, request.traceId); }
});

app.get('/UAT_CP/btn/dia-issuance/:id/status', { preHandler: app.authenticateToken }, async (request, reply) => {
  reply.header('Cache-Control', 'no-store');
  try { return await dgftIntegration.getIssuanceStatus((request.params as { id: string }).id, request.principal.sub); }
  catch (error) { return sendDgftError(reply, error, request.traceId); }
});

app.get('/health/ready', async (_request, reply) => {
  const checks: Record<string, 'ok' | 'degraded'> = { postgres: 'degraded', redis: 'degraded' };
  try { await prisma.$queryRaw`SELECT 1`; checks.postgres = 'ok'; } catch {}
  try { await redis.ping(); checks.redis = 'ok'; } catch {}
  const ready = checks.postgres === 'ok' && checks.redis === 'ok';
  return ready ? { status: 'ready', checks } : reply.status(503).send({ status: 'not_ready', checks });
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
  const body = request.body as { credential?: Record<string, unknown>; jwt?: string; presentation_definition?: unknown };
  if (body.presentation_definition !== undefined) {
    return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'LEGACY_PEX_SUPPORTED', traceId: request.traceId });
  }
  if (!body.credential) {
    return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_V1_CREDENTIAL' });
  }
  const jwtResult = body.jwt ? v1Credential.verifyJwt(body.jwt) : { valid: false, errorCode: 'MISSING_V1_JWT' };
  const result = jwtResult.valid ? v1Credential.verifyLegacyCredential(body.credential) : jwtResult;
  await verificationAudit.record({
    presentationSessionId: request.traceId,
    verifierClientId: 'legacy-v1-verifier',
    overallStatus: result.valid,
    errorCode: result.errorCode,
    traceSteps: [{ stepIndex: 1, stepName: 'W3C_VC_1_1_CONTEXT_CHECK', passed: result.valid, errorCode: result.errorCode }],
  });
  return reply.status(result.valid ? 200 : 400).send({ protocol_profile: 'entitylocker-legacy-vc11', ...result });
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

app.post('/v2/vci/offers', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { credentialIssuer?: string; credentialConfigurationId?: string; subjectDid?: string; txCode?: string; ttlSeconds?: number };
  if (!body.credentialIssuer || !body.credentialConfigurationId || !body.subjectDid) return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_CREDENTIAL_OFFER_PARAMETERS' });
  try { return await openId4Vci.createOffer(body as { credentialIssuer: string; credentialConfigurationId: string; subjectDid: string; txCode?: string; ttlSeconds?: number }); } catch (error) { return reply.status(400).send({ error: 'INVALID_REQUEST', code: error instanceof Error ? error.message : 'INVALID_CREDENTIAL_OFFER' }); }
});

app.post('/v2/vci/token', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { preAuthorizedCode?: string; txCode?: string };
  if (!body.preAuthorizedCode) return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_PRE_AUTHORIZED_CODE' });
  try { return await openId4Vci.exchange(body.preAuthorizedCode, body.txCode); } catch (error) { return reply.status(400).send({ error: 'INVALID_GRANT', code: error instanceof Error ? error.message : 'INVALID_PRE_AUTHORIZED_CODE' }); }
});

app.post('/v2/vp/dcql/request', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { clientId?: string; audience?: string; dcqlQuery?: { credentials: Array<{ id: string; format: string; meta?: Record<string, unknown>; claims?: Array<Record<string, unknown>> }> } };
  if (!body.clientId || !body.audience || !body.dcqlQuery) return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_DCQL_PARAMETERS' });
  try { return await openId4Vp.create(body as { clientId: string; audience: string; dcqlQuery: { credentials: Array<{ id: string; format: string; meta?: Record<string, unknown>; claims?: Array<Record<string, unknown>> }> } }); } catch (error) { return reply.status(400).send({ error: 'INVALID_REQUEST', code: error instanceof Error ? error.message : 'INVALID_DCQL_REQUEST' }); }
});

app.post('/v2/vp/dcql/consume', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { requestUri?: string; nonce?: string; audience?: string };
  if (!body.requestUri || !body.nonce || !body.audience) return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_DIRECT_POST_JWT_PARAMETERS' });
  try { return await openId4Vp.consume(body.requestUri, body.nonce, body.audience); } catch (error) { return reply.status(400).send({ error: 'INVALID_REQUEST', code: error instanceof Error ? error.message : 'INVALID_DIRECT_POST_JWT' }); }
});

app.post('/v2/status/merkle/prove', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { leaves?: string[]; index?: number };
  if (!body.leaves?.length || !Number.isInteger(body.index)) return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_MERKLE_PARAMETERS' });
  try {
    const built = rfc9162Merkle.build(body.leaves);
    const proof = rfc9162Merkle.inclusionProof(body.leaves, body.index as number);
    return { root: built.root, proof, leafIndex: body.index };
  } catch (error) { return reply.status(400).send({ error: 'INVALID_REQUEST', code: error instanceof Error ? error.message : 'INVALID_MERKLE_REQUEST' }); }
});

app.post('/v2/status/bbs/disclose', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { messages?: string[]; disclosedIndexes?: number[]; nonce?: string };
  if (!body.messages?.length || !body.disclosedIndexes?.length || !body.nonce) return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_BBS_PARAMETERS' });
  try {
    const credential = await bbsStatus.issue(body.messages);
    const proof = await bbsStatus.disclose(credential, body.disclosedIndexes, body.nonce);
    return { proofBase64: Buffer.from(proof).toString('base64'), publicKeyBase64: Buffer.from(credential.publicKey).toString('base64') };
  } catch (error) { return reply.status(400).send({ error: 'BBS_FAILED', code: error instanceof Error ? error.message : 'INVALID_BBS_REQUEST' }); }
});

app.post('/v2/profiles/mdoc-cose/issue', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { docType?: string; claims?: Record<string, unknown>; expiresAt?: string };
  if (!body.docType || !body.claims || !body.expiresAt) return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_MDOC_COSE_PARAMETERS' });
  try { return await mdocCose.issue(body.docType, body.claims, body.expiresAt); } catch (error) { return reply.status(400).send({ error: 'ISSUANCE_FAILED', code: error instanceof Error ? error.message : 'INVALID_MDOC_COSE_REQUEST' }); }
});

app.post('/v2/vault/certificates/verify-chain', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { chainPem?: string[]; trustAnchorPem?: string };
  if (!body.chainPem?.length || !body.trustAnchorPem) return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_CERTIFICATE_CHAIN' });
  return certificateChain.verifyChain(body.chainPem, body.trustAnchorPem);
});

app.post('/v2/profiles/mdoc-cose/verify', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { envelope?: { version: '1.0'; format: 'mso_mdoc'; docType: string; coseSign1Base64: string; payloadBase64: string }; publicKeyDerBase64?: string };
  if (!body.envelope || !body.publicKeyDerBase64) return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_MDOC_COSE_PARAMETERS' });
  return mdocCose.verify(body.envelope, body.publicKeyDerBase64);
});

app.post('/v2/offline/sobe/create', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { credentials?: Record<string, unknown>[]; ttlHours?: number };
  if (!body.credentials?.length) return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_SOBE_CREDENTIALS' });
  try { return sobe.create(body.credentials, body.ttlHours ?? 24); } catch (error) { return reply.status(400).send({ error: 'SOBE_FAILED', code: error instanceof Error ? error.message : 'INVALID_SOBE_REQUEST' }); }
});

app.post('/v2/offline/sobe/verify', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { envelope?: string };
  if (!body.envelope) return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_SOBE_ENVELOPE' });
  return sobe.verify(body.envelope);
});

app.get('/v2/did/hardened', { preHandler: app.authenticateToken }, async (request, reply) => {
  const { did } = request.query as { did?: string };
  if (!did) return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_DID' });
  try { return await didHardening.inspect(did); } catch (error) { return reply.status(400).send({ error: 'INVALID_REQUEST', code: error instanceof Error ? error.message : 'INVALID_DID' }); }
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
  const proofOk = verifyPresentationProof(body.vpToken);
  const checkRevocationFn = async (vc: Record<string, unknown>) => {
    const vcId = typeof vc.id === 'string' ? vc.id : undefined;
    if (!vcId) return true;
    const issued = await prisma.issuedCredential.findUnique({ where: { vcId } });
    return Boolean(issued?.revoked);
  };
  const checkTrustMarkFn = async (issuerDid: string) => {
    if (!env.trustAnchorJwkJson) return false;
    try {
      const registry = new FederationTrustRegistryService(prisma, new EntityIdentifierNormalizerRegistry(), JSON.parse(env.trustAnchorJwkJson) as JWK);
      const entry = await registry.verifyIssuerAccreditation(issuerDid, 'ENTERPRISE_REGISTRATION');
      return entry.isAccredited;
    } catch {
      return false;
    }
  };
  const engine = new VerifierEngineService(async (vp) => verifyPresentationProof(vp), checkRevocationFn, checkTrustMarkFn);
  const result = await engine.verifyPresentation(body.vpToken, { expectedAudience: body.audience, expectedNonce: body.nonce });
  await verificationAudit.record({
    presentationSessionId: request.traceId,
    verifierClientId: body.audience,
    overallStatus: result.overallValid,
    errorCode: result.errorCode,
    traceSteps: result.trace as unknown as Record<string, unknown>[],
  });
  const auditEntry = immutableAudit.append(request.traceId, request.principal.sub, 'VP_VERIFICATION', { overallValid: result.overallValid, errorCode: result.errorCode });
  await immutableAudit.persist(auditEntry);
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
    const generated = await kms.generateKey({ didDocumentId: body.didDocumentId, keyRole: body.keyRole, formatProfile: body.formatProfile, suiteIdentifier: body.suiteIdentifier });
    const auditEntry = immutableAudit.append(request.traceId, request.principal.sub, 'KEY_GENERATED', { keyId: generated.keyId, didDocumentId: generated.didDocumentId, formatProfile: generated.formatProfile });
    await immutableAudit.persist(auditEntry);
    return generated;
  } catch (error) {
    return reply.status(400).send({ error: 'KEY_GENERATION_FAILED', code: error instanceof Error ? error.message : 'UNKNOWN_ERROR' });
  }
});

app.post('/v2/wallet/credentials', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { vcId?: string; entityDid?: string; holderDid?: string; credentialConfigurationId?: string; issuerDid?: string; payload?: Record<string, unknown>; delegationEpochId?: string; categoryId?: string; tenantDid?: string; storageTier?: 'HOT' | 'WARM' | 'COLD' };
  if (!body.vcId || !body.entityDid || !body.holderDid || !body.credentialConfigurationId || !body.issuerDid || !body.payload) {
    return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_WALLET_CREDENTIAL_PARAMETERS' });
  }
  const credential = await walletDelegation.storeCredential({ ...(body as { vcId: string; entityDid: string; holderDid: string; credentialConfigurationId: string; issuerDid: string; payload: Record<string, unknown>; delegationEpochId?: string }), categoryId: body.categoryId, tenantDid: body.tenantDid, storageTier: body.storageTier } as any);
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
  const body = request.body as { credentialConfigurationId?: string; issuerDid?: string; subjectDid?: string; claims?: Record<string, unknown>; expiresAt?: string; categoryId?: string; tenantDid?: string };
  if (!body.credentialConfigurationId || !body.issuerDid || !body.subjectDid || !body.claims || !body.expiresAt) {
    return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_CREDENTIAL_PARAMETERS' });
  }
  const catalog = await prisma.credentialCatalogEntry.findUnique({ where: { credentialConfigurationId: body.credentialConfigurationId } });
  if (!catalog || catalog.status !== 'ACTIVE') {
    return reply.status(409).send({ error: 'CONFLICT', code: 'CREDENTIAL_CONFIGURATION_NOT_ACTIVE' });
  }
  try {
    await credentialIssuance.createOffer(body as { credentialConfigurationId: string; issuerDid: string; subjectDid: string; claims: Record<string, unknown>; expiresAt: string });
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

app.get('/v2/status/lists/:shardId', async (request, reply) => {
  const { shardId } = request.params as { shardId: string };
  const shard = await prisma.statusListShard.findUnique({ where: { shardId } });
  if (!shard) return reply.status(404).send({ error: 'NOT_FOUND', code: 'STATUS_LIST_NOT_FOUND' });
  const statusCredential = shardedStatus.createStatusListCredential({
    id: `https://entitylocker.example/v2/status/lists/${shard.shardId}`,
    issuer: shard.credentialIssuer,
    statusPurpose: 'revocation',
    encodedList: shard.encodedBitstring,
  });
  reply.header('Cache-Control', 'public, max-age=300');
  reply.header('Content-Type', 'application/json');
  return reply.status(200).send(statusCredential);
});

app.post('/v2/status/revoke', { preHandler: app.authenticateToken }, async (request, reply) => {
  const body = request.body as { vcId?: string; reason?: string };
  if (!body.vcId) return reply.status(400).send({ error: 'INVALID_REQUEST', code: 'MISSING_VC_ID' });
  const credential = await prisma.issuedCredential.findUnique({ where: { vcId: body.vcId } });
  if (!credential) return reply.status(404).send({ error: 'NOT_FOUND', code: 'CREDENTIAL_NOT_FOUND' });
  const encodedBitstring = shardedStatus.setBit(credential.statusShardId, credential.statusListIndex, true);
  await prisma.statusListShard.update({ where: { shardId: credential.statusShardId }, data: { encodedBitstring } });
  await prisma.issuedCredential.update({ where: { vcId: body.vcId }, data: { revoked: true } });
  const auditEntry = immutableAudit.append(request.traceId, request.principal.sub, 'CREDENTIAL_REVOKED', { vcId: body.vcId, reason: body.reason });
  await immutableAudit.persist(auditEntry);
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
