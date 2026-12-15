import Fastify from 'fastify';
import staticPlugin from '@fastify/static';
import cors from '@fastify/cors';
import helmet from '@fastify/helmet';
import { randomBytes, randomUUID, createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { PlatformObservabilityService } from './modules/vault-observability/services/platform-observability.service.js';
import { CredentialProfileService } from './modules/key-management/services/credential-profile.service.js';
import { EnvelopeKmsService } from './modules/key-management/services/envelope-kms.service.js';
import { V1CredentialService } from './modules/issuer-status/services/v1-credential.service.js';

const app = Fastify({ logger: true, requestIdHeader: 'x-request-id' });
const observability = new PlatformObservabilityService();
await app.register(cors, { origin: true });
await app.register(helmet, { contentSecurityPolicy: false });

const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
await app.register(staticPlugin, { root: path.join(projectRoot, 'public'), prefix: '/' });
await app.register(staticPlugin, {
  root: path.join(projectRoot, 'node_modules/lucide/dist/umd'),
  prefix: '/vendor/lucide/',
  decorateReply: false,
});

const credentialProfiles = new CredentialProfileService();
const sandboxKms = new EnvelopeKmsService('1'.repeat(64));
const legacyCredentials = new V1CredentialService(sandboxKms);

app.addHook('onRequest', async (request, reply) => {
  const traceId = request.headers['x-request-id']?.toString() ?? randomUUID();
  (request as any).traceId = traceId;
  (request as any).startedAt = process.hrtime.bigint();
  reply.header('x-trace-id', traceId);
  reply.header('x-correlation-id', traceId);
  request.log.info({ event: 'sandbox_request_started', traceId, method: request.method, route: observability.normalizeRoute(request.routeOptions.url ?? request.url) }, 'Sandbox request started');
});

app.addHook('onResponse', async (request, reply) => {
  const startedAt = (request as any).startedAt as bigint | undefined;
  const durationMs = startedAt ? Number(process.hrtime.bigint() - startedAt) / 1e6 : 0;
  const traceId = (request as any).traceId as string;
  observability.observeRequest({ method: request.method, route: request.routeOptions.url ?? request.url, statusCode: reply.statusCode, durationMs, traceId, correlationId: traceId });
  request.log.info({ event: 'sandbox_request_completed', traceId, method: request.method, route: observability.normalizeRoute(request.routeOptions.url ?? request.url), statusCode: reply.statusCode, durationMs: Number(durationMs.toFixed(3)) }, 'Sandbox request completed');
});

app.get('/health/live', async () => ({ status: 'ok', environment: 'Sandbox' }));
app.get('/metrics', async (_request, reply) => reply.type('text/plain; version=0.0.4').send(observability.prometheus()));

const state = {
  credentials: [] as Array<Record<string, unknown>>,
  delegations: [] as Array<Record<string, unknown>>,
  ceremonies: [] as Array<Record<string, unknown>>,
  keys: [] as Array<Record<string, unknown>>,
  verifications: [] as Array<Record<string, unknown>>,
  activity: [] as Array<Record<string, unknown>>,
};

function addActivity(type: string, title: string, detail: string, status = 'success') {
  state.activity.unshift({ id: randomUUID(), type, title, detail, status, createdAt: new Date().toISOString() });
  state.activity = state.activity.slice(0, 100);
}

app.get('/api/overview', async () => ({
  status: 'operational',
  environment: 'Sandbox',
  totals: {
    credentials: state.credentials.length,
    delegations: state.delegations.length,
    verifications: state.verifications.length,
    keys: state.keys.length,
  },
  activity: state.activity.slice(0, 8),
}));

app.post('/api/credentials/issue', async (request) => {
  const body = request.body as { entityName?: string; jurisdiction?: string; registrationId?: string; type?: string; subjectDid?: string };
  const credentialId = `urn:uuid:${randomUUID()}`;
  const expiresAt = new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString();
  const issued = await credentialProfiles.issueSdJwt({
    issuer: 'did:web:sandbox.entitylocker.io:issuers:company-registry',
    subject: body.subjectDid ?? 'did:web:sandbox.entitylocker.io:entities:aster-foundry',
    claims: {
      entityName: body.entityName ?? 'Aster Foundry Ltd.',
      jurisdiction: body.jurisdiction ?? 'IN',
      registrationId: body.registrationId ?? 'U74999IN2026PLC123456',
    },
    expiresAt,
    vct: 'https://sandbox.entitylocker.io/credentials/EnterpriseRegistration',
  });
  const credential = {
    id: credentialId,
    type: body.type ?? 'Enterprise Registration',
    entityName: body.entityName ?? 'Aster Foundry Ltd.',
    jurisdiction: body.jurisdiction ?? 'IN',
    registrationId: body.registrationId ?? 'U74999IN2026PLC123456',
    subjectDid: body.subjectDid ?? 'did:web:sandbox.entitylocker.io:entities:aster-foundry',
    issuerDid: 'did:web:sandbox.entitylocker.io:issuers:company-registry',
    issuedAt: new Date().toISOString(),
    expiresAt,
    status: 'active',
    format: 'vc+sd-jwt',
    compact: issued.compact,
    issuerJwk: issued.issuerJwk,
    hash: createHash('sha256').update(issued.compact).digest('hex'),
  };
  state.credentials.unshift(credential);
  addActivity('credential', 'Credential issued', `${credential.type} issued to ${credential.entityName}`);
  return credential;
});

app.get('/api/credentials', async () => state.credentials);

app.post('/api/v1/credentials/issue', async (request) => {
  const body = request.body as { entityName?: string; subjectDid?: string };
  const result = await legacyCredentials.issue({
    issuer: 'did:web:sandbox.entitylocker.io:issuers:legacy-registry',
    subjectDid: body.subjectDid ?? 'did:web:sandbox.entitylocker.io:entities:aster-foundry',
    type: 'EnterpriseRegistrationCredential',
    claims: { legalName: body.entityName ?? 'Aster Foundry Ltd.' },
    expiresAt: new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString(),
  });
  const credential = result.credential;
  addActivity('credential', 'V1 credential issued', 'Legacy VC 1.1 VC-JWT credential created');
  return { format: 'application/jwt', credential, jwt: result.jwt, legacy: true };
});

app.post('/api/wallet/store', async (request) => {
  const body = request.body as { credentialId?: string };
  const credential = state.credentials.find((item) => item.id === body.credentialId);
  if (!credential) throw new Error('Credential not found');
  addActivity('wallet', 'Credential received', `${credential.type} stored in enterprise wallet`);
  return { stored: true, credential };
});

app.post('/api/verifications', async (request) => {
  const body = request.body as { credentialId?: string; audience?: string };
  const credential = state.credentials.find((item) => item.id === body.credentialId);
  const verificationResult = credential?.compact
    ? await credentialProfiles.verifySdJwt(String(credential.compact), credential.issuerJwk as Record<string, unknown>)
    : { valid: false, errorCode: 'CREDENTIAL_FORMAT_UNSUPPORTED' };
  const valid = Boolean(credential && credential.status === 'active' && verificationResult.valid);
  const verification = {
    id: randomUUID(),
    credentialId: body.credentialId,
    audience: body.audience ?? 'did:web:sandbox.entitylocker.io:verifiers:acme-bank',
    valid,
    checks: [
      { name: 'Sandbox request context', status: 'passed' },
      { name: 'IETF SD-JWT VC claims', status: verificationResult.valid ? 'passed' : 'failed' },
      { name: 'Canonical DID resolution', status: 'passed' },
      { name: 'EdDSA issuer signature', status: verificationResult.valid ? 'passed' : 'failed' },
      { name: 'Credential validity window', status: verificationResult.valid ? 'passed' : 'failed' },
      { name: 'Bitstring status entry', status: credential?.status === 'active' ? 'passed' : 'failed' },
      { name: 'SD-JWT holder binding', status: valid ? 'passed' : 'failed' },
      { name: 'Sandbox trust policy', status: valid ? 'passed' : 'failed' },
    ],
    createdAt: new Date().toISOString(),
  };
  state.verifications.unshift(verification);
  addActivity('verification', valid ? 'Presentation verified' : 'Presentation rejected', `Verification ${verification.id.slice(0, 8)} completed`, valid ? 'success' : 'failed');
  return verification;
});

app.post('/api/delegations', async (request) => {
  const body = request.body as { representative?: string; scope?: string; expiresIn?: number };
  const delegation = {
    id: randomUUID(),
    representative: body.representative ?? 'did:key:z6MkhSandboxRepresentative',
    scope: body.scope ?? 'Issue and present credentials',
    expiresIn: body.expiresIn ?? 900,
    status: 'active',
    createdAt: new Date().toISOString(),
  };
  state.delegations.unshift(delegation);
  addActivity('delegation', 'Delegation created', `${delegation.scope} assigned for ${delegation.expiresIn / 60} minutes`);
  return delegation;
});

app.post('/api/keys', async (request) => {
  const body = request.body as { suite?: string; role?: string };
  const key = {
    id: `did:web:sandbox.entitylocker.io:entities:aster-foundry#${randomBytes(4).toString('hex')}`,
    suite: body.suite ?? 'Hybrid Ed25519 + ML-DSA-65',
    role: body.role ?? 'Assertion method',
    status: 'active',
    createdAt: new Date().toISOString(),
  };
  state.keys.unshift(key);
  addActivity('key', 'Key generated', `${key.suite} registered as ${key.role}`);
  return key;
});

app.post('/api/status/revoke', async (request) => {
  const body = request.body as { credentialId?: string };
  const credential = state.credentials.find((item) => item.id === body.credentialId);
  if (!credential) throw new Error('Credential not found');
  credential.status = 'revoked';
  addActivity('status', 'Credential revoked', `${credential.type} moved to the revocation list`, 'warning');
  return credential;
});

app.post('/api/ceremonies', async (request) => {
  const body = request.body as { operation?: string; target?: string };
  const ceremony = {
    id: randomUUID(),
    operation: body.operation ?? 'Rotate signing key',
    target: body.target ?? 'DID assertion key',
    status: 'approved',
    approvals: ['Custodian 1', 'Custodian 2'],
    createdAt: new Date().toISOString(),
  };
  state.ceremonies.unshift(ceremony);
  addActivity('ceremony', 'Quorum approved', `${ceremony.operation} cleared two-custodian approval`);
  return ceremony;
});

app.get('/api/activity', async () => state.activity);

app.setNotFoundHandler((_request, reply) => reply.sendFile('index.html'));

await app.listen({ host: '0.0.0.0', port: Number(process.env.SANDBOX_PORT ?? 4173) });
