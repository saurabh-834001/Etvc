import Fastify from 'fastify';
import staticPlugin from '@fastify/static';
import cors from '@fastify/cors';
import helmet from '@fastify/helmet';
import { randomBytes, randomUUID, createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const app = Fastify({ logger: true });
await app.register(cors, { origin: true });
await app.register(helmet, { contentSecurityPolicy: false });

const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
await app.register(staticPlugin, { root: path.join(projectRoot, 'public'), prefix: '/' });
await app.register(staticPlugin, {
  root: path.join(projectRoot, 'node_modules/lucide/dist/umd'),
  prefix: '/vendor/lucide/',
  decorateReply: false,
});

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
  const credential = {
    id: credentialId,
    type: body.type ?? 'Enterprise Registration',
    entityName: body.entityName ?? 'Aster Foundry Ltd.',
    jurisdiction: body.jurisdiction ?? 'IN',
    registrationId: body.registrationId ?? 'U74999IN2026PLC123456',
    subjectDid: body.subjectDid ?? 'did:web:sandbox.entitylocker.io:entities:aster-foundry',
    issuerDid: 'did:web:sandbox.entitylocker.io:issuers:company-registry',
    issuedAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString(),
    status: 'active',
    format: 'VC 2.0',
    hash: createHash('sha256').update(credentialId).digest('hex'),
  };
  state.credentials.unshift(credential);
  addActivity('credential', 'Credential issued', `${credential.type} issued to ${credential.entityName}`);
  return credential;
});

app.get('/api/credentials', async () => state.credentials);

app.post('/api/v1/credentials/issue', async (request) => {
  const body = request.body as { entityName?: string; subjectDid?: string };
  const credentialId = `urn:uuid:${randomUUID()}`;
  const credential = {
    '@context': ['https://www.w3.org/2018/credentials/v1'],
    id: credentialId,
    type: ['VerifiableCredential', 'EnterpriseRegistrationCredential'],
    issuer: 'did:web:sandbox.entitylocker.io:issuers:legacy-registry',
    issuanceDate: new Date().toISOString(),
    expirationDate: new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString(),
    credentialSubject: { id: body.subjectDid ?? 'did:web:sandbox.entitylocker.io:entities:aster-foundry', legalName: body.entityName ?? 'Aster Foundry Ltd.' },
  };
  addActivity('credential', 'V1 credential issued', 'Legacy VC 1.1 JSON-LD credential created');
  return { format: 'application/jwt', credential, jwt: `eyJhbGciOiJFZERTQSJ9.eyJ2YyI6eyJpZCI6IiR7Y3JlZGVudGlhbElkfSJ9fQ.sandbox-signature`, legacy: true };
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
  const valid = Boolean(credential && credential.status === 'active');
  const verification = {
    id: randomUUID(),
    credentialId: body.credentialId,
    audience: body.audience ?? 'did:web:sandbox.entitylocker.io:verifiers:acme-bank',
    valid,
    checks: [
      { name: 'Audience and nonce', status: 'passed' },
      { name: 'W3C VC 2.0 context', status: 'passed' },
      { name: 'Canonical DID resolution', status: 'passed' },
      { name: 'Data Integrity proof', status: valid ? 'passed' : 'failed' },
      { name: 'Credential validity window', status: 'passed' },
      { name: 'Status List 2021', status: valid ? 'passed' : 'failed' },
      { name: 'Holder proof binding', status: 'passed' },
      { name: 'Trust Mark accreditation', status: 'passed' },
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
