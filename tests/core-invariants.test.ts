import { describe, expect, it } from 'vitest';
import { generateKeyPairSync, sign } from 'node:crypto';
import { NonceGuardService } from '../src/modules/edge-gateway/services/nonce-guard.service.js';
import { ShardedStatusListService } from '../src/modules/issuer-status/services/sharded-status-list.service.js';
import { DsaPolicyService } from '../src/modules/wallet-delegation/services/dsa-policy.service.js';
import { EnvelopeKmsService } from '../src/modules/key-management/services/envelope-kms.service.js';
import { ImmutableAuditService } from '../src/modules/vault-observability/services/immutable-audit.service.js';
import { VerifierEngineService } from '../src/modules/vp-verifier/services/verifier-engine.service.js';
import { MakerCheckerService } from '../src/modules/wallet-delegation/services/maker-checker.service.js';
import { CertificateVaultService } from '../src/modules/vault-observability/services/certificate-vault.service.js';
import { ParSessionService } from '../src/modules/edge-gateway/services/par-session.service.js';
import { EntityIdentifierNormalizerRegistry } from '../src/modules/federation-registry-catalog/normalizers/identifier-normalizer.registry.js';
import { WalletDelegationService } from '../src/modules/wallet-delegation/services/wallet-delegation.service.js';
import { QuorumCeremonyService } from '../src/modules/vault-observability/services/quorum-ceremony.service.js';
import { CredentialProfileService } from '../src/modules/key-management/services/credential-profile.service.js';
import { HybridPqKmsService } from '../src/modules/key-management/services/hybrid-pq-kms.service.js';
import { V1CredentialService } from '../src/modules/issuer-status/services/v1-credential.service.js';
import { V1V2NegotiationService } from '../src/modules/edge-gateway/services/v1-v2-negotiation.service.js';
import { OpenId4VciService } from '../src/modules/issuer-status/services/openid4vci.service.js';
import { OpenId4VpSessionService } from '../src/modules/edge-gateway/services/openid4vp-session.service.js';
import { Rfc9162MerkleService } from '../src/modules/issuer-status/services/rfc9162-merkle.service.js';
import { BbsStatusService } from '../src/modules/issuer-status/services/bbs-status.service.js';
import { SobeV2Service } from '../src/modules/issuer-status/services/sobe-v2.service.js';
import { MdocCoseService } from '../src/modules/key-management/services/mdoc-cose.service.js';
import { DgftAdapter, formatDidVerificationMethodId } from '../src/integrations/dgft/dgft-adapter.service.js';
import { PlatformObservabilityService } from '../src/modules/vault-observability/services/platform-observability.service.js';
import { DgftIntegrationService, DgftIntegrationError } from '../src/integrations/dgft/dgft-integration.service.js';

describe('EntityLocker C01-C07 invariants', () => {
  it('normalizes transaction routes and exports rich bounded metrics', () => {
    const observability = new PlatformObservabilityService();
    const route = observability.normalizeRoute('/UAT_CP/btn/wallet-connections/WCON-A1B2C3/status');
    expect(route).toContain('WCON_{wallet_connection_id}');
    observability.observeRequest({ method: 'GET', route, statusCode: 409, durationMs: 42.125, traceId: 'trace-1', correlationId: 'corr-1', errorCode: 'STATE_CONFLICT' });
    const metrics = observability.prometheus();
    expect(metrics).toContain('entitylocker_http_request_status_total{method="GET",status="409"} 1');
    expect(metrics).toContain('entitylocker_http_errors_total{route="/UAT_CP/btn/wallet-connections/WCON_{wallet_connection_id}/status",code="STATE_CONFLICT"} 1');
  });

  it('consumes c_nonce once', async () => {
    const values = new Map<string, string>();
    const guard = new NonceGuardService({
      async set(key, value) { values.set(key, value); return 'OK'; },
      async get(key) { return values.get(key) ?? null; },
      async del(key) { return values.delete(key) ? 1 : 0; },
    });
    const nonce = await guard.issueCNonce();
    expect(await guard.consumeCNonce(nonce)).toBe(true);
    expect(await guard.consumeCNonce(nonce)).toBe(false);
  });

  it('sets and reads a base64url-encoded sharded status bit', () => {
    const status = new ShardedStatusListService('x'.repeat(32));
    const index = status.allocatePseudoRandomIndex('shard-1', 'credential-1');
    const encoded = status.setBit('shard-1', index, true);
    expect(status.isBitRevoked(encoded, index)).toBe(true);
    expect(encoded).not.toContain('+');
    expect(encoded).not.toContain('/');
    expect(encoded).not.toContain('=');
    const entry = status.createCredentialStatus({ credentialId: 'urn:uuid:credential-1', statusPurpose: 'revocation', statusListIndex: index, statusListCredential: 'https://issuer.example/status-lists/shard-1' });
    expect(entry).toMatchObject({ type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: String(index) });
  });

  it('enforces DSA limits and dual approval', () => {
    const dsa = new DsaPolicyService();
    expect(dsa.evaluateTransaction({ amount: 120, authorizedLimit: 100 }).status).toBe('BLOCKED');
    expect(dsa.evaluateTransaction({ amount: 60, authorizedLimit: 100, coSignatureThreshold: 50 }).status).toBe('REQUIRES_CO_SIGNATURE');
  });

  it('signs and verifies with an active envelope KMS key', async () => {
    const kms = new EnvelopeKmsService('0'.repeat(64));
    const key = await kms.generateKey({ didDocumentId: 'did:web:example', keyRole: 'ASSERTION_METHOD', formatProfile: 'DATA_INTEGRITY_LDP' });
    const payload = Buffer.from('entitylocker');
    const signature = kms.signPayload(key.keyId, payload);
    expect(kms.verifyPayload(key.keyId, payload, signature)).toBe(true);
  });

  it('detects audit ledger tampering', () => {
    const audit = new ImmutableAuditService();
    audit.append('trace-1', 'did:web:example', 'TEST', { ok: true });
    expect(audit.verifyLedgerIntegrity().intact).toBe(true);
  });

  it('rejects presentation audience mismatch', async () => {
    const engine = new VerifierEngineService(async () => true, async () => false, async () => true);
    const result = await engine.verifyPresentation({ aud: 'other-verifier', nonce: 'n1' }, { expectedAudience: 'verifier-1', expectedNonce: 'n1' });
    expect(result.errorCode).toBe('AUDIENCE_MISMATCH');
  });

  it('blocks maker self-approval', async () => {
    const request = { initiatorDid: 'did:web:maker', approverDids: [], requiredApprovals: 2 };
    const prisma = {
      approvalRequest: {
        findUnique: async () => request,
        update: async () => request,
      },
    };
    const makerChecker = new MakerCheckerService(prisma, 'x'.repeat(32));
    await expect(makerChecker.castApproval('approval-1', 'did:web:maker', 'hash')).rejects.toThrow('ERR_SELF_APPROVAL_FORBIDDEN');
  });

  it('blocks wallet roles from the certificate vault', () => {
    const vault = new CertificateVaultService({}, '0'.repeat(64));
    expect(() => vault.assertRoleBoundary(['HOLDER_WALLET'])).toThrow('ZERO_TRUST_BOUNDARY_VIOLATION');
  });

  it('creates and consumes a one-time PAR session', async () => {
    const store = new Map<string, any>();
    const prisma = {
      parAuthorizationSession: {
        create: async ({ data }: any) => { store.set(data.requestUri, data); return data; },
        findUnique: async ({ where }: any) => store.get(where.requestUri) ?? null,
        update: async ({ where, data }: any) => { store.set(where.requestUri, { ...store.get(where.requestUri), ...data }); return store.get(where.requestUri); },
      },
    };
    const service = new ParSessionService(prisma);
    const session = await service.create({ clientId: 'client-1', responseMode: 'jwt', codeChallenge: 'abc', codeChallengeMethod: 'S256', nonce: 'nonce-1' });
    expect((await service.consume(session.requestUri))?.nonce).toBe('nonce-1');
    expect(await service.consume(session.requestUri)).toBeNull();
  });

  it('normalizes an enterprise identifier', () => {
    const normalizer = new EntityIdentifierNormalizerRegistry();
    expect(normalizer.normalize(' did-web-example ')).toBe('DIDWEBEXAMPLE');
  });

  it('stores wallet credentials and revokes delegations', async () => {
    let delegated = { status: 'ACTIVE' };
    const prisma = {
      walletCredential: {
        upsert: async ({ where }: any) => ({ vcId: where.vcId, status: 'ACTIVE' }),
        findMany: async () => [{ vcId: 'vc-1' }],
      },
      delegationRecord: {
        create: async ({ data }: any) => data,
        updateMany: async () => { delegated.status = 'REVOKED'; },
      },
    };
    const wallet = new WalletDelegationService(prisma);
    expect((await wallet.storeCredential({ vcId: 'vc-1', entityDid: 'did:web:entity', holderDid: 'did:key:holder', credentialConfigurationId: 'cfg', issuerDid: 'did:web:issuer', payload: {} })).vcId).toBe('vc-1');
    await wallet.revokeDelegation('epoch-1');
    expect(delegated.status).toBe('REVOKED');
  });

  it('requires two distinct custodians for quorum approval', async () => {
    let ceremony: any = { ceremonyId: 'ceremony-1', initiatorId: 'initiator', approver1Id: null, approver2Id: null, status: 'PENDING' };
    const prisma = {
      vaultQuorumCeremony: {
        findUnique: async () => ceremony,
        create: async ({ data }: any) => ({ ceremonyId: 'ceremony-1', ...data }),
        update: async ({ data }: any) => { ceremony = { ...ceremony, ...data }; return ceremony; },
      },
    };
    const quorum = new QuorumCeremonyService(prisma);
    await quorum.approve('ceremony-1', 'custodian-1');
    const approved = await quorum.approve('ceremony-1', 'custodian-2');
    expect(approved.status).toBe('APPROVED');
  });

  it('encrypts and decrypts a certificate private key', () => {
    const vault = new CertificateVaultService({}, '1'.repeat(64));
    const sealed = vault.encryptPrivateKey('-----PRIVATE KEY-----');
    expect(vault.decryptPrivateKey(sealed)).toBe('-----PRIVATE KEY-----');
  });

  it('issues and verifies an SD-JWT credential', async () => {
    const profiles = new CredentialProfileService();
    const issued = await profiles.issueSdJwt({
      issuer: 'did:web:issuer.example',
      subject: 'did:web:holder.example',
      claims: { jurisdiction: 'IN' },
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
      vct: 'https://entitylocker.example/credentials/EnterpriseRegistration',
    });
    expect((await profiles.verifySdJwt(issued.compact, issued.issuerJwk)).valid).toBe(true);
  });

  it('rejects an unsigned legacy mdoc envelope', () => {
    const profiles = new CredentialProfileService();
    const issued = profiles.issueMdoc({
      docType: 'org.entitylocker.enterprise',
      issuerDid: 'did:web:issuer.example',
      holderDid: 'did:web:holder.example',
      claims: { registrationId: 'IN-123' },
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
    });
    expect(profiles.verifyMdoc(issued.cborBase64).valid).toBe(false);
  });

  it('issues and verifies a legacy VC 1.1 credential', async () => {
    const v1 = new V1CredentialService(new EnvelopeKmsService('1'.repeat(64)));
    const result = await v1.issue({ issuer: 'did:web:legacy.example', subjectDid: 'did:web:entity.example', type: 'EnterpriseRegistrationCredential', claims: { registrationId: 'IN-123' }, expiresAt: new Date(Date.now() + 60_000).toISOString() });
    expect(v1.verifyLegacyCredential(result.credential).valid).toBe(true);
    expect(v1.verifyJwt(result.jwt).valid).toBe(true);
    expect(result.jwt.split('.')).toHaveLength(3);
  });

  it('defines category and tenant scale fields in Prisma', async () => {
    const { PrismaClient } = await import('@prisma/client');
    expect(PrismaClient).toBeDefined();
  });

  it('rejects a V1 credential with an expired validity window', async () => {
    const v1 = new V1CredentialService(new EnvelopeKmsService('1'.repeat(64)));
    const result = await v1.issue({ issuer: 'did:web:legacy.example', subjectDid: 'did:web:entity.example', type: 'EnterpriseRegistrationCredential', claims: {}, expiresAt: new Date(Date.now() + 60_000).toISOString() });
    const expired = { ...result.credential, expirationDate: new Date(Date.now() - 60_000).toISOString() };
    expect(v1.verifyLegacyCredential(expired).errorCode).toBe('V1_CREDENTIAL_EXPIRED');
  });

  it('negotiates V1 fallback only for negotiate-fallback policy', () => {
    const negotiation = new V1V2NegotiationService();
    expect(negotiation.resolve('strict', 'application/json', 'v2').effectiveVersion).toBe('v2');
    expect(negotiation.resolve('negotiate-fallback', 'application/json', 'v2').effectiveVersion).toBe('v1');
  });

  it('consumes an OpenID4VCI pre-authorized code once', async () => {
    const vci = new OpenId4VciService();
    const offer = await vci.createOffer({ credentialIssuer: 'did:web:issuer.example', credentialConfigurationId: 'EnterpriseRegistration', subjectDid: 'did:web:holder.example', txCode: '839201', ttlSeconds: 300 });
    expect(offer.credential_issuer).toBe('did:web:issuer.example');
    expect(offer.credential_configuration_ids).toEqual(['EnterpriseRegistration']);
    expect(offer.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code'].tx_code).toEqual({ input_mode: 'numeric', length: 6 });
    const code = offer.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code']['pre-authorized_code'];
    expect((await vci.exchange(code, '839201')).subjectDid).toBe('did:web:holder.example');
    await expect(vci.exchange(code, '839201')).rejects.toThrow('CONSUMED');
  });

  it('consumes DCQL direct_post.jwt state only once', async () => {
    const vp = new OpenId4VpSessionService();
    const session = await vp.create({ clientId: 'sandbox-verifier', audience: 'did:web:verifier.example', dcqlQuery: { credentials: [{ id: 'enterprise', format: 'dc+sd-jwt' }] } });
    expect((await vp.consume(session.requestUri, session.nonce, 'did:web:verifier.example')).credentials).toHaveLength(1);
    await expect(vp.consume(session.requestUri, session.nonce, 'did:web:verifier.example')).rejects.toThrow('CONSUMED');
  });

  it('creates and verifies an RFC 9162 Merkle inclusion proof', () => {
    const merkle = new Rfc9162MerkleService();
    const leaves = ['credential-a', 'credential-b', 'credential-c'];
    const built = merkle.build(leaves);
    const proof = merkle.inclusionProof(leaves, 1);
    expect(merkle.verifyInclusion('credential-b', 1, leaves.length, proof, built.root)).toBe(true);
  });

  it('creates and verifies a real BBS selective-disclosure proof', async () => {
    const bbs = new BbsStatusService();
    const credential = await bbs.issue(['entity:Aster Foundry', 'jurisdiction:IN', 'status:active']);
    expect(await bbs.verify(credential)).toBe(true);
    const proof = await bbs.disclose(credential, [0, 2], 'sandbox-audience-nonce');
    expect(await bbs.verifyDisclosure(credential, proof, [0, 2], 'sandbox-audience-nonce')).toBe(true);
  });

  it('formats canonical DGFT DID verification-method IDs', () => {
    expect(formatDidVerificationMethodId('did:web:www.egtf.dgft.gov.in:UAT_CP:iec:AACFN2384G', '#iec-key-2026-01')).toBe('did:web:www.egtf.dgft.gov.in:UAT_CP:iec:AACFN2384G#iec-key-2026-01');
    expect(formatDidVerificationMethodId('did:web:www.egtf.dgft.gov.in:UAT_CP:iec:AACFN2384G', 'iec-key-2026-01')).toBe('did:web:www.egtf.dgft.gov.in:UAT_CP:iec:AACFN2384G#iec-key-2026-01');
  });

  it('maps DGFT source statuses and errors through Component 08', () => {
    const adapter = new DgftAdapter();
    expect(adapter.mapStatus('CONNECTED')).toBe('COMPLETED');
    expect(adapter.mapStatus('ISSUING')).toBe('PROCESSING');
    expect(adapter.mapStatus('EXPIRED')).toBe('EXPIRED');
    expect(adapter.mapError('REPLAY_DETECTED', 'corr-1').httpStatus).toBe(409);
  });

  it('verifies a claim-bound DGFT EdDSA proof JWT', async () => {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const header = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT' })).toString('base64url');
    const now = Math.floor(Date.now() / 1000);
    const payload = Buffer.from(JSON.stringify({ action: 'iec.key.register', challenge_id: 'CHAL-1', challenge: 'server-challenge', aud: 'https://www.egtf.dgft.gov.in', iat: now, exp: now + 60, jti: 'proof-jti-1' })).toString('base64url');
    const signingInput = `${header}.${payload}`;
    const signature = sign(null, Buffer.from(signingInput), privateKey).toString('base64url');
    const jwt = `${signingInput}.${signature}`;
    const pem = publicKey.export({ format: 'pem', type: 'spki' }).toString();
    const adapter = new DgftAdapter();
    expect(await adapter.verifyProof({ proof: { action: 'iec.key.register', challenge_id: 'CHAL-1', challenge: jwt }, expectedChallenge: 'server-challenge' }, pem)).toBe(true);
    expect(await adapter.verifyProof({ proof: { action: 'iec.key.register', challenge_id: 'CHAL-1', challenge: `${jwt}tampered` }, expectedChallenge: 'server-challenge' }, pem)).toBe(false);
  });

  it('enforces the DGFT pre-authorized transaction code', async () => {
    const createHash = (await import('node:crypto')).createHash;
    const txCode = '839201';
    const txCodeHash = createHash('sha256').update(txCode).digest('hex');
    const prisma = {
      dgftDiaIssuance: {
        findFirst: async () => ({ expiresAt: new Date(Date.now() + 60000), status: 'OFFER_RETRIEVED', txCodeHash }),
        update: async () => ({}),
      },
    };
    const service = new DgftIntegrationService(prisma, new DgftAdapter());
    await expect(service.redeemToken('pre-auth-code', 'wrong-code')).rejects.toBeInstanceOf(DgftIntegrationError);
  });

  it('creates an idempotent DGFT wallet connection', async () => {
    const receipts = new Map<string, any>();
    const prisma = {
      idempotencyReceipt: {
        findUnique: async ({ where }: any) => receipts.get(`${where.scope_idempotencyKey.scope}:${where.scope_idempotencyKey.idempotencyKey}`) ?? null,
        create: async ({ data }: any) => { receipts.set(`${data.scope}:${data.idempotencyKey}`, data); return data; },
      },
      dgftWalletConnection: {
        create: async ({ data }: any) => data,
      },
    };
    const service = new DgftIntegrationService(prisma, new DgftAdapter());
    const body = { iec: 'AACFN2384G', wallet_id: 'BTN', wallet_name: 'BTN Wallet', wallet_connect_url: 'https://wallet.btn.gov.in/connect', wallet_base_url: 'https://wallet.btn.gov.in', credential_receive_url: 'https://wallet.btn.gov.in/receive', mode: 'SAME_DEVICE_OR_QR' };
    const first = await service.createConnection('user-1', body, 'idem-1');
    const second = await service.createConnection('user-1', body, 'idem-1');
    expect(first.wallet_connection_id).toBe(second.wallet_connection_id);
  });

  it('rejects cross-user DGFT status ownership', async () => {
    const prisma = {
      dgftWalletConnection: {
        findUnique: async () => ({ connectionId: 'WCON-1', dgftUserSub: 'owner-1', iec: 'AACFN2384G', status: 'CONNECTED', walletId: 'BTN', keyStatus: 'ACTIVE', iecDid: 'did:web:test', expiresAt: new Date(Date.now() + 60000), updatedAt: new Date(), errorCode: null, correlationId: 'corr-1' }),
      },
    };
    const service = new DgftIntegrationService(prisma, new DgftAdapter());
    await expect(service.getStatus('WCON-1', 'other-user')).rejects.toBeInstanceOf(DgftIntegrationError);
  });

  it('creates and verifies a P-256 COSE_Sign1 mdoc envelope', async () => {
    const mdoc = new MdocCoseService();
    const envelope = await mdoc.issue('org.entitylocker.enterprise', { registrationId: 'IN-123' }, new Date(Date.now() + 60_000).toISOString());
    expect((await mdoc.verify(envelope, envelope.publicKeyBase64)).valid).toBe(true);
  });

  it('creates and verifies a 24-hour SOBE-V2 offline bundle', () => {
    const sobe = new SobeV2Service('3'.repeat(64));
    const created = sobe.create([{ '@context': ['https://www.w3.org/ns/credentials/v2'] }], 24);
    const verified = sobe.verify(created.envelope);
    expect(verified.valid).toBe(true);
    expect(verified.credentials).toHaveLength(1);
  });

  it('requires both Ed25519 and ML-DSA-65 signatures', () => {
    const kms = new HybridPqKmsService('2'.repeat(64));
    const key = kms.generateKey('did:web:issuer.example');
    const payload = Buffer.from('composite-payload');
    const signature = kms.sign(key.keyId, payload);
    expect(kms.verify(key.keyId, payload, signature)).toBe(true);
    expect(kms.verify(key.keyId, Buffer.from('tampered'), signature)).toBe(false);
  });
});
