import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { PrismaClient } from '@prisma/client';
import { PrismaPg } from '@prisma/adapter-pg';
import { loadMcpConfig, assertPartnerReady } from './mcp-config.js';
import { DgftAdapter } from '../integrations/dgft/dgft-adapter.service.js';
import { DgftIntegrationService } from '../integrations/dgft/dgft-integration.service.js';
import { CredentialProfileService } from '../modules/key-management/services/credential-profile.service.js';

export interface SandboxCredential {
  id: string;
  type: string;
  subjectDid: string;
  issuerDid: string;
  format: 'vc+sd-jwt';
  compact: string;
  issuerJwk: Record<string, unknown>;
  status: 'active' | 'revoked';
  issuedAt: string;
  expiresAt: string;
}

export function createEntityLockerMcpServer() {
  const config = loadMcpConfig();
  const server = new McpServer(
    { name: 'entitylocker-dgft-sandbox-mcp', version: '1.0.0' },
    {
      instructions:
        'EntityLocker partner MCP server for sandbox and DGFT operations. Never expose pre-authorized codes, access tokens, private keys or wallet receipt secrets.',
    },
  );

  const sandboxCredentials = new Map<string, SandboxCredential>();
  const credentialProfiles = new CredentialProfileService();
  const partnerTransactions = new Map<string, { accessToken: string; expiresAt: number }>();

  let prisma: PrismaClient | undefined;
  let dgft: DgftIntegrationService | undefined;
  if (config.environment === 'partner') {
    assertPartnerReady(config);
    const adapter = new PrismaPg({ connectionString: process.env.DATABASE_URL });
    prisma = new PrismaClient({ adapter });
    dgft = new DgftIntegrationService(prisma, new DgftAdapter());
  }

  server.registerTool('entitylocker_health', {
    title: 'EntityLocker MCP health',
    description: 'Report MCP environment and dependency readiness without secrets.',
    annotations: { readOnlyHint: true, openWorldHint: false },
  }, async () => toolText({
    environment: config.environment,
    partnerOrigin: config.environment === 'partner' ? config.partnerOrigin : 'sandbox',
    partnerConfigured: config.partnerTokenConfigured,
    databaseConfigured: config.databaseConfigured,
    redisConfigured: config.redisConfigured,
  }));

  server.registerTool('sandbox_issue_sd_jwt', {
    title: 'Issue sandbox SD-JWT VC',
    description: 'Issue a sandbox-only holder-bound SD-JWT VC. This tool never writes DGFT partner state.',
    inputSchema: {
      subjectDid: z.string().startsWith('did:').describe('Holder DID'),
      type: z.string().min(1).optional().describe('Human-readable credential type'),
      jurisdiction: z.string().optional(),
      registrationId: z.string().optional(),
      ttlSeconds: z.number().int().positive().max(31536000).optional(),
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  }, async (args) => {
    if (config.environment !== 'sandbox') throw new Error('SANDBOX_MODE_REQUIRED');
    const ttlSeconds = args.ttlSeconds ?? 86400;
    const subjectDid = args.subjectDid;
    const issuerDid = 'did:web:sandbox.entitylocker.io:issuers:company-registry';
    const expiresAt = new Date(Date.now() + ttlSeconds * 1000).toISOString();
    const issued = await credentialProfiles.issueSdJwt({
      issuer: issuerDid,
      subject: subjectDid,
      claims: {
        jurisdiction: args.jurisdiction ?? 'IN',
        registrationId: args.registrationId ?? 'U74999IN2026PLC123456',
      },
      expiresAt,
      vct: 'https://sandbox.entitylocker.io/credentials/EnterpriseRegistration',
    });
    const credential: SandboxCredential = {
      id: `urn:uuid:${randomUUID()}`,
      type: args.type ?? 'Enterprise Registration',
      subjectDid,
      issuerDid,
      format: 'vc+sd-jwt',
      compact: issued.compact,
      issuerJwk: issued.issuerJwk,
      status: 'active',
      issuedAt: new Date().toISOString(),
      expiresAt,
    };
    sandboxCredentials.set(credential.id, credential);
    return toolText({
      environment: 'sandbox',
      credential: {
        id: credential.id,
        type: credential.type,
        subjectDid: credential.subjectDid,
        issuerDid: credential.issuerDid,
        format: credential.format,
        status: credential.status,
        issuedAt: credential.issuedAt,
        expiresAt: credential.expiresAt,
      },
    });
  });

  server.registerTool('sandbox_verify_sd_jwt', {
    title: 'Verify sandbox SD-JWT VC',
    description: 'Verify a sandbox credential by ID using its local issuer JWK.',
    inputSchema: { credentialId: z.string().min(1) },
    annotations: { readOnlyHint: true, openWorldHint: false },
  }, async ({ credentialId }) => {
    if (config.environment !== 'sandbox') throw new Error('SANDBOX_MODE_REQUIRED');
    const credential = sandboxCredentials.get(credentialId);
    if (!credential) return toolText({ environment: 'sandbox', valid: false, errorCode: 'CREDENTIAL_NOT_FOUND' });
    const result = await credentialProfiles.verifySdJwt(credential.compact, credential.issuerJwk);
    return toolText({ environment: 'sandbox', credentialId, valid: result.valid && credential.status === 'active', errorCode: result.errorCode, status: credential.status });
  });

  server.registerTool('sandbox_revoke_credential', {
    title: 'Revoke sandbox credential',
    description: 'Revoke a sandbox credential locally. Never affects partner or DGFT state.',
    inputSchema: { credentialId: z.string().min(1) },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
  }, async ({ credentialId }) => {
    if (config.environment !== 'sandbox') throw new Error('SANDBOX_MODE_REQUIRED');
    const credential = sandboxCredentials.get(credentialId);
    if (!credential) return toolText({ environment: 'sandbox', valid: false, errorCode: 'CREDENTIAL_NOT_FOUND' });
    credential.status = 'revoked';
    return toolText({ environment: 'sandbox', credentialId, status: credential.status });
  });

  server.registerTool('sandbox_list_credentials', {
    title: 'List sandbox credentials',
    description: 'List sandbox credential summaries without compact SD-JWT values or private material.',
    annotations: { readOnlyHint: true, openWorldHint: false },
  }, async () => toolText({
    environment: 'sandbox',
    credentials: [...sandboxCredentials.values()].map(({ compact, issuerJwk, ...summary }) => summary),
  }));

  server.registerTool('dgft_create_wallet_connection', {
    title: 'Create DGFT wallet connection',
    description: 'Create a DGFT wallet connection using the partner integration service.',
    inputSchema: {
      dgftUserSub: z.string().min(1),
      idempotencyKey: z.string().uuid(),
      iec: z.string().min(10).max(15),
      walletId: z.string().min(1),
      walletName: z.string().optional(),
      walletBaseUrl: z.string().url(),
      walletConnectUrl: z.string().url(),
      credentialReceiveUrl: z.string().url(),
      mode: z.enum(['SAME_DEVICE_OR_QR']).optional(),
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  }, async (args) => {
    assertPartnerReady(config);
    if (!dgft) throw new Error('DGFT_SERVICE_NOT_INITIALIZED');
    const result = await dgft.createConnection(args.dgftUserSub, {
      iec: args.iec,
      wallet_id: args.walletId,
      wallet_name: args.walletName,
      wallet_base_url: args.walletBaseUrl,
      wallet_connect_url: args.walletConnectUrl,
      credential_receive_url: args.credentialReceiveUrl,
      mode: args.mode,
    }, args.idempotencyKey);
    return toolText(redactSensitiveResponse(result));
  });

  server.registerTool('dgft_get_wallet_connection_status', {
    title: 'Get DGFT wallet connection status',
    description: 'Get authoritative wallet connection status for an authorized DGFT user.',
    inputSchema: { walletConnectionId: z.string().startsWith('WCON-'), dgftUserSub: z.string().min(1) },
    annotations: { readOnlyHint: true, openWorldHint: true },
  }, async ({ walletConnectionId, dgftUserSub }) => {
    assertPartnerReady(config);
    if (!prisma) throw new Error('PRISMA_NOT_INITIALIZED');
    const connection = await prisma.dgftWalletConnection.findUnique({ where: { connectionId: walletConnectionId } });
    if (!connection || connection.dgftUserSub !== dgftUserSub) throw new Error('TRANSACTION_NOT_FOUND');
    return toolText({
      environment: 'partner',
      wallet_connection_id: connection.connectionId,
      status: connection.status,
      terminal: ['CONNECTED', 'REJECTED', 'EXPIRED', 'FAILED', 'CANCELLED'].includes(connection.status),
      expires_at: connection.expiresAt.toISOString(),
      updated_at: connection.updatedAt.toISOString(),
    });
  });

  server.registerTool('dgft_get_issuance_status', {
    title: 'Get DGFT issuance status',
    description: 'Get authoritative IEC DIA issuance status for an authorized DGFT user.',
    inputSchema: { issuanceId: z.string().startsWith('ISS-'), dgftUserSub: z.string().min(1) },
    annotations: { readOnlyHint: true, openWorldHint: true },
  }, async ({ issuanceId, dgftUserSub }) => {
    assertPartnerReady(config);
    if (!dgft) throw new Error('DGFT_SERVICE_NOT_INITIALIZED');
    const status = await dgft.getIssuanceStatus(issuanceId, dgftUserSub);
    return toolText(redactSensitiveResponse(status));
  });

  server.registerTool('dgft_create_credential_offer', {
    title: 'Create DGFT IEC DIA credential offer',
    description: 'Create an IEC DIA offer only for an already connected DGFT wallet.',
    inputSchema: {
      dgftUserSub: z.string().min(1),
      idempotencyKey: z.string().uuid(),
      walletConnectionId: z.string().startsWith('WCON-'),
      iec: z.string().min(10).max(15),
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  }, async (args) => {
    assertPartnerReady(config);
    if (!dgft) throw new Error('DGFT_SERVICE_NOT_INITIALIZED');
    const result = await dgft.createOffer(args.dgftUserSub, {
      wallet_connection_id: args.walletConnectionId,
      credential_configuration_id: 'IEC_DIA',
      iec: args.iec,
    }, args.idempotencyKey);
    return toolText(redactSensitiveResponse(result));
  });

  server.registerTool('dgft_get_wallet_connection', {
    title: 'Get DGFT wallet connection',
    description: 'Get safe wallet-facing transaction context after DGFT-user ownership validation.',
    inputSchema: { walletConnectionId: z.string().startsWith('WCON-'), dgftUserSub: z.string().min(1) },
    annotations: { readOnlyHint: true, openWorldHint: true },
  }, async ({ walletConnectionId, dgftUserSub }) => {
    assertPartnerReady(config);
    if (!prisma) throw new Error('PRISMA_NOT_INITIALIZED');
    const connection = await prisma.dgftWalletConnection.findUnique({ where: { connectionId: walletConnectionId } });
    if (!connection || connection.dgftUserSub !== dgftUserSub) throw new Error('TRANSACTION_NOT_FOUND');
    const result = await dgft!.getConnection(walletConnectionId);
    return toolText(redactSensitiveResponse(result));
  });

  server.registerTool('dgft_request_key_challenge', {
    title: 'Request DGFT IEC key challenge',
    description: 'Request a one-time Ed25519 key-registration challenge.',
    inputSchema: {
      walletConnectionId: z.string().startsWith('WCON-'),
      idempotencyKey: z.string().uuid(),
      keyId: z.string().min(1),
      publicKey: z.string().startsWith('z'),
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  }, async ({ walletConnectionId, idempotencyKey, keyId, publicKey }) => {
    assertPartnerReady(config);
    const result = await dgft!.requestChallenge(walletConnectionId, idempotencyKey, {
      key: { key_id: keyId, key_type: 'Ed25519', key_format: 'multibase', public_key: publicKey },
    });
    return toolText(redactSensitiveResponse(result));
  });

  server.registerTool('dgft_complete_wallet_connection', {
    title: 'Complete DGFT wallet connection',
    description: 'Verify a signed key-registration proof and atomically activate the wallet key.',
    inputSchema: {
      walletConnectionId: z.string().startsWith('WCON-'),
      idempotencyKey: z.string().uuid(),
      keyId: z.string().min(1),
      publicKey: z.string().startsWith('z'),
      proofJwt: z.string().min(20),
      challengeId: z.string().min(1),
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  }, async ({ walletConnectionId, idempotencyKey, keyId, publicKey, proofJwt, challengeId }) => {
    assertPartnerReady(config);
    const result = await dgft!.completeConnection(walletConnectionId, idempotencyKey, {
      key: { key_id: keyId, key_type: 'Ed25519', key_format: 'multibase', public_key: publicKey },
      proof: { challenge_id: challengeId, challenge: proofJwt },
    });
    return toolText(redactSensitiveResponse(result));
  });

  server.registerTool('dgft_get_credential_offer', {
    title: 'Get DGFT credential offer',
    description: 'Retrieve the OpenID4VCI credential offer and transaction code metadata.',
    inputSchema: { offerId: z.string().startsWith('OFR-') },
    annotations: { readOnlyHint: true, openWorldHint: true },
  }, async ({ offerId }) => {
    assertPartnerReady(config);
    const result = await dgft!.getOffer(offerId);
    return toolText(redactSensitiveResponse(result));
  });

  server.registerTool('dgft_redeem_pre_authorized_code', {
    title: 'Redeem DGFT pre-authorized code',
    description: 'Redeem the pre-authorized code and transaction code. Bearer token material is never returned.',
    inputSchema: {
      preAuthorizedCode: z.string().min(20),
      txCode: z.string().regex(/^\d{6}$/),
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  }, async ({ preAuthorizedCode, txCode }) => {
    assertPartnerReady(config);
    const result = await dgft!.redeemToken(preAuthorizedCode, txCode);
    const accessToken = typeof result.access_token === 'string' ? result.access_token : '';
    if (!accessToken) throw new Error('ACCESS_TOKEN_NOT_AVAILABLE');
    const expiresIn = typeof result.expires_in === 'number' ? result.expires_in : 300;
    const mcpTransactionId = `MCP-TX-${randomUUID().replace(/-/g, '').slice(0, 16).toUpperCase()}`;
    partnerTransactions.set(mcpTransactionId, { accessToken, expiresAt: Date.now() + expiresIn * 1000 });
    return toolText({ environment: 'partner', mcpTransactionId, status: 'TOKEN_REDEEMED', secretReturned: false, expiresIn });
  });

  server.registerTool('dgft_issue_nonce', {
    title: 'Issue DGFT credential nonce',
    description: 'Issue a wallet nonce for an already redeemed partner credential transaction.',
    inputSchema: { mcpTransactionId: z.string().startsWith('MCP-TX-') },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  }, async ({ mcpTransactionId }) => {
    assertPartnerReady(config);
    const transaction = partnerTransactions.get(mcpTransactionId);
    if (!transaction || transaction.expiresAt <= Date.now()) {
      partnerTransactions.delete(mcpTransactionId);
      throw new Error('MCP_TRANSACTION_EXPIRED');
    }
    const result = await dgft!.issueNonce(transaction.accessToken);
    return toolText(redactSensitiveResponse(result));
  });

  server.registerTool('dgft_issue_credential', {
    title: 'Issue DGFT IEC credential',
    description: 'Submit the holder proof and issue the IEC DIA credential.',
    inputSchema: {
      mcpTransactionId: z.string().startsWith('MCP-TX-'),
      idempotencyKey: z.string().uuid(),
      credentialConfigurationId: z.literal('IEC_DIA'),
      proofJwt: z.string().min(20),
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  }, async ({ mcpTransactionId, idempotencyKey, credentialConfigurationId, proofJwt }) => {
    assertPartnerReady(config);
    const transaction = partnerTransactions.get(mcpTransactionId);
    if (!transaction || transaction.expiresAt <= Date.now()) {
      partnerTransactions.delete(mcpTransactionId);
      throw new Error('MCP_TRANSACTION_EXPIRED');
    }
    const result = await dgft!.issueCredential(transaction.accessToken, idempotencyKey, {
      credential_configuration_id: credentialConfigurationId,
      proofs: { jwt: [proofJwt] },
    });
    return toolText(redactSensitiveResponse(result));
  });

  server.registerTool('dgft_complete_issuance', {
    title: 'Complete DGFT issuance',
    description: 'Confirm wallet storage using the signed receipt and notification identifier.',
    inputSchema: {
      issuanceId: z.string().startsWith('ISS-'),
      idempotencyKey: z.string().uuid(),
      offerId: z.string().startsWith('OFR-'),
      notificationId: z.string().startsWith('NTF-'),
      walletReceiptJti: z.string().min(1),
      walletReceipt: z.string().min(20),
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  }, async ({ issuanceId, idempotencyKey, offerId, notificationId, walletReceiptJti, walletReceipt }) => {
    assertPartnerReady(config);
    const result = await dgft!.completeIssuance(issuanceId, idempotencyKey, {
      offer_id: offerId,
      notification_id: notificationId,
      storage_status: 'STORED',
      wallet_receipt_jti: walletReceiptJti,
      wallet_receipt: walletReceipt,
    });
    return toolText(redactSensitiveResponse(result));
  });

  server.registerTool('dgft_resolve_iec_did', {
    title: 'Resolve DGFT IEC DID',
    description: 'Resolve the public DID document for a DGFT IEC identifier.',
    inputSchema: { iec: z.string().regex(/^[A-Z0-9]{10,15}$/) },
    annotations: { readOnlyHint: true, openWorldHint: true },
  }, async ({ iec }) => {
    assertPartnerReady(config);
    if (!prisma) throw new Error('PRISMA_NOT_INITIALIZED');
    const did = `did:web:www.egtf.dgft.gov.in:UAT_CP:iec:${iec}`;
    const connection = await prisma.dgftWalletConnection.findFirst({ where: { iec, status: 'CONNECTED', keyStatus: 'ACTIVE' }, orderBy: { completedAt: 'desc' } });
    return toolText({
      '@context': ['https://www.w3.org/ns/did/v1'],
      id: did,
      verificationMethod: connection?.keyId && connection.publicKeyMultibase ? [{ id: `${did}${connection.keyId.startsWith('#') ? connection.keyId : `#${connection.keyId}`}`, type: 'Ed25519VerificationKey2020', controller: did, publicKeyMultibase: connection.publicKeyMultibase }] : [],
      authentication: connection?.keyId ? [`${did}${connection.keyId.startsWith('#') ? connection.keyId : `#${connection.keyId}`}`] : [],
      assertionMethod: connection?.keyId ? [`${did}${connection.keyId.startsWith('#') ? connection.keyId : `#${connection.keyId}`}`] : [],
    });
  });

  server.registerResource('entitylocker://mcp/capabilities', 'EntityLocker MCP capabilities', {
    title: 'MCP capabilities',
    description: 'Environment, partner and sandbox capabilities.',
    mimeType: 'application/json',
  }, async () => ({
    contents: [{ uri: 'entitylocker://mcp/capabilities', mimeType: 'application/json', text: JSON.stringify({
      environment: config.environment,
      tools: [
        'entitylocker_health',
        'sandbox_issue_sd_jwt', 'sandbox_verify_sd_jwt', 'sandbox_revoke_credential', 'sandbox_list_credentials',
        'dgft_create_wallet_connection', 'dgft_get_wallet_connection', 'dgft_get_wallet_connection_status',
        'dgft_request_key_challenge', 'dgft_complete_wallet_connection',
        'dgft_create_credential_offer', 'dgft_get_credential_offer', 'dgft_redeem_pre_authorized_code',
        'dgft_issue_nonce', 'dgft_issue_credential', 'dgft_complete_issuance',
        'dgft_get_issuance_status', 'dgft_resolve_iec_did'
      ],
      secretsExcluded: ['pre_authorized_code', 'access_token', 'wallet_receipt', 'private_key', 'issuer_private_key'],
    }) }],
  }));

  server.registerResource('entitylocker://dgft/metadata/credential-issuer', 'DGFT credential issuer metadata', {
    title: 'DGFT OpenID4VCI issuer metadata',
    description: 'Public OID4VCI credential issuer metadata shape.',
    mimeType: 'application/json',
  }, async () => ({
    contents: [{ uri: 'entitylocker://dgft/metadata/credential-issuer', mimeType: 'application/json', text: JSON.stringify({
      credential_issuer: 'https://www.egtf.dgft.gov.in/UAT_CP/oid4vci',
      credential_endpoint: 'https://www.egtf.dgft.gov.in/UAT_CP/oid4vci/credential',
      nonce_endpoint: 'https://www.egtf.dgft.gov.in/UAT_CP/oid4vci/nonce',
      credential_configurations_supported: { IEC_DIA: { format: 'dc+sd-jwt', scope: 'iec_dia', cryptographic_binding_methods_supported: ['jwk'], credential_signing_alg_values_supported: ['EdDSA'] } },
    }) }],
  }));

  server.registerResource('entitylocker://dgft/metadata/oauth-authorization-server', 'DGFT OAuth authorization server metadata', {
    title: 'DGFT OAuth authorization server metadata',
    description: 'Public OAuth/OpenID4VCI authorization server metadata shape.',
    mimeType: 'application/json',
  }, async () => ({
    contents: [{ uri: 'entitylocker://dgft/metadata/oauth-authorization-server', mimeType: 'application/json', text: JSON.stringify({
      issuer: 'https://www.egtf.dgft.gov.in/UAT_CP/oid4vci',
      token_endpoint: 'https://www.egtf.dgft.gov.in/UAT_CP/oid4vci/token',
      grant_types_supported: ['urn:ietf:params:oauth:grant-type:pre-authorized_code'],
      token_endpoint_auth_methods_supported: ['none'],
    }) }],
  }));

  server.registerResource('entitylocker://dgft/error-catalog', 'DGFT stable error catalog', {
    title: 'DGFT error catalog',
    description: 'Stable DGFT integration error codes and retry policy.',
    mimeType: 'application/json',
  }, async () => ({
    contents: [{ uri: 'entitylocker://dgft/error-catalog', mimeType: 'application/json', text: JSON.stringify({
      errors: {
        400: ['KEY_FORMAT_INVALID', 'PROOF_INVALID', 'PROOF_CONTEXT_INVALID'],
        401: ['WALLET_AUTHENTICATION_FAILED'],
        403: ['IEC_NOT_AUTHORIZED'],
        404: ['TRANSACTION_NOT_FOUND'],
        409: ['REPLAY_DETECTED', 'STATE_CONFLICT'],
        410: ['TRANSACTION_EXPIRED'],
        422: ['POLICY_VIOLATION'],
        429: ['RATE_LIMITED'],
        503: ['TEMPORARILY_UNAVAILABLE'],
      },
    }) }],
  }));

  server.registerPrompt('partner_dgft_diagnostics', {
    title: 'DGFT partner diagnostics',
    description: 'Safely diagnose a DGFT wallet connection or issuance transaction.',
    argsSchema: {
      walletConnectionId: z.string().optional(),
      issuanceId: z.string().optional(),
      dgftUserSub: z.string().min(1),
    },
  }, async (args) => ({
    messages: [{ role: 'user', content: { type: 'text', text: `Diagnose EntityLocker DGFT transaction for user ${args.dgftUserSub}. Wallet connection: ${args.walletConnectionId ?? 'not supplied'}. Issuance: ${args.issuanceId ?? 'not supplied'}. Never request or print secrets.` } }],
  }));

  return { server, prisma };
}

function toolText(value: Record<string, unknown>): { content: Array<{ type: 'text'; text: string }> } {
  return { content: [{ type: 'text', text: JSON.stringify(value, null, 2) }] };
}

export function redactSensitiveResponse(value: Record<string, unknown>): Record<string, unknown> {
  const sensitiveKeys = new Set([
    'access_token', 'pre_authorized_code', 'preAuthorizedCode', 'wallet_receipt',
    'walletReceipt', 'private_key', 'issuer_private_key', 'privateKey', 'tx_code',
  ]);

  const redact = (input: unknown): unknown => {
    if (Array.isArray(input)) return input.map(redact);
    if (!input || typeof input !== 'object') return input;
    const output: Record<string, unknown> = {};
    for (const [key, nested] of Object.entries(input as Record<string, unknown>)) {
      output[key] = sensitiveKeys.has(key) ? '[REDACTED]' : redact(nested);
    }
    return output;
  };

  return redact(value) as Record<string, unknown>;
}
