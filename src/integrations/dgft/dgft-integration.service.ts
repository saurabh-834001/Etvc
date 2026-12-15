import { createHash, randomBytes, randomInt, randomUUID } from 'node:crypto';
import type { DgftAdapter } from './dgft-adapter.service.js';
import { multibaseEd25519ToJwk } from './dgft-adapter.service.js';
import { CredentialProfileService } from '../../modules/key-management/services/credential-profile.service.js';

export class DgftIntegrationError extends Error {
  constructor(public readonly httpStatus: number, public readonly code: string, message: string, public readonly retryable: boolean, public readonly correlationId: string) {
    super(message);
  }
}

export class DgftIntegrationService {
  constructor(private readonly prisma: any, private readonly adapter: DgftAdapter) {}

  private error(code: string, correlationId = randomUUID(), message?: string): DgftIntegrationError {
    const mapped = this.adapter.mapError(code, correlationId, message);
    return new DgftIntegrationError(mapped.httpStatus, mapped.code, mapped.message, mapped.retryable, mapped.correlationId);
  }

  private async idempotency(scope: string, idempotencyKey: string | undefined, request: Record<string, unknown>): Promise<{ receipt?: any; hash: string }> {
    if (!idempotencyKey) throw this.error('STATE_CONFLICT', undefined, 'Idempotency-Key is required.');
    const hash = createHash('sha256').update(JSON.stringify(request)).digest('hex');
    const existing = await this.prisma.idempotencyReceipt.findUnique({ where: { scope_idempotencyKey: { scope, idempotencyKey } } });
    if (existing) {
      if (existing.requestHash !== hash) throw this.error('REPLAY_DETECTED');
      return { receipt: existing, hash };
    }
    return { hash };
  }

  private async saveIdempotency(scope: string, idempotencyKey: string, hash: string, status: number, response: Record<string, unknown>): Promise<void> {
    await this.prisma.idempotencyReceipt.create({
      data: {
        scope,
        idempotencyKey,
        requestHash: hash,
        responseStatus: status,
        responseJson: response,
        expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000),
      },
    });
  }

  async createConnection(dgftUserSub: string, body: Record<string, unknown>, idempotencyKey: string): Promise<Record<string, unknown>> {
    const scope = `dgft:create-connection:${dgftUserSub}`;
    const idem = await this.idempotency(scope, idempotencyKey, body);
    if (idem.receipt) return idem.receipt.responseJson;

    const iec = typeof body.iec === 'string' ? body.iec : '';
    if (!iec || typeof body.wallet_id !== 'string') throw this.error('POLICY_VIOLATION');
    const connectionId = `WCON-${randomUUID().replace(/-/g, '').slice(0, 12).toUpperCase()}`;
    const expiresAt = new Date(Date.now() + 15 * 60 * 1000);
    const correlationId = randomUUID();
    const walletConnectUrl = typeof body.wallet_connect_url === 'string' ? body.wallet_connect_url : '';
    if (!walletConnectUrl) throw this.error('POLICY_VIOLATION');

    await this.prisma.dgftWalletConnection.create({
      data: {
        connectionId,
        dgftUserSub,
        iec,
        walletId: String(body.wallet_id),
        walletName: String(body.wallet_name ?? body.wallet_id),
        walletBaseUrl: String(body.wallet_base_url ?? ''),
        walletConnectUrl,
        credentialReceiveUrl: String(body.credential_receive_url ?? ''),
        mode: String(body.mode ?? 'SAME_DEVICE_OR_QR'),
        status: 'PENDING_WALLET',
        expiresAt,
        correlationId,
      },
    });

    const launchUrl = `${walletConnectUrl}?tx=${encodeURIComponent(connectionId)}`;
    const response = {
      wallet_connection_id: connectionId,
      status: 'PENDING_WALLET',
      wallet_launch_url: launchUrl,
      qr_payload: launchUrl,
      status_url: `/UAT_CP/btn/wallet-connections/${connectionId}/status`,
      poll_after_seconds: 2,
      expires_at: expiresAt.toISOString(),
    };
    await this.saveIdempotency(scope, idempotencyKey, idem.hash, 201, response);
    return response;
  }

  async getConnection(connectionId: string): Promise<Record<string, unknown>> {
    const connection = await this.prisma.dgftWalletConnection.findUnique({ where: { connectionId } });
    if (!connection) throw this.error('TRANSACTION_NOT_FOUND');
    if (connection.expiresAt <= new Date() && connection.status !== 'CONNECTED') throw this.error('TRANSACTION_EXPIRED');
    return {
      wallet_connection_id: connection.connectionId,
      iec: connection.iec,
      wallet_id: connection.walletId,
      status: connection.status,
      allowed_key_types: ['Ed25519'],
      expires_at: connection.expiresAt.toISOString(),
    };
  }

  async requestChallenge(connectionId: string, idempotencyKey: string, body: Record<string, unknown>): Promise<Record<string, unknown>> {
    const scope = `dgft:challenge:${connectionId}`;
    const idem = await this.idempotency(scope, idempotencyKey, body);
    if (idem.receipt) return idem.receipt.responseJson;

    const connection = await this.prisma.dgftWalletConnection.findUnique({ where: { connectionId } });
    if (!connection) throw this.error('TRANSACTION_NOT_FOUND');
    if (connection.expiresAt <= new Date()) throw this.error('TRANSACTION_EXPIRED');
    if (!['PENDING_WALLET', 'WALLET_OPENED', 'PENDING_CHALLENGE'].includes(connection.status)) throw this.error('STATE_CONFLICT');

    const key = body.key as { key_id?: string; key_type?: string; key_format?: string; public_key?: string } | undefined;
    if (!key || key.key_type !== 'Ed25519' || key.key_format !== 'multibase' || !key.public_key?.startsWith('z')) throw this.error('KEY_FORMAT_INVALID');

    const challengeId = `CHAL-IEC-${randomBytes(6).toString('hex').toUpperCase()}`;
    const nonceJti = `iec-proof-${randomBytes(8).toString('base64url')}`;
    const challenge = randomBytes(32).toString('base64url');
    const expiresAt = new Date(Date.now() + 120 * 1000);

    await this.prisma.dgftKeyChallenge.create({
      data: {
        challengeId,
        connectionId: connection.id,
        challenge,
        action: 'iec.key.register',
        audience: 'https://www.egtf.dgft.gov.in',
        nonceJti,
        expiresAt,
        idempotencyKey,
      },
    });
    await this.prisma.dgftWalletConnection.update({
      where: { id: connection.id },
      data: { status: 'PENDING_CHALLENGE', keyId: key.key_id, keyType: key.key_type, publicKeyMultibase: key.public_key },
    });

    const response = { challenge_id: challengeId, challenge, aud: 'https://www.egtf.dgft.gov.in', action: 'iec.key.register', expires_at: expiresAt.toISOString() };
    await this.saveIdempotency(scope, idempotencyKey, idem.hash, 200, response);
    return response;
  }

  async completeConnection(connectionId: string, idempotencyKey: string, body: Record<string, unknown>): Promise<Record<string, unknown>> {
    const scope = `dgft:complete-connection:${connectionId}`;
    const idem = await this.idempotency(scope, idempotencyKey, body);
    if (idem.receipt) return idem.receipt.responseJson;

    const connection = await this.prisma.dgftWalletConnection.findUnique({ where: { connectionId }, include: { challenges: true } });
    if (!connection) throw this.error('TRANSACTION_NOT_FOUND');
    if (connection.expiresAt <= new Date()) throw this.error('TRANSACTION_EXPIRED');
    if (!['PENDING_CHALLENGE', 'VERIFYING'].includes(connection.status)) throw this.error('STATE_CONFLICT');

    const proof = body.proof as Record<string, unknown> | undefined;
    const key = body.key as { key_id?: string; key_type?: string; key_format?: string; public_key?: string } | undefined;
    if (!key || key.key_type !== 'Ed25519' || key.key_format !== 'multibase' || !key.public_key?.startsWith('z')) throw this.error('KEY_FORMAT_INVALID');
    if (!proof || key.public_key !== connection.publicKeyMultibase) throw this.error('PROOF_CONTEXT_INVALID');

    const challengeId = typeof proof.challenge_id === 'string' ? proof.challenge_id : '';
    const challenge = connection.challenges.find((item: any) => item.challengeId === challengeId);
    if (!challenge || challenge.consumedAt || challenge.expiresAt <= new Date()) throw this.error('REPLAY_DETECTED');

    const proofValid = await this.adapter.verifyProof({ proof, expectedChallenge: challenge.challenge }, key.public_key);
    if (!proofValid) throw this.error('PROOF_INVALID');

    const iecDid = `did:web:www.egtf.dgft.gov.in:UAT_CP:iec:${connection.iec}`;
    await this.prisma.$transaction([
      this.prisma.dgftKeyChallenge.update({ where: { id: challenge.id }, data: { consumedAt: new Date() } }),
      this.prisma.dgftWalletConnection.update({ where: { id: connection.id }, data: { status: 'CONNECTED', iecDid, keyStatus: 'ACTIVE', keyId: key.key_id, keyType: key.key_type, publicKeyMultibase: key.public_key, completedAt: new Date() } }),
    ]);

    const response = { wallet_connection_id: connection.connectionId, status: 'CONNECTED', iec_did: iecDid, key_id: key.key_id, did_document_url: `https://www.egtf.dgft.gov.in/UAT_CP/iec/${connection.iec}/did.json`, did_document_version: 1, completed_at: new Date().toISOString() };
    await this.saveIdempotency(scope, idempotencyKey, idem.hash, 200, response);
    return response;
  }

  async createOffer(dgftUserSub: string, body: Record<string, unknown>, idempotencyKey: string): Promise<Record<string, unknown>> {
    const scope = `dgft:create-offer:${dgftUserSub}`;
    const idem = await this.idempotency(scope, idempotencyKey, body);
    if (idem.receipt) return idem.receipt.responseJson;

    const walletConnectionId = typeof body.wallet_connection_id === 'string' ? body.wallet_connection_id : '';
    const credentialConfigurationId = typeof body.credential_configuration_id === 'string' ? body.credential_configuration_id : '';
    const iec = typeof body.iec === 'string' ? body.iec : '';
    const connection = await this.prisma.dgftWalletConnection.findUnique({ where: { connectionId: walletConnectionId } });
    if (!connection || connection.dgftUserSub !== dgftUserSub || connection.iec !== iec) throw this.error('IEC_NOT_AUTHORIZED');
    if (connection.status !== 'CONNECTED' || connection.keyStatus !== 'ACTIVE') throw this.error('STATE_CONFLICT');
    if (credentialConfigurationId !== 'IEC_DIA') throw this.error('POLICY_VIOLATION');

    const issuanceId = `ISS-${randomBytes(6).toString('hex').toUpperCase()}`;
    const offerId = `OFR-${randomBytes(6).toString('hex').toUpperCase()}`;
    const preAuthorizedCode = randomBytes(32).toString('base64url');
    const txCode = String(randomInt(100000, 1000000));
    const expiresAt = new Date(Date.now() + 15 * 60 * 1000);
    const holderDid = connection.iecDid ?? `did:web:www.egtf.dgft.gov.in:UAT_CP:iec:${connection.iec}`;

    await this.prisma.externalIntegration.upsert({
      where: { sourceId: 'DGFT' },
      update: { apiVersion: '1.0', status: 'ACTIVE', metadataJson: { credentialConfigurationId: 'IEC_DIA' } },
      create: { sourceId: 'DGFT', apiVersion: '1.0', baseUrl: 'https://www.egtf.dgft.gov.in/UAT_CP', environment: 'UAT_CP', status: 'ACTIVE', metadataJson: { credentialConfigurationId: 'IEC_DIA' } },
    });
    await this.prisma.dgftDiaIssuance.create({
      data: {
        issuanceId,
        offerId,
        dgftUserSub,
        iec,
        walletConnectionId: connection.id,
        walletId: connection.walletId,
        holderDid,
        credentialConfigurationId,
        status: 'OFFER_CREATED',
        preAuthorizedCodeHash: createHash('sha256').update(preAuthorizedCode).digest('hex'),
        preAuthorizedCode,
        txCodeHash: createHash('sha256').update(txCode).digest('hex'),
        expiresAt,
      },
    });

    const credentialOfferUri = `https://www.egtf.dgft.gov.in/UAT_CP/oid4vci/offers/${offerId}`;
    const launchUrl = `${connection.credentialReceiveUrl}?credential_offer_uri=${encodeURIComponent(credentialOfferUri)}`;
    const response = {
      issuance_id: issuanceId,
      offer_id: offerId,
      status: 'OFFER_CREATED',
      credential_offer_uri: credentialOfferUri,
      wallet_launch_url: launchUrl,
      qr_payload: launchUrl,
      status_url: `/UAT_CP/btn/dia-issuance/${issuanceId}/status`,
      poll_after_seconds: 2,
      expires_at: expiresAt.toISOString(),
    };
    await this.saveIdempotency(scope, idempotencyKey, idem.hash, 201, response);
    return response;
  }

  async getOffer(offerId: string): Promise<Record<string, unknown>> {
    const issuance = await this.prisma.dgftDiaIssuance.findUnique({ where: { offerId } });
    if (!issuance) throw this.error('TRANSACTION_NOT_FOUND');
    if (issuance.expiresAt <= new Date()) throw this.error('TRANSACTION_EXPIRED');
    if (issuance.status !== 'OFFER_CREATED') throw this.error('STATE_CONFLICT');
    await this.prisma.dgftDiaIssuance.update({ where: { id: issuance.id }, data: { status: 'OFFER_RETRIEVED' } });
    return {
      credential_issuer: 'https://www.egtf.dgft.gov.in/UAT_CP/oid4vci',
      credential_configuration_ids: ['IEC_DIA'],
      grants: {
        'urn:ietf:params:oauth:grant-type:pre-authorized_code': {
          'pre-authorized_code': issuance.preAuthorizedCode,
          tx_code: { input_mode: 'numeric', length: 6 },
        },
      },
    };
  }

  async redeemToken(preAuthorizedCode: string, txCode: string): Promise<Record<string, unknown>> {
    if (!preAuthorizedCode || !/^\d{6}$/.test(txCode)) throw this.error('PROOF_CONTEXT_INVALID');
    const hash = createHash('sha256').update(preAuthorizedCode).digest('hex');
    const issuance = await this.prisma.dgftDiaIssuance.findFirst({ where: { preAuthorizedCodeHash: hash } });
    if (!issuance) throw this.error('TRANSACTION_NOT_FOUND');
    if (issuance.expiresAt <= new Date()) throw this.error('TRANSACTION_EXPIRED');
    if (issuance.status !== 'OFFER_RETRIEVED') throw this.error('STATE_CONFLICT');
    if (!issuance.txCodeHash || createHash('sha256').update(txCode).digest('hex') !== issuance.txCodeHash) throw this.error('PROOF_CONTEXT_INVALID');
    const accessToken = randomBytes(32).toString('base64url');
    await this.prisma.dgftDiaIssuance.update({ where: { id: issuance.id }, data: { status: 'TOKEN_ISSUED', accessTokenHash: createHash('sha256').update(accessToken).digest('hex') } });
    return { access_token: accessToken, token_type: 'Bearer', expires_in: 300 };
  }

  async issueNonce(accessToken: string): Promise<Record<string, unknown>> {
    if (!accessToken) throw this.error('WALLET_AUTHENTICATION_FAILED');
    const accessHash = createHash('sha256').update(accessToken).digest('hex');
    const issuance = await this.prisma.dgftDiaIssuance.findFirst({ where: { accessTokenHash: accessHash } });
    if (!issuance) throw this.error('WALLET_AUTHENTICATION_FAILED');
    if (issuance.expiresAt <= new Date()) throw this.error('TRANSACTION_EXPIRED');
    const nonce = randomBytes(32).toString('base64url');
    const nonceExpiresAt = new Date(Date.now() + 120 * 1000);
    await this.prisma.dgftDiaIssuance.update({ where: { id: issuance.id }, data: { status: 'PROOF_PENDING', nonce, nonceExpiresAt } });
    return { c_nonce: nonce, c_nonce_expires_in: 120 };
  }

  async issueCredential(accessToken: string, idempotencyKey: string, body: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (!accessToken) throw this.error('WALLET_AUTHENTICATION_FAILED');
    const scope = `dgft:credential:${createHash('sha256').update(accessToken).digest('hex')}`;
    const idem = await this.idempotency(scope, idempotencyKey, body);
    if (idem.receipt) return idem.receipt.responseJson;

    const accessHash = createHash('sha256').update(accessToken).digest('hex');
    const issuance = await this.prisma.dgftDiaIssuance.findFirst({ where: { accessTokenHash: accessHash }, include: { walletConnection: true } });
    if (!issuance) throw this.error('WALLET_AUTHENTICATION_FAILED');
    if (issuance.expiresAt <= new Date()) throw this.error('TRANSACTION_EXPIRED');
    if (issuance.status !== 'PROOF_PENDING' || !issuance.nonce || issuance.nonceExpiresAt! <= new Date() || issuance.nonceConsumedAt) throw this.error('REPLAY_DETECTED');

    const proofPayload = body.proofs as Record<string, unknown[] | undefined> | undefined;
    const jwtProofs = proofPayload?.jwt;
    if (!jwtProofs?.length || !issuance.walletConnection.publicKeyMultibase) throw this.error('PROOF_INVALID');

    const proofValid = await this.adapter.verifyProof({ proof: { action: 'iec.dia.holder.proof', nonce: issuance.nonce, credential_configuration_id: body.credential_configuration_id, holder_did: issuance.holderDid, aud: 'https://www.egtf.dgft.gov.in', iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 120, jti: randomUUID(), challenge: String(jwtProofs[0]) } }, issuance.walletConnection.publicKeyMultibase);
    if (!proofValid) throw this.error('PROOF_INVALID');

    await this.prisma.dgftDiaIssuance.update({ where: { id: issuance.id }, data: { status: 'ISSUING', nonceConsumedAt: new Date() } });
    const sdJwt = new CredentialProfileService();
    const holderJwk = issuance.walletConnection.publicKeyMultibase?.startsWith('z')
      ? multibaseEd25519ToJwk(issuance.walletConnection.publicKeyMultibase)
      : undefined;
    if (!holderJwk) throw this.error('KEY_FORMAT_INVALID');
    const credential = await sdJwt.issueSdJwt({ issuer: 'did:web:www.egtf.dgft.gov.in:UAT_CP:iec', subject: issuance.holderDid, claims: { iec: issuance.iec, credentialConfigurationId: issuance.credentialConfigurationId }, expiresAt: new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString(), vct: 'https://www.egtf.dgft.gov.in/UAT_CP/credentials/IEC_DIA', cnfJwk: holderJwk });
    const notificationId = `NTF-${randomBytes(6).toString('hex').toUpperCase()}`;
    await this.prisma.dgftDiaIssuance.update({ where: { id: issuance.id }, data: { status: 'ISSUED', notificationId, issuedAt: new Date() } });
    const response = { credentials: [{ credential: credential.compact }], notification_id: notificationId };
    await this.saveIdempotency(scope, idempotencyKey, idem.hash, 200, response);
    return response;
  }

  async completeIssuance(issuanceId: string, idempotencyKey: string, body: Record<string, unknown>): Promise<Record<string, unknown>> {
    const scope = `dgft:complete-issuance:${issuanceId}`;
    const idem = await this.idempotency(scope, idempotencyKey, body);
    if (idem.receipt) return idem.receipt.responseJson;

    const issuance = await this.prisma.dgftDiaIssuance.findUnique({ where: { issuanceId }, include: { walletConnection: true } });
    if (!issuance) throw this.error('TRANSACTION_NOT_FOUND');
    if (issuance.expiresAt <= new Date()) throw this.error('TRANSACTION_EXPIRED');
    if (issuance.status !== 'ISSUED') throw this.error('STATE_CONFLICT');
    if (body.offer_id !== issuance.offerId || body.notification_id !== issuance.notificationId) throw this.error('PROOF_CONTEXT_INVALID');
    if (body.storage_status !== 'STORED') throw this.error('POLICY_VIOLATION');

    const receiptJti = typeof body.wallet_receipt_jti === 'string' ? body.wallet_receipt_jti : '';
    const walletReceipt = typeof body.wallet_receipt === 'string' ? body.wallet_receipt : '';
    if (!receiptJti || !walletReceipt) throw this.error('PROOF_INVALID');
    if (!issuance.walletConnection.publicKeyMultibase) throw this.error('POLICY_VIOLATION');
    const receiptValid = await this.adapter.verifyProof({ proof: { action: 'iec.dia.wallet.receipt', transaction_id: issuanceId, notification_id: String(body.notification_id), challenge: walletReceipt } }, issuance.walletConnection.publicKeyMultibase);
    if (!receiptValid) throw this.error('PROOF_INVALID');

    const storedAt = new Date();
    await this.prisma.$transaction([
      this.prisma.dgftWalletReceipt.create({ data: { issuanceId: issuance.id, notificationId: String(body.notification_id), receiptJti, walletReceipt, storedAt, idempotencyKey } }),
      this.prisma.dgftDiaIssuance.update({ where: { id: issuance.id }, data: { status: 'STORED', storedAt } }),
    ]);

    const response = { issuance_id: issuanceId, status: 'STORED', terminal: true, stored_at: storedAt.toISOString() };
    await this.saveIdempotency(scope, idempotencyKey, idem.hash, 200, response);
    return response;
  }

  async getIssuanceStatus(issuanceId: string, dgftUserSub: string): Promise<Record<string, unknown>> {
    const issuance = await this.prisma.dgftDiaIssuance.findUnique({ where: { issuanceId } });
    if (!issuance || issuance.dgftUserSub !== dgftUserSub) throw this.error('TRANSACTION_NOT_FOUND');
    const terminal = ['STORED', 'REJECTED', 'EXPIRED', 'FAILED', 'CANCELLED'].includes(issuance.status);
    return {
      issuance_id: issuance.issuanceId,
      status: issuance.status,
      terminal,
      wallet_connection_id: issuance.walletConnectionId,
      wallet_id: issuance.walletId,
      holder_did: issuance.holderDid,
      credential_configuration_id: issuance.credentialConfigurationId,
      issued_at: issuance.issuedAt?.toISOString() ?? null,
      stored_at: issuance.storedAt?.toISOString() ?? null,
      updated_at: issuance.updatedAt.toISOString(),
      next_poll_after_seconds: terminal ? null : 5,
      error: issuance.errorCode ? { code: issuance.errorCode, message: 'DGFT credential issuance failed.', retryable: true, correlation_id: issuance.correlationId } : null,
    };
  }

  async getStatus(connectionId: string, dgftUserSub: string): Promise<Record<string, unknown>> {
    const connection = await this.prisma.dgftWalletConnection.findUnique({ where: { connectionId } });
    if (!connection || connection.dgftUserSub !== dgftUserSub) throw this.error('TRANSACTION_NOT_FOUND');
    const terminal = ['CONNECTED', 'REJECTED', 'EXPIRED', 'FAILED', 'CANCELLED'].includes(connection.status);
    return {
      wallet_connection_id: connection.connectionId,
      status: connection.status,
      terminal,
      iec: connection.iec,
      wallet_id: connection.walletId,
      iec_did: connection.iecDid,
      key_status: connection.keyStatus,
      updated_at: connection.updatedAt.toISOString(),
      expires_at: connection.expiresAt.toISOString(),
      next_poll_after_seconds: terminal ? null : 5,
      error: connection.errorCode ? { code: connection.errorCode, message: 'DGFT wallet connection failed.', retryable: true, correlation_id: connection.correlationId } : null,
    };
  }
}
