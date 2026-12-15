import { randomUUID, verify as verifySignature, createPublicKey } from 'node:crypto';
import type { IntegrationAdapter, IntegrationError, IntegrationSourceStatus } from '../../modules/external-integration-registry/services/integration-adapter.registry.js';

export class DgftAdapter implements IntegrationAdapter {
  readonly sourceId = 'DGFT';
  readonly apiVersion = '1.0';

  mapStatus(sourceStatus: string): IntegrationSourceStatus {
    const mapped: Record<string, IntegrationSourceStatus> = {
      PENDING_WALLET: 'PENDING', WALLET_OPENED: 'PENDING', PENDING_CHALLENGE: 'PENDING', VERIFYING: 'PROCESSING',
      OFFER_CREATED: 'PENDING', OFFER_RETRIEVED: 'PENDING', TOKEN_ISSUED: 'PENDING', PROOF_PENDING: 'PENDING', ISSUING: 'PROCESSING',
      CONNECTED: 'COMPLETED', ISSUED: 'COMPLETED', STORED: 'COMPLETED',
      REJECTED: 'REJECTED', EXPIRED: 'EXPIRED', FAILED: 'FAILED', CANCELLED: 'CANCELLED',
    };
    return mapped[sourceStatus] ?? 'FAILED';
  }

  mapError(sourceCode: string, correlationId: string = randomUUID(), sourceMessage?: string): IntegrationError {
    const mapped: Record<string, [number, string, boolean]> = {
      KEY_FORMAT_INVALID: [400, 'Public key format is not approved.', false],
      PROOF_INVALID: [400, 'Proof signature verification failed.', false],
      PROOF_CONTEXT_INVALID: [400, 'Proof context binding is invalid.', false],
      WALLET_AUTHENTICATION_FAILED: [401, 'Wallet authentication failed.', false],
      IEC_NOT_AUTHORIZED: [403, 'The DGFT user or wallet is not authorized for this IEC.', false],
      TRANSACTION_NOT_FOUND: [404, 'Transaction was not found or is inaccessible.', false],
      REPLAY_DETECTED: [409, 'Challenge, nonce, JTI, or receipt was already consumed.', false],
      STATE_CONFLICT: [409, 'Operation is invalid for the current transaction state.', false],
      TRANSACTION_EXPIRED: [410, 'The transaction has expired.', false],
      POLICY_VIOLATION: [422, 'Key, credential, or wallet policy failed.', false],
      RATE_LIMITED: [429, 'Rate limit exceeded.', true],
      TEMPORARILY_UNAVAILABLE: [503, 'A DGFT dependency is temporarily unavailable.', true],
    };
    const [httpStatus, defaultMessage, retryable] = mapped[sourceCode] ?? [500, 'DGFT integration failed.', true];
    return { httpStatus, code: sourceCode, message: sourceMessage || defaultMessage, retryable, correlationId };
  }

  async verifyProof(payload: Record<string, unknown>, publicKey: string): Promise<boolean> {
    const proof = payload.proof as { challenge?: string; challenge_id?: string; nonce?: string; credential_configuration_id?: string; holder_did?: string; transaction_id?: string; notification_id?: string; action?: string } | undefined;
    if (!proof?.challenge || typeof proof.challenge !== 'string') return false;

    try {
      const parts = proof.challenge.split('.');
      if (parts.length !== 3) return false;
      const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')) as { alg?: string; typ?: string };
      if (header.alg !== 'EdDSA') return false;
      if (header.typ !== 'openid4vci-proof+jwt' && header.typ !== 'JWT') return false;
      const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')) as Record<string, unknown>;
      if (claims.aud !== 'https://www.egtf.dgft.gov.in') return false;
      if (!['iec.key.register', 'iec.dia.holder.proof', 'iec.dia.wallet.receipt'].includes(String(claims.action))) return false;
      if (claims.action !== proof.action) return false;
      if (typeof claims.iat !== 'number' || typeof claims.exp !== 'number' || typeof claims.jti !== 'string' || !claims.jti) return false;
      const now = Math.floor(Date.now() / 1000);
      if (claims.iat > now + 60 || claims.exp < now) return false;

      if (claims.action === 'iec.key.register') {
        if (typeof claims.challenge_id !== 'string' || claims.challenge_id !== proof.challenge_id) return false;
        if (typeof payload.expectedChallenge === 'string' && claims.challenge !== payload.expectedChallenge) return false;
      } else if (claims.action === 'iec.dia.holder.proof') {
        if (claims.nonce !== proof.nonce || claims.credential_configuration_id !== proof.credential_configuration_id || claims.holder_did !== proof.holder_did) return false;
      } else if (claims.action === 'iec.dia.wallet.receipt') {
        if (claims.transaction_id !== proof.transaction_id || typeof proof.notification_id !== 'string') return false;
        if (claims.notification_id !== proof.notification_id) return false;
      }

      const key = publicKey.startsWith('-----BEGIN')
        ? createPublicKey(publicKey)
        : createPublicKey({ key: multibaseEd25519ToSpki(publicKey), format: 'der', type: 'spki' });
      return verifySignature(null, Buffer.from(`${parts[0]}.${parts[1]}`), key, Buffer.from(parts[2], 'base64url'));
    } catch {
      return false;
    }
  }
}

export function multibaseEd25519ToJwk(multibase: string): Record<string, unknown> {
  if (!multibase.startsWith('z')) throw new Error('KEY_FORMAT_INVALID');
  const raw = base58Decode(multibase.slice(1));
  if (raw.length !== 32) throw new Error('KEY_FORMAT_INVALID');
  return { kty: 'OKP', crv: 'Ed25519', x: raw.toString('base64url') };
}

export function formatDidVerificationMethodId(did: string, keyId: string): string {
  if (!did || !keyId) throw new Error('INVALID_DID_VERIFICATION_METHOD');
  const fragment = keyId.startsWith('#') ? keyId : `#${keyId}`;
  if (!/^#[A-Za-z0-9._~-]+$/.test(fragment)) throw new Error('INVALID_DID_VERIFICATION_METHOD');
  return `${did}${fragment}`;
}

function multibaseEd25519ToSpki(multibase: string): Buffer {
  if (!multibase.startsWith('z')) throw new Error('KEY_FORMAT_INVALID');
  const raw = base58Decode(multibase.slice(1));
  if (raw.length !== 32) throw new Error('KEY_FORMAT_INVALID');
  return Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), raw]);
}

function base58Decode(value: string): Buffer {
  const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  const bytes: number[] = [0];
  for (const char of value) {
    const digit = alphabet.indexOf(char);
    if (digit < 0) throw new Error('KEY_FORMAT_INVALID');
    let carry = digit;
    for (let index = 0; index < bytes.length; index++) {
      const result = bytes[index] * 58 + carry;
      bytes[index] = result & 0xff;
      carry = result >> 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  for (const char of value) {
    if (char !== '1') break;
    bytes.push(0);
  }
  return Buffer.from(bytes.reverse());
}
