# DGFT Wallet Integration API Specification

## Scope

Wallet onboarding, IEC DID Ed25519 key registration, and OID4VCI IEC DIA issuance.

## Authoritative model

- DGFT status APIs are authoritative.
- Browser query strings and wallet UI messages are not authoritative.
- Status reads require original DGFT user authorization and server-side IEC/transaction ownership.
- Completion uses polling only; there is no wallet callback requirement.

## Identifiers

- `wallet_connection_id`: `WCON-*`
- `IEC DID`: `did:web:www.egtf.dgft.gov.in:UAT_CP:iec:<IEC>`
- `holder key id`: for example `#iec-key-2026-01`
- `issuance_id`: `ISS-*`
- `offer_id`: `OFR-*`
- `notification_id`: `NTF-*`

## Phase 1: wallet connection and IEC key registration

### Create connection

`POST /UAT_CP/btn/wallet-connections`

Required headers:

- `Authorization: Bearer <DGFT-user-token>`
- `Idempotency-Key: <UUID>`
- `Content-Type: application/json`

Request:

```json
{
  "iec": "AACFN2384G",
  "wallet_id": "BTN",
  "wallet_name": "BTN Wallet",
  "wallet_base_url": "https://wallet.btn.gov.in",
  "wallet_connect_url": "https://wallet.btn.gov.in/connect",
  "credential_receive_url": "https://wallet.btn.gov.in/receive",
  "mode": "SAME_DEVICE_OR_QR"
}
```

### Retrieve transaction

`GET /UAT_CP/btn/wallet-connections/{id}`

Returns safe wallet-facing context only. No credentials, access tokens, signatures, or full claims.

### Request challenge

`POST /UAT_CP/btn/wallet-connections/{id}/challenge`

Requires authenticated wallet client and `Idempotency-Key`. The challenge must contain at least 128 bits of randomness, expire within 120 seconds, and be single-use.

### Complete connection

`POST /UAT_CP/btn/wallet-connections/{id}/complete`

The wallet submits the Ed25519 public key and proof. DGFT atomically verifies the challenge/JTI replay state and registers the public key.

Terminal Phase 1 statuses:

- `CONNECTED`
- `REJECTED`
- `EXPIRED`
- `FAILED`
- `CANCELLED`

## Phase 2: OID4VCI IEC DIA issuance

### Create offer

`POST /UAT_CP/btn/dia-issuance/offers`

Required headers:

- `Authorization: Bearer <DGFT-user-token>`
- `Idempotency-Key: <UUID>`
- `Content-Type: application/json`

The server derives the wallet, holder DID, and active holder key from `wallet_connection_id`. Client-supplied replacements must be rejected.

### Metadata

- `/.well-known/openid-credential-issuer`
- `/.well-known/oauth-authorization-server`

Credential configuration:

- Format: `dc+sd-jwt`
- Scope: `iec_dia`
- Binding: `jwk`
- Signing algorithm: `EdDSA`

### Token and nonce

- Token: `POST /UAT_CP/oid4vci/token`
- Grant: `urn:ietf:params:oauth:grant-type:pre-authorized_code`
- Token auth method: `none`
- Nonce: `POST /UAT_CP/oid4vci/nonce`

### Receive credential

`POST /UAT_CP/oid4vci/credential`

Required headers:

- `Authorization: Bearer <access-token>`
- `Idempotency-Key: <UUID>`

The proof must be signed with the Phase 1 private key and bind the credential configuration, nonce, holder DID, audience, iat, exp, and jti.

### Confirm storage

`POST /UAT_CP/btn/dia-issuance/{id}/complete`

Validates the signed wallet receipt and notification ID, then marks the issuance `STORED`.

Terminal Phase 2 statuses:

- `STORED`
- `REJECTED`
- `EXPIRED`
- `FAILED`
- `CANCELLED`

## Polling

1. Poll immediately after creation.
2. Every 2 seconds for the first 30 seconds.
3. Every 5 seconds from 30 to 120 seconds.
4. Every 10 seconds until expiry.
5. Pause hidden pages and poll immediately on visibility/focus/online events.
6. Honor `next_poll_after_seconds`, `Retry-After`, ETag/304, and 429/503 backoff.
7. Stop on terminal status, expiry, cancellation, or unrecoverable authorization failure.

## Error model

- `400 KEY_FORMAT_INVALID`
- `400 PROOF_INVALID`
- `400 PROOF_CONTEXT_INVALID`
- `401 WALLET_AUTHENTICATION_FAILED`
- `403 IEC_NOT_AUTHORIZED`
- `404 TRANSACTION_NOT_FOUND`
- `409 REPLAY_DETECTED`
- `409 STATE_CONFLICT`
- `410 TRANSACTION_EXPIRED`
- `422 POLICY_VIOLATION`
- `429 RATE_LIMITED`
- `503 TEMPORARILY_UNAVAILABLE`

Every failure response should include a stable code, safe message, retryable flag, and correlation ID.
