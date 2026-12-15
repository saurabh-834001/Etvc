# DGFT Wrapper and Sandbox Production Audit

**Audit date:** 2026-12-15
**Scope:** DGFT wallet integration wrapper, OID4VCI terminology, sandbox issuance and verification APIs
**Status:** Improved implementation; **DGFT/sandbox not production-certified**

## Executive Decision

The DGFT wrapper and sandbox should remain isolated until issuer-key custody, external wallet conformance and live infrastructure are completed.

- DGFT: usable as a local integration implementation, but not an externally interoperable or production-certified OID4VCI issuer.
- Sandbox: now uses real local EdDSA SD-JWT and legacy VC-JWT signing/verification; it is still an in-memory demonstration, not production wallet infrastructure.

## DGFT Resolved Findings

| Finding | Before | After | Evidence |
|---|---|---|---|
| No transaction-code validation | Offer metadata could require six digits but no code or hash existed | Generated six-digit code, SHA-256 hash persisted, token exchange validates hash | [dgft-integration.service.ts](src/integrations/dgft/dgft-integration.service.ts), [schema.prisma](prisma/schema.prisma), migration |
| Proof did not use a JWT profile | Raw string canonicalization/signature handling | EdDSA JWT parsing, protected header, audience, action, temporal and replay-context validation | [dgft-adapter.service.ts](src/integrations/dgft/dgft-adapter.service.ts) |
| SD-JWT holder key was wrong | Issuer signing key was also reused as holder `cnf` key | Holder JWK can be supplied separately; issuer JWK remains separate | [credential-profile.service.ts](src/modules/key-management/services/credential-profile.service.ts) |
| DID verification fragment malformed | Fragment could be concatenated without `#` | Canonical absolute verification-method ID builder | [dgft-adapter.service.ts](src/integrations/dgft/dgft-adapter.service.ts) |
| Wire names and labels drifted | Draft8/prototype names mixed with 1.0 names | Final 1.0 wire names remain snake_case; proprietary DGFT names remain in DGFT namespace | [server.ts](src/server.ts) |

## Sandbox Resolved Findings

- Credential issuance uses `vc+sd-jwt` and real EdDSA signing instead of a fake hash-only object.
- Verification validates compact SD-JWT signature, `vct`, `_sd_alg`, disclosures, holder JWK and expiry.
- Legacy issuance uses `V1CredentialService` and a real EdDSA VC-JWT instead of a fake sandbox signature.
- UI no longer labels the legacy protocol `Draft 8` or falsely presents Status List 2021/Data Integrity proof as complete standards verification.
- Live HTTP issue/verify/revoke workflow was exercised on port 4180.

## Standard-Termonomy Rules

### W3C terminology

Use exactly:

- `@context`
- `id`
- `type`
- `issuer`
- `validFrom`
- `validUntil`
- `credentialSubject`
- `credentialStatus`
- `proof`
- `verificationMethod`
- `authentication`
- `assertionMethod`

Do not use W3C names for proprietary lifecycle fields.

### OpenID/OAuth terminology

Use exactly:

- `credential_issuer`
- `authorization_servers`
- `credential_endpoint`
- `nonce_endpoint`
- `credential_configurations_supported`
- `pre-authorized_code`
- `tx_code`
- `access_token`
- `c_nonce`
- `proof`
- `credentials`

### DID terminology

Use:

- `didDocument`
- `verificationMethod`
- `publicKeyMultibase`
- `publicKeyJwk`
- `controller`
- `authentication`
- `assertionMethod`

### EntityLocker and DGFT proprietary terminology

These concepts remain namespaced:

- `DGFT`
- `IEC_DIA`
- `wallet_connection_id`
- `issuance_id`
- `offer_id`
- `WCON-*`
- `ISS-*`
- `NTF-*`
- `statusShardId`
- `rollingWindow`

They must not redefine W3C or OpenID properties.

## DGFT API Contract

### Create wallet connection

`POST /UAT_CP/btn/wallet-connections`

Standard/proprietary fields:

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

Required: `Authorization: Bearer`, `Idempotency-Key`, `Content-Type: application/json`.

### OID4VCI metadata

Use standard issuer metadata:

- `credential_issuer`
- `authorization_servers`
- `credential_endpoint`
- `nonce_endpoint`
- `credential_configurations_supported`

### Pre-authorized code grant

Use:

```json
{
  "credential_issuer": "https://issuer.example/UAT_CP/oid4vci",
  "credential_configuration_ids": ["IEC_DIA"],
  "grants": {
    "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
      "pre-authorized_code": "...",
      "tx_code": {
        "input_mode": "numeric",
        "length": 6
      }
    }
  }
}
```

The transaction code must be presented as a six-digit user value and compared only as a salted/hashed server value.

### Credential request proof

For holder proof JWTs:

- Protected header `alg: EdDSA`
- Protected header `typ: openid4vci-proof+jwt` for OID4VCI 1.0
- Claims: `aud`, `nonce`, `iat`, `exp`, `jti`, `credential_configuration_id`, `holder_did`
- Signature: wallet private key for the active wallet connection

## Production Defects Remaining

### P0-1 — Issuer signing key custody

The SD-JWT issuer key is currently generated in memory. It must come from persistent KMS/HSM material and expose the corresponding public JWK through a stable `jwks_uri` or issuer metadata mechanism.

### P0-2 — External wallet proof conformance

The test suite has one local EdDSA JWT vector. It does not prove that an external wallet emits exact protected headers and claims.

Required evidence:

- Key registration proof vector
- Credential holder proof vector
- Wallet storage receipt vector
- Negative replay and claim mismatch vectors

### P0-3 — Wallet attestation trust

A JWT/certificate-shaped attestation is not enough. Verify certificate/attestation trust chain, wallet identity, key binding, freshness and JTI replay.

### P0-4 — Issuance JTI replay

Nonce consumption is implemented, but issuance-proof JTI replay should be independently persisted and consumed against the issuance scope.

### P0-5 — Credential endpoint response

The OID4VCI credential response must be tested against an external wallet for exact `credentials`, format, notification and deferred-issuance behavior.

### P0-6 — Sandbox trust semantics

The sandbox is intentionally in-memory and must not advertise itself as DGFT or live OIDC authority. Its trust-mark and wallet-attestation checks are local demonstrations only.

## Sandbox API Contract

Existing sandbox routes use internal names:

- `/api/credentials/issue`
- `/api/v1/credentials/issue`
- `/api/verifications`
- `/api/wallet/store`
- `/api/status/revoke`

The sandbox may retain these names for UI compatibility, but should expose a documented profile marker:

- `format: vc+sd-jwt`
- `format: application/jwt` for legacy VC-JWT
- `vct` for SD-JWT VC credential type
- `issuerJwk` for local verification metadata
- `legacy: true` for VC 1.1 compatibility

## Live Validation Evidence

- Production build passed.
- 32/32 unit tests passed.
- Sandbox HTTP e2e issue/verify/revoke passed on port 4180.
- E2e issuance format: `vc+sd-jwt`.
- E2e verification: 8 real/profile checks, with no external Trust Mark or DGFT claim.
- Port 4173 remained occupied by an older sandbox process; port 4180 was used for the updated implementation.

## Acceptance Criteria

DGFT and sandbox are production-ready only when:

1. Issuer signing keys are persistent KMS/HSM keys.
2. Wallet proof and receipt proofs pass external wallet vectors.
3. Attestation certificates/chains are cryptographically verified.
4. Proof and receipt JTIs are replay-safe.
5. Transaction codes are one-time and scope-bound.
6. OID4VCI metadata and endpoint responses pass third-party conformance tests.
7. Sandbox labels never imply live DGFT or trust-anchor authority.
8. Sandbox production deployment is isolated behind demo-network controls.
