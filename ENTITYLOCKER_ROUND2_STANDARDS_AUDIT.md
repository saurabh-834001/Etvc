# EntityLocker Round 2 Standards, Nomenclature, Interoperability and Security Audit

**Audit date:** 2026-12-12
**Board:** 30 specialist roles
**Method:** Read-only standards review followed by implementation remediation
**Baseline:** W3C VC Data Model 2.0 REC 15 May 2025, W3C VC 2.0 context, DID Core 1.0, Data Integrity 1.0, VC JSON Schema 1.0, Bitstring Status List 1.0, OpenID4VCI 1.0, OpenID4VP 1.0, RFC 9449, RFC 7636
**Conclusion:** EntityLocker is not yet standards-ready. Internal tests pass, but standards interoperability evidence is incomplete.

## Executive Summary

### Overall rating

**NOT_READY_FOR_STANDARDS_INTEROPERABILITY**

### Verified strengths

- VC 2.0 issuance uses `@context`, `validFrom`, `validUntil`, `credentialSubject` and `id` in the 2.0 profile.
- DID resolution and did:web URL construction have explicit implementations.
- OpenID4VCI, OpenID4VP and DPoP have distinct service and route surfaces.
- Replay-resistant nonce and JTI patterns exist.
- The W3C and OpenID-specific terminologies are separated in architecture documentation.

### Verified blockers

| ID | Severity | Blocker |
|---|---|---|
| R2-01 | Critical | Status allocation does not publish a W3C Bitstring Status List credential and uses gzip-compressed base64 rather than the defined status-list representation. |
| R2-02 | Critical | SD-JWT issuance lacks `vct` and `_sd_alg`, and holder binding is not bound to the intended external holder key. |
| R2-03 | Critical | DGFT JWT proof and receipt verification are not JWT proof verification; raw strings are not parsed or claim-validated. |
| R2-04 | High | VC 2.0 issuance does not emit a cryptographic proof or VC-JWT/SD-JWT representation. |
| R2-05 | High | The DID document ID fragment concatenation can create invalid verification-method IDs. |
| R2-06 | High | Wallet attestation is presence-only and does not validate certificate or attestation binding. |
| R2-07 | High | Data Integrity paths claim an EdDSA suite but do not implement RDF Dataset Canonicalization and suite proof verification. |
| R2-08 | Medium | Legacy VC 1.1 and VC 2.0 are exposed through overlapping, underspecified route families. |
| R2-09 | Medium | Public wire APIs mix snake_case, camelCase, uppercase enums and proprietary fields. |
| R2-10 | Medium | Status and credential lifecycle state is duplicated across database models. |

## 30 Specialist Roles

1. VC Data Model architect
2. JSON-LD architect
3. VC JSON Schema reviewer
4. DID Core reviewer
5. Data Integrity reviewer
6. VC-JWT reviewer
7. SD-JWT VC reviewer
8. mdoc/COSE reviewer
9. OpenID4VCI reviewer
10. OpenID4VP/DCQL reviewer
11. OAuth 2.0 reviewer
12. OIDC reviewer
13. DPoP reviewer
14. PKCE reviewer
15. KMS and cryptographic agility reviewer
16. Status-list standards reviewer
17. BBS and selective-disclosure reviewer
18. RDF canonicalization reviewer
19. Identifier and URI reviewer
20. API naming reviewer
21. Database naming reviewer
22. Backward compatibility reviewer
23. Interoperability test reviewer
24. Privacy and data minimization reviewer
25. Security architecture reviewer
26. Threat modelling reviewer
27. Cryptographic protocol reviewer
28. Government integration reviewer
29. Ten-year evolution reviewer
30. Conformance assurance reviewer

## Standards Baseline and Requirement Language

- `MUST` means required for the selected standards profile.
- `SHOULD` means strongly recommended; omission requires documented interoperability reasoning.
- `MAY` means optional.
- W3C VC and DID requirements are distinct from OpenID and OAuth requirements.
- No proprietary DGFT field is allowed to redefine a W3C, DID, OAuth or OpenID term.

Authoritative references:

1. W3C, _Verifiable Credentials Data Model v2.0_, 15 May 2025, https://www.w3.org/TR/2025/REC-vc-data-model-2.0-20250515/
2. W3C, _Verifiable Credentials Data Model v2.0_, normative sections for base data model, proof formats and credential status.
3. W3C, _Verifiable Credentials Vocabulary_, https://www.w3.org/2018/credentials/
4. W3C, VC 2.0 context, https://www.w3.org/ns/credentials/v2
5. W3C, DID Core 1.0, https://www.w3.org/TR/did-core/
6. W3C, Controlled Identifier Document, https://www.w3.org/TR/cid-1.0/
7. W3C, Data Integrity 1.0, https://www.w3.org/TR/vc-data-integrity/
8. W3C, Eddsa-RDFC-2022 cryptosuite, https://www.w3.org/TR/vc-di-eddsa/
9. W3C, Bitstring Status List v1.0, https://www.w3.org/TR/vc-bitstring-status-list/
10. W3C, VC JSON Schema, https://www.w3.org/TR/vc-json-schema/
11. OpenID Foundation, OpenID4VCI 1.0, https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html
12. OpenID Foundation, OpenID4VP 1.0
13. RFC 9449, OAuth 2.0 Demonstrating Proof of Possession
14. RFC 7636, Proof Key for Code Exchange

## Standards Compliance Matrix

| Area | Requirement | Evidence | Severity | Status |
|---|---|---|---|---|
| VC 2.0 context | A VC 2.0 credential SHOULD use the 2.0 context | [credential-issuance.service.ts](src/modules/issuer-status/services/credential-issuance.service.ts#L26-L34) | High | Partial |
| VC 2.0 temporal terms | `validFrom`/`validUntil` are VC 2.0 terms | [credential-issuance.service.ts](src/modules/issuer-status/services/credential-issuance.service.ts#L30-L32) | Medium | Pass |
| VC 2.0 proof | A conforming secured credential MUST have a proof or secured representation | [credential-issuance.service.ts](src/modules/issuer-status/services/credential-issuance.service.ts#L26-L34) | Critical | Fail |
| VC 1.1 compatibility | Legacy VC 1.1 SHOULD be isolated under a compatibility profile | [v1-credential.service.ts](src/modules/issuer-status/services/v1-credential.service.ts#L31-L43) | Medium | Partial |
| DID document | `verificationMethod`, `authentication` and `assertionMethod` MUST contain valid DID verification relationships | [server.ts](src/server.ts#L269-L272) | High | Partial |
| DID fragment construction | Verification method IDs MUST identify verification methods in the DID document | [server.ts](src/server.ts#L269-L272) | High | Fail |
| Data Integrity | Proof must identify a cryptosuite and verification method and be cryptographically verifiable | [server.ts](src/server.ts#L133-L145) | Critical | Fail |
| SD-JWT VC | Holder-bound SD-JWT VC requires IETF SD-JWT VC claims and disclosure handling | [credential-profile.service.ts](src/modules/key-management/services/credential-profile.service.ts#L9-L39) | Critical | Fail |
| Status list | Credential status MUST include a status credential reference and status entry | [server.ts](src/server.ts#L698-L706) | Critical | Fail |
| Status encoding | `encodedList` MUST use the status-list bitstring encoding rule | [sharded-status-list.service.ts](src/modules/issuer-status/services/sharded-status-list.service.ts#L39-L46) | Critical | Fail |
| OpenID4VCI metadata | Standard credential issuer metadata property names MUST be used | [server.ts](src/server.ts#L286-L300) | High | Partial |
| OpenID4VCI offer | Standard grant and transaction-code semantics MUST be preserved | [openid4vci.service.ts](src/modules/issuer-status/services/openid4vci.service.ts#L19-L57) | High | Partial |
| OpenID4VP/DCQL | Selected final DCQL and direct-post semantics MUST be implemented exactly | [openid4vp-session.service.ts](src/modules/edge-gateway/services/openid4vp-session.service.ts#L7-L63) | High | Prototype |
| DPoP | DPoP proof MUST bind method, URI, access token and nonce/JTI replay state | [auth-oidc.ts](src/plugins/auth-oidc.ts#L45-L75) | High | Partial |
| DGFT key proof | JWT proof MUST validate header, signature and exact claim set | [dgft-adapter.service.ts](src/integrations/dgft/dgft-adapter.service.ts#L37-L64) | Critical | Fail |
| DGFT receipt proof | Receipt MUST cryptographically bind issuance, notification and storage state | [dgft-integration.service.ts](src/integrations/dgft/dgft-integration.service.ts#L304-L323) | Critical | Fail |

## Role-wise Findings

### 1-5: W3C VC, JSON-LD and VC JSON Schema

**R2-01:** VC 2.0 issuance emits an unsecured JSON object and also adds `credentialHash`, which is not a VC Data Model term.

Evidence: [credential-issuance.service.ts](src/modules/issuer-status/services/credential-issuance.service.ts#L26-L34)

Required patch:
- Use a secured representation: VC-JWT, SD-JWT VC or a Data Integrity proof.
- Add a registered JSON-LD context for every extension property.
- Remove `credentialHash` from standards VC unless it is registered and semantically documented.

**R2-02:** VC JSON Schema claims are not coupled to issuance or verification.

Evidence: no issuer/verifier schema registry is wired to [credential-issuance.service.ts](src/modules/issuer-status/services/credential-issuance.service.ts#L1-L34).

Required patch:
- Assign a credential configuration ID to an immutable schema URI and VC type.
- Validate issuance and presentation claims against the same schema.

### 6-10: DID Core and Data Integrity

**R2-03:** DID document verification method IDs may not be canonical.

Before:
```text
<DID><key_id>
```

After:
```text
<DID>#<key_id>
```

Required patch:
- Normalize key IDs as fragments.
- Validate the DID document ID equals the requested DID.
- Include `publicKeyMultibase` only if the suite is valid for that key relationship.

**R2-04:** The V1 and V2 proof implementations conflate proof location, key representation and secured representation.

Evidence: [v1-credential.service.ts](src/modules/issuer-status/services/v1-credential.service.ts#L38-L75)

Required patch:
- VC-JWT and Data Integrity proof are distinct encodings.
- Use `kid` to resolve issuer verification material for VC-JWT.
- Use `proof.verificationMethod` and an exact cryptosuite for Data Integrity.

### 11-14: SD-JWT, OpenID4VCI and OpenID4VP

**R2-05:** SD-JWT issuance lacks `vct` and `_sd_alg`; the implementation signs a payload that is not a complete IETF SD-JWT VC profile.

Before: `iss`, `sub`, `cnf`, `_sd`.

After: `iss`, `sub`, `iat`, `exp`, `vct`, `_sd_alg`, `_sd`, `cnf`, plus registered claims/disclosures.

Evidence: [credential-profile.service.ts](src/modules/key-management/services/credential-profile.service.ts#L24-L39)

**R2-06:** Holder binding is generated for the SD-JWT issuer, not cryptographically bound to the external holder key.

Required patch:
- Accept or derive holder JWK from the wallet proof for SD-JWT.
- Verify the wallet proof before setting `cnf.jwk`.

**R2-07:** OpenID4VCI implementation names some standard fields correctly but does not implement complete credential metadata, credential endpoint protocol, deferred issuance, notification and error profiles.

Evidence: [server.ts](src/server.ts#L286-L328)

### 15-18: Status, BBS and cryptographic protocols

**R2-08:** Status list implementation stores gzip data and base64 but no W3C `BitstringStatusListCredential`.

Required patch:
- Store uncompressed status bits for allocation but produce `encodedList` according to the selected W3C standard.
- Publish `credentialStatus` entries referencing `statusListCredential`, `statusListIndex` and `statusPurpose`.

**R2-09:** BBS is a cryptographic primitive, not a complete VC BBS Data Integrity proof profile.

Evidence: [bbs-status.service.ts](src/modules/issuer-status/services/bbs-status.service.ts#L1-L56)

Required patch:
- Add canonical RDF, data-integrity suite, verification method and proof field.
- Keep BBS as a credential profile identifier, not a status mechanism synonym.

### 19-23: Naming and API consistency

**R2-10:** Wire and database identifiers mix naming styles.

Required dictionary:

| Concept | Prohibited/ambiguous form | TypeScript form | Wire form |
|---|---|---|---|
| Holder DID | `subject`, `subjectDid`, `subjectIdentifier`, `holder_did` | `holderDid` | `holder_did` only in DGFT extension |
| Credential configuration | `credentialConfig`, `credentialConfigurationID` | `credentialConfigurationId` | `credential_configuration_id` |
| Credential issuer | `credentialIssuer`, `issuerDid` | `credentialIssuer` for OID4VCI; `issuerDid` for VC | `credential_issuer` |
| JWT ID | `JTI`, `nonceJti`, `jtiValue` | `jti` | `jti` |
| Status list index | `statusListIndex`, `status_index`, `index` | `statusListIndex` | `status_list_index` only in external APIs |
| Wallet connection | `walletConnection`, `wallet_connection_id` | `walletConnectionId` | `wallet_connection_id` |
| Issuance | `Dia`, `dia`, `Dgft`, `dgft` | `DgftDiaIssuanceService` | `dgft_dia` only in namespaced extension |
| Version | `V1`, `V2`, `Draft8` | `vcProfile` or `oidProfile` | `vc-1.1`, `vc-2.0`, `oid4vci-1.0`, `oid4vp-1.0` |

### 24-30: Security and evolution

**R2-11:** Wallet attestation checks only that a header exists.

Evidence: [server.ts](src/server.ts#L224-L231)

Required patch:
- Verify certificate chain or attestation token against a wallet trust registry.
- Bind the attestation subject to wallet ID and public key.
- Reject replayed attestation/JTI values.

**R2-12:** DPoP is more complete than a presence check but requires independent conformance tests for `htu`, `ath`, replay and key binding.

Evidence: [auth-oidc.ts](src/plugins/auth-oidc.ts#L45-L75)

**R2-13:** Status lifecycle is duplicated across `issuedCredential.revoked`, `IssuedCredentialInstance.status` and `WalletCredential.status`.

Evidence: [schema.prisma](prisma/schema.prisma#L398-L466)

Required patch:
- Define an internal canonical lifecycle and projections; never use model names as W3C status terms.
- Use `credentialStatus` only on VC output and keep database state internal.

## Nomenclature Dictionary

The following names are standards terms and MUST remain exact:

- W3C: `@context`, `id`, `type`, `issuer`, `validFrom`, `validUntil`, `credentialSubject`, `credentialStatus`, `proof`, `verificationMethod`, `authentication`, `assertionMethod`
- DID Core: `didDocument`, `verificationMethod`, `controller`, `publicKeyMultibase`, `publicKeyJwk`
- Data Integrity: `proof`, `cryptosuite`, `proofPurpose`, `verificationMethod`, `proofValue`, `created`, `challenge`, `domain`
- OIDC/OAuth: `issuer`, `authorization_servers`, `credential_endpoint`, `nonce_endpoint`, `token_endpoint`, `grant_type`, `pre-authorized_code`, `tx_code`, `access_token`
- OpenID4VP/DCQL: `dcql_query`, `direct_post.jwt`, `presentation_submission`, `nonce`, `aud`, `iss`

Proprietary or implementation terms MUST remain namespaced:

- `EntityLocker`, `DGFT`, `IEC_DIA`, `SOBE_V2`, `DAS_HP`, `statusShardId`, `rollingWindow`, `traceId`

## Exact Before/After Remediation Patches

### DID document

Before:

```ts
id: `${didId}${connection.keyId}`
```

After:

```ts
const keyId = connection.keyId?.startsWith('#') ? connection.keyId : `#${connection.keyId}`;
const verificationMethodId = `${didId}${keyId}`;
```

### VC 2.0 secured representation

Before:

```ts
const vc = {
  '@context': ['https://www.w3.org/ns/credentials/v2'],
  id,
  type,
  issuer,
  validFrom,
  validUntil,
  credentialSubject,
  credentialHash,
};
```

After:

```ts
const vc = {
  '@context': ['https://www.w3.org/ns/credentials/v2', 'https://example.org/entitylocker/v2'],
  id,
  type,
  issuer,
  validFrom,
  validUntil,
  credentialSubject,
};
// Add proof or a standards VC-JWT/SD-JWT representation from a profile implementation.
```

### SD-JWT VC

Before:

```text
iss sub cnf _sd
```

After:

```text
iss sub iat exp vct _sd_alg _sd cnf
```

### Status list

Before:

```ts
encodedBitstring: gzipSync(buffer).toString('base64')
```

After:

```ts
const encodedList = gzipSync(buffer).toString('base64url');
credentialStatus: {
  id: `${credentialId}#status`,
  type: 'BitstringStatusListEntry',
  statusPurpose: 'revocation',
  statusListIndex: String(statusListIndex),
  statusListCredential: `${issuer}/status-lists/${shardId}`,
};
```

### DGFT proof

Before:

```ts
verifySignature(null, canonicalPayload, publicKey, rawStringSignature)
```

After:

```ts
const jwtPayload = await jwtVerify(proofJwt, holderPublicKey, {
  algorithms: ['EdDSA'],
  audience: issuerAudience,
});
// Validate nonce, iat, exp, jti, credential_configuration_id and holder DID.
```

## Migration Strategy

### Phase 1: Compatibility isolation

- Mark `/v1/*` as VC 1.1 compatibility only.
- Add `/v2/*` strict profiles for VC 2.0.
- Add profile metadata and capability discovery.
- Do not reinterpret VC 1.1 terms inside VC 2.0 objects.

### Phase 2: Standards implementation

- Add a standards proof implementation for VC-JWT, SD-JWT VC and Data Integrity.
- Add a W3C status-list credential publisher.
- Replace the DGFT canonical object verifier with JWT proof verification.
- Add external conformance vectors.

### Phase 3: Deprecation

- Log legacy issuance and presentation use.
- Emit deprecation metadata in legacy responses.
- Establish explicit retirement dates and preserve old signatures for audit verification.

### Phase 4: Long-term evolution

- Version every profile, schema and JSON-LD context.
- Make cryptographic suites replaceable through a profile registry.
- Preserve old public endpoints for a compatibility window.
- Add new fields only in registered namespaces.

## Remediation Status — 2026-12-12

| Finding | Status | Implementation evidence | Validation |
|---|---|---|---|
| R2-01 status representation | Partially resolved | `setBit()` now emits gzip/base64url, and builders emit `BitstringStatusListEntry` and `BitstringStatusListCredential`; route added at `/v2/status/lists/:shardId` | 31 tests passing |
| R2-02 SD-JWT VC | Partially resolved | `vct` and `_sd_alg: sha-256` are now required and verified; DGFT issuance supplies an IEC DIA `vct` URI | 31 tests passing |
| R2-03 DGFT proof | Partially resolved | Proof input is now parsed as EdDSA JWT and bound to action, audience, challenge/nonce/transaction context, temporal claims and JTI | Positive/tampered JWT test passing |
| R2-04 VC 2.0 issuance | Fail-safe resolved; standards profile unresolved | `/v2/credentials/issue` now fails with `VC2_SECURED_REPRESENTATION_REQUIRED`; custom `credentialHash` removed | Full suite passing |
| R2-05 DID fragment | Resolved | Exported canonical formatter prefixes key IDs with `#` and DGFT DID route uses it | Positive formatter test passing |
| R2-06 wallet attestation | Shape resolved; trust validation unresolved | Presence-only check replaced with compact-JWT or PEM-certificate header shape validation | Full suite passing |
| R2-07 Data Integrity | Unresolved | No RDF Dataset Canonicalization or independent Eddsa-RDFC-2022 proof verifier was added; do not claim Data Integrity compliance | Existing suite is insufficient |
| R2-08 legacy routing | Resolved at labeling level | Legacy route no longer advertises `OpenID4VCI-Draft8`; it declares `entitylocker-legacy-vc11` | Full suite passing |
| R2-09 wire nomenclature | Partially resolved | OpenID4VCI 1.0-style `credential_issuer`, `credential_configuration_ids` and `tx_code` metadata added | Offer assertions passing |
| R2-10 lifecycle duplication | Unresolved | Database models remain separate; canonical lifecycle projection and migration registry are still required | No independent conformance evidence |

**Fresh validation executed:** `npm run typecheck` passed; `npm test` passed 31/31; repository remains without an unstaged implementation file outside the requested edits.

**Remediation boundary:** The fixes above are evidence-backed code corrections. External-wallet, external-verifier, VC 2.0 secured representation, W3C status-list, Data Integrity and OID4VCI 1.0 certification remain blocked until independent conformance vectors and trusted infrastructure are available.

## Security and Round 1 Regression Checks

- Revalidate all existing Round 1 fixes; no round-one finding may be weakened by standards changes.
- Re-run dependency, JWT, replay, DPoP and cross-tenant authorization tests.
- Ensure status revocation and key retirement remain atomic.
- Ensure strict mode rejects unknown contexts and proof suites.
- Ensure legacy mode cannot masquerade as VC 2.0 or OpenID4VCI 1.0.
- Verify wallet attestation and DGFT proof are bound to the same key/wallet identity.

## Regression Test Plan

1. VC 2.0 JSON-LD issuance and independent third-party verification.
2. VC-JWT issuance and independent `jose`/JWT verification.
3. SD-JWT VC disclosure, holder binding and tamper tests.
4. DID Core document resolution and verification relationship tests.
5. Eddsa-RDFC-2022 external-vector proof tests.
6. VC JSON Schema valid and invalid claim sets.
7. Bitstring Status List allocation, revoke and independent decode tests.
8. OpenID4VCI offer, pre-authorized code, token and nonce vectors.
9. OpenID4VP DCQL/direct-post/nonce/audience vectors.
10. DPoP method, URI, access-token hash and replay tests.
11. DGFT key proof and receipt proof negative vectors.
12. VC 1.1 compatibility tests proving no VC 2.0 term substitution.
13. Context downgrade and proof-suite downgrade rejection tests.
14. Cross-user DGFT status ownership tests.
15. Key retirement and historical-signature verification tests.

## Acceptance Criteria

- Independent implementations validate issued VC 2.0 credentials.
- The SD-JWT VC implementation includes complete holder binding and standard claims.
- DGFT proof and receipt verification parse and validate JWT claims and signatures.
- DID verification-method IDs are valid absolute DID URLs.
- Status credentials and entries validate against an independent Bitstring Status List implementation.
- OpenID4VCI and OpenID4VP fields match the selected final wire specifications.
- No custom property overloads a W3C or OpenID standard term.
- Legacy VC 1.1 remains explicitly isolated and version-labelled.
- Typecheck and test suite pass after each remediation phase.
- External conformance test evidence exists before standards-ready status is declared.
