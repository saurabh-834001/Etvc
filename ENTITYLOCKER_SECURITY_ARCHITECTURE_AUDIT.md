# EntityLocker National Enterprise Security & Architecture Audit

**Audit date:** 2026-12-12
**Repository:** `saurabh-834001/Etvc`, branch `main`
**Audit board:** CISO, CTO, Chief Architect, Security Architect, Cryptographer, IAM, PKI, DID/VC, Privacy, Zero-Trust, DevSecOps, SRE, Cloud, Network Security, Database, API Security, Application Security, Performance, Compliance, DR, QA, Red Team, and Enterprise Scalability roles.

## 1. Executive Assessment

**Overall status: NOT production-ready / pilot code only.**

The repository is a substantial modular monolith with V1/V2 routes, sandbox UI, seven bounded-context surfaces, TypeScript compilation, and a 25-test suite. It is not evidence sufficient for national deployment.

Verified executable baseline:
- 25 Vitest tests pass.
- `npm run typecheck` passes.
- `npm run build` passes.
- Git worktree and pushed `main` baseline are confirmed.
- `npm audit --omit=dev` reports 11 vulnerabilities: 1 critical, 3 high, 5 moderate, 2 low.
- Docker and external PostgreSQL/Redis/RabbitMQ infrastructure were not validated in this audit environment.

The highest verified defects are fail-open verification callbacks, missing route-level role authorization, V1 credential signing with an ephemeral key and no durable public key, and status/DID state that is not restart-deterministic. The WORM audit implementation exists but is not integrated into server issuance/verification flows.

## 1A. Remediation Status Update - 2026-12-12

The following findings have implementation evidence in this remediation pass:

| Finding | Current status | Evidence |
|---|---|---|
| EL-C1 | Partially resolved | V2 verification no longer uses hard-coded proof/trust callbacks; proof JWS is verified against resolved DID JWK, revocation is read from PostgreSQL, and trust is checked through the federation registry. Independent conformance vectors remain required. |
| EL-C2 | Resolved in code | V1 issuance now requires the managed EnvelopeKMS and publishes the key fragment plus public key in the credential; JWT signing uses that key. External historical-key verification remains to be conformance-tested. |
| EL-C3 | Resolved in code | DPoP is required for mutations, privileged roles are allowlisted, and tenant claims are matched against tenant/entity fields. Runtime token/role integration remains deployment-dependent. |
| EL-H2 | Resolved in code | DPoP proof iat/exp freshness is enforced in addition to htm, htu, ath, JTI replay, and CNF JKT. |
| EL-H3 | Resolved in code | V1 JWT signature verification now uses the credential-issued public key and Ed25519 verification. |
| EL-H4 | Resolved in code | SD-JWT verification now validates disclosure encoding and `_sd` digests. |
| EL-H5 | Resolved in code | Unsigned legacy mdoc payload verification is rejected; P-256 COSE_Sign1 verification is separate and tested. |
| EL-H7 | Partially resolved | Hash-chain audit entries are now appended/persisted after V2 presentation, key-generation, and revocation mutations. Full mutation coverage and external anchoring remain. |
| EL-H9 | Implemented in code | RabbitMQ retry exchange, 5-second retry, 3-attempt limit, and DLQ publication were added. End-to-end infrastructure execution remains required. |
| EL-H10 | Resolved for Compose | Static DB ports and credentials are replaced by required secret variables and internal service networking. TLS and secret-manager integration remain deployment tasks. |
| EL-M1 | Resolved in code | VCI/VP consumption now checks and atomically marks persisted `ParAuthorizationSession` state. |
| EL-M2 | Implemented in code | Certificate validity, issuer linkage, and issuer/leaf signature verification were added. Revocation/OCSP/EKU policy remains required. |
| EL-M4 | Implemented in code | DID DNSSEC/DANE evidence now comes from DNS-over-HTTPS responses rather than a hard-coded result. Sovereign ledger fallback and trust pinning remain external. |
| EL-H11 | Open | Compatible fixes were applied, but `cose-js`/Elliptic and BBS/native dependencies still report 11 production advisories. Replacement is not claimed resolved until a patched maintained dependency is verified. |

Credential category and scale storage has also been added: category catalog, format profile, hot/warm/cold retention tier, tenant/category indexes, cursor pagination, and `HOT`/`WARM`/`COLD` fields for issued and wallet credentials.

## 2. Verified Vulnerabilities and Critical Defects

| ID | Severity | Status | Finding | Evidence | Required remediation |
|---|---|---|---|---|---|
| EL-C1 | Critical | Verified | V2 presentation verification is fail-open: proof callbacks are hard-coded true, revocation false, and trust true. A caller can submit a syntactically shaped presentation and pass. | [src/server.ts](src/server.ts#L335-L343), [verifier-engine.service.ts](src/modules/vp-verifier/services/verifier-engine.service.ts#L29-L47) | Replace callbacks with cryptographic proof verification, persistent status lookup, DID resolution, and federation trust-mark validation. Block on any unavailable dependency. |
| EL-C2 | Critical | Verified | V1 credentials are signed by ephemeral Ed25519 keys, but no public key or key reference is persisted or published. JWT/credential verification cannot establish an issuer trust relationship. | [v1-credential.service.ts](src/modules/issuer-status/services/v1-credential.service.ts#L30-L50) | Issue only through EnvelopeKMS or HSM-backed managed keys; publish `publicKeyMultibase`; retain historical verification keys. |
| EL-C3 | Critical | Verified | Authentication authenticates identity but does not enforce roles or route scopes. `requireRole` is absent, and privileged routes accept either bearer or DPoP. | [auth-oidc.ts](src/plugins/auth-oidc.ts#L24-L54), [server.ts](src/server.ts#L135-L552) | Add centralized scope/role mapping, DPoP for all mutation routes, tenant binding, audience isolation, ABAC/DSP checks. |
| EL-C4 | Critical | Verified | No national trust source validates authoritative provenance. Registry and adapter abstractions exist, but issuance routes do not require live upstream validation. | [authoritative-provenance.service.ts](src/modules/issuer-status/services/authoritative-provenance.service.ts#L1-L30), [server.ts](src/server.ts#L406-L432) | Fail closed on source outage; validate registration, legal status, authority, and claim freshness. |
| EL-H1 | High | Verified | Status allocation state is process-local and PRF salt is regenerated on restart. Existing DB status shards are not restored into the in-memory service. | [sharded-status-list.service.ts](src/modules/issuer-status/services/sharded-status-list.service.ts#L9-L32) | Persist versioned PRF salt and restore bit buffers; use one database transaction for allocation and shard update. |
| EL-H2 | High | Verified | OIDC/DPoP validation does not enforce proof freshness (`iat`, `exp`, clock tolerance) or reject unsupported JWK key types. Replay state is Redis-dependent. | [auth-oidc.ts](src/plugins/auth-oidc.ts#L35-L49) | Validate typ, alg allowlist, iat/exp/nbf, JWK key use/type/crv, URI normalization, and Redis availability. |
| EL-H3 | High | Verified | V1 verification checks context, issuer, subject, and expiry only; it does not cryptographically verify the JWT or linked JSON-LD proof. | [v1-credential.service.ts](src/modules/issuer-status/services/v1-credential.service.ts#L51-L66) | Verify EdDSA JWT signature against the resolved DID key; implement RDF dataset canonicalization and `eddsa-rdfc-2022`. |
| EL-H4 | High | Verified | SD-JWT verifier verifies JWS and expiry but does not validate `_sd` disclosure digests, disclosure structure, replay, or issuer trust. | [credential-profile.service.ts](src/modules/key-management/services/credential-profile.service.ts#L35-L54) | Add disclosure parsing/digest verification, holder binding, issuer DID resolution, status checking, and no-undisclosed-claim acceptance policy. |
| EL-H5 | High | Verified | Legacy `verifyMdoc` validates CBOR structure and expiry but performs no COSE signature verification. | [credential-profile.service.ts](src/modules/key-management/services/credential-profile.service.ts#L69-L80) | Route all mdoc verification through `MdocCoseService`; establish issuer certificate trust and mobile security object validation. |
| EL-H6 | High | Verified | DID hardening reports DNSSEC and DANE as `not_verified` regardless of evidence and is therefore not hardened resolution. | [did-hardening.service.ts](src/modules/edge-gateway/services/did-hardening.service.ts#L1-L11) | Implement DNSSEC chain validation and TLSA/DANE verification or remove the endpoint from “hardened” claims. |
| EL-H7 | High | Verified | WORM hash ledger exists only as an in-memory class and tests; production server never appends/persists it. The migration trigger blocks update/delete but does not chain existing rows or protect insert integrity. | [immutable-audit.service.ts](src/modules/vault-observability/services/immutable-audit.service.ts#L5-L32), [migration.sql](prisma/migrations/202612120001_initial/migration.sql#L57-L67) | Integrate append in all state transitions; enforce sequence, previous hash, insert signature, key rotation, external anchoring, and independent reconstruction. |
| EL-H8 | High | Verified | The verification route stores an audit record but returns hard-coded trust callbacks instead of cryptographic verification. | [server.ts](src/server.ts#L335-L349) | Make audit records only after actual trust, status, and proof verification; add signed audit snapshot and tamper detection. |
| EL-H9 | High | Verified | RabbitMQ consumer sends every handler failure to DLQ; no retry limit, retry delay, idempotency key, poison-message quarantine, or replay reconciliation is defined. | [rabbitmq.ts](src/plugins/rabbitmq.ts#L34-L42) | Add retry exchange, bounded attempts, exponential backoff, idempotency table, DLQ dashboards, and replay tooling. |
| EL-H10 | High | Verified | Default Compose credentials and database URLs are static and exposed on host ports. | [docker-compose.yml](docker-compose.yml#L1-L42), [.env.example](.env.example#L1-L10) | Require secret providers, random credentials, internal-only ports, TLS, least-privilege DB roles, and network policies. |
| EL-H11 | High | Verified | Dependency audit finds one critical and three high advisories, including Elliptic/COSE and tar/BBS transitive dependencies. | `npm audit --omit=dev`: 11 findings | Remove risky COSE/BBS native dependency paths or replace with independently supported audited implementations. |
| EL-M1 | Medium | Verified | OpenID4VCI/VP state uses process memory for active grants and sessions; database persistence is incomplete. Restart loses the actual consumed state. | [openid4vci.service.ts](src/modules/issuer-status/services/openid4vci.service.ts#L13-L62), [openid4vp-session.service.ts](src/modules/edge-gateway/services/openid4vp-session.service.ts#L10-L53) | Persist consumed-at atomically in PostgreSQL/Redis with TTL, unique constraints, and distributed replay guards. |
| EL-M2 | Medium | Verified | The certificate-chain validator checks issuer names but does not verify leaf or intermediate signatures. | [certificate-chain.service.ts](src/modules/vault-observability/services/certificate-chain.service.ts#L13-L18) | Implement issuer public-key signature verification, validity chain, name constraints, EKU, key usage, revocation, and policy OIDs. |
| EL-M3 | Medium | Verified | `ManagedKey.publicKeyMultibase` stores PEM rather than canonical multibase. The field name and format contract conflict. | [envelope-kms.service.ts](src/modules/key-management/services/envelope-kms.service.ts#L35-L51) | Store canonical multibase public keys or rename the field; publish DID key fragments bound to canonical hash. |
| EL-M4 | Medium | Verified | DID resolution is HTTP/HTTPS fetch only and does not enforce DNSSEC/DANE or ledger fallback. | [did-resolver.service.ts](src/modules/edge-gateway/services/did-resolver.service.ts#L1-L41) | Add signed resolution records, trust-chain pinning, mirrors, negative caching, and key-status epochs. |

## 3. Critical Architecture Risks

### Verified

- **No authorization boundary:** authentication does not establish route-specific authorization, tenant isolation, or separation of duties at the API.
- **Fake verification semantics:** passing a trace and audit record can be mistaken for cryptographic validation. This must be removed before pilot use.
- **In-memory protocol state:** VCI grants and VP sessions can be replayed or lost across restarts despite database rows being written in some paths.
- **Key custody inconsistency:** envelope keys exist in PostgreSQL and process memory, but no HSM/KEK hierarchy, external secret manager, or split custody exists.
- **WORM gap:** trigger prevents update/delete but server code does not append to the ledger or verify the sequence chain externally.
- **Status consistency:** status allocation PRF and bit buffers are not restart-deterministic or distributed.

### Theoretical or external evidence required

- National-scale HA/DR behavior has not been tested.
- Post-quantum implementation has not passed algorithm vectors or FIPS validation.
- DANE/DNSSEC production validation is absent.
- ISO 18013-5 reader/proximity conformance is not evidenced.
- OIDF HAIP/DCQL interoperability has not been tested against external implementations.
- HSM-backed key custody and quorum ceremonies are not evidenced.
- Independent privacy analysis for SD-JWT/BBS decoys and unlinkability is required.

## 4. Role-Wise Findings

| Role | Assessment |
|---|---|
| CISO | Block deployment. Highest concern is false assurance from trace-only verification and insufficient authorization. |
| CTO | Modular monolith is suitable as a Phase-1 topology, but protocol services need integration completeness before microservice extraction. |
| Chief Architect | Bounded contexts are visible, but shared Prisma and process-local state undermine independent extraction and HA. |
| Security Architect | No route authorization, tenant boundary, or trust-decision policy engine. |
| Cryptographer | Ed25519/HMAC patterns are basic; ML-DSA/BBS depend on package audit posture and need external vectors. |
| IAM | OIDC is present, but scopes, role ownership, organizational identity, delegation, and DPoP enforcement are incomplete. |
| PKI | Chain linkage is partial and no X.509 signature chain/revocation/HSM validation is evidenced. |
| DID/VC | VC parsing exists, but issuer keys, proof verification, canonicalization, status, and trust marks are not connected. |
| Privacy Engineer | Selective disclosure and BBS proofs need formal disclosure, unlinkability, holder-binding, and data-retention controls. |
| Zero-Trust | Default bearer acceptance on mutation routes violates strict proof-of-possession policy. |
| DevSecOps | No CI policy, SBOM, vulnerability gate, signing, provenance, or secret scanning evidenced. |
| SRE | Metrics and health endpoints exist, but no SLOs, alert rules, tracing correlation, or load limits are evidenced. |
| Cloud Architect | Compose is development-only; no HA, topology, backup, encryption, or workload identity evidenced. |
| Network Security | Host ports, static passwords, and same-network service exposure are unsuitable for production. |
| Database | Prisma migration exists, but no migration replay, backup, PITR, partitioning, or HA validation exists. |
| API Security | Missing schemas, idempotency, tenant checks, request limits, body limits, and role authorization on mutation routes. |
| Application Security | High-risk routes rely on caller-supplied IDs and payload hashes without ownership validation. |
| Performance | No benchmark, pool sizing, queue backpressure, or shard hot-spot data exists. |
| Compliance | No evidence for standards certification, key retention, audit preservation, consent, or data residency. |
| Disaster Recovery | No backup/restore drill, key restoration, replay reconciliation, or region failover evidence. |
| QA | Tests are unit-level and do not validate live PostgreSQL/Redis/RabbitMQ or protocol vectors. |
| Red Team | Likely risks: issuance/revoke abuse, replay, cross-tenant access, key ID confusion, status reset, and audit forgery. |
| Enterprise Scalability | Process-local maps and in-memory metrics will not scale across replicas. |

## 5. Risk Matrix

| Rating | Likelihood | Impact | Examples |
|---|---|---|---|
| Critical | High | National-scale trust compromise | Fail-open verification, key trust, route authorization |
| High | Medium-High | Issuer/verifier data integrity loss | Status reset, DPoP freshness, WORM integrity, dependencies |
| Medium | Medium | Availability/interoperability impact | In-memory sessions, PEM/multibase mismatch, chain partial validation |
| Low | Low-Medium | Maintainability | Missing observability metadata and contract documentation |

## 6. Remediation Plan

### Sprint 0 — Deployment Blockers

1. Remove hard-coded proof/revocation/trust callbacks.
2. Implement cryptographic callback implementations and fail-closed behavior.
3. Add route scope/role authorization and tenant ownership checks.
4. Remove bearer access from privileged mutations; require DPoP or an approved mTLS/OIDC pattern.
5. Issue V1/V2 credentials only through managed keys; publish durable public keys.
6. Replace static Compose credentials and host exposure.

### Sprint 1 — Trust and Protocol Integrity

1. Complete V1 RDF canonicalization and EdDSA proof verification.
2. Complete SD-JWT `_sd` disclosure digest validation and issuer/status/holder binding.
3. Complete mDL/mso_mdoc reader trust, device sessions, and full ISO 18013-5 vectors.
4. Complete DNSSEC/DANE validation or clearly label resolution as not hardened.
5. Complete JWK validation and DPoP freshness rules.

### Sprint 2 — Data and Resilience

1. Move VCI/VP/replay/status state to atomic Redis/PostgreSQL transactions.
2. Persist and restore status PRF and bit buffers across replicas.
3. Integrate hash-chain audit append into every mutation.
4. Add sequence constraints, external audit anchoring, and independent verification.
5. Add RabbitMQ bounded retry, exponential backoff, idempotency, and DLQ tooling.

### Sprint 3 — National Scale

1. Add HA PostgreSQL, Redis cluster, RabbitMQ quorum queues, backups/PITR, and restore drills.
2. Add HSM/KMS integration, split custody, key rotation, and revocation.
3. Add load tests, chaos tests, backpressure, cache limits, and regional failover.
4. Add SBOM, dependency policy, signing/provenance, secret scanning, and CI gates.

## 7. Performance Baseline and Targets

No reproducible performance benchmark was provided. Minimum release targets:

| Metric | Target |
|---|---:|
| VCI offer creation p95 | <= 150 ms |
| DPoP validation p95 | <= 50 ms |
| DID resolution cached p95 | <= 20 ms |
| DID resolution uncached p95 | <= 300 ms |
| VC verification p95 | <= 500 ms |
| Revocation status lookup p95 | <= 100 ms |
| API availability | >= 99.95% |
| API error budget, 30 days | <= 21.6 minutes |
| Queue event-to-effect p95 | <= 5 seconds |
| Audit append p95 | <= 100 ms |
| Status allocation collisions | 0 |
| Replay acceptance | 0 |

Targets require 2-node baseline, 10x peak, 100x national burst testing, soak testing, and representative DID/status fixtures.

## 8. Measurable Acceptance Criteria

EntityLocker must not be accepted until:

1. 100% of privileged routes pass scope/role/tenant tests.
2. 100% of presentations pass real proof, holder, audience, nonce, revocation, DID, and trust-mark checks.
3. V1 JWT and JSON-LD credentials verify against a published historical key.
4. Replay of c_nonce, DPoP JTI, VCI code, VP session, and approval tokens is rejected 100% of the time.
5. Status allocation remains deterministic and collision-free after restart and across replicas.
6. Audit-chain verification reconstructs every applied mutation and detects deletion/reordering/tampering.
7. OIDC, SD-JWT, mdoc, BBS, Merkle, and V1/V2 conformance vectors pass against independent implementations.
8. Production containers use secret manager credentials, TLS, non-root users, read-only filesystem, and least-privilege database roles.
9. Backup/PITR, key restoration, queue replay, regional failover, and archive restore drills succeed.
10. Critical/high dependency advisories are eliminated or formally risk-accepted in an approved exception process.
11. National workload tests meet p95/p99 targets under 10x and 100x peak loads.
12. Independent third-party penetration test has no unresolved Critical or High finding.

## 9. Final Board Decision

**Do not deploy to production or claim standards compliance.**

The implementation is suitable for a controlled prototype and unit-level interoperability development. It is not suitable for national enterprise trust, regulated credential issuance, or adversarial verification until EL-C1 through EL-H11 are remediated and independently re-tested.

No issue marked Critical or High in this report is considered resolved based on code presence alone. Resolution requires integration tests, independent conformance vectors, infrastructure execution, and a repeatable release gate.
