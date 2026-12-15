# EntityLocker Ecosystem Production Readiness Audit

**Audit date:** 2026-12-15
**Scope:** Application, deployment, security boundaries, database migrations, standards-facing behavior, dependencies and operational readiness
**Method:** Static evidence review, build/test execution, dependency audit and targeted remediation
**Overall decision:** **NO-GO FOR PRODUCTION**

## Executive Summary

EntityLocker is not production-ready as an integrated ecosystem. It has strong local component separation, a runnable sandbox and a passing build/test suite, but it still lacks the external infrastructure evidence and cryptographic conformance needed for national-level production use.

### Verified positive evidence

- TypeScript build passes.
- 31 Vitest tests pass.
- Docker runtime now aligns with the Node 24 package requirement.
- Application startup runs Prisma migrations before listening.
- Production configuration rejects missing external infrastructure variables.
- Docker Compose no longer injects development `.env.example` defaults.
- `/metrics` is no longer anonymously exposed.
- DID verification-method IDs now use canonical fragments.
- DGFT proof verification now parses EdDSA JWT structure and validates claim bindings.
- SD-JWT issuance now requires `vct` and `_sd_alg`.
- Status-list encoding emits base64url and standard status-entry shapes.

### Blockers

| Severity | Finding | Status |
|---|---|---|
| Critical | 14 production dependency vulnerabilities, including 1 critical | Open |
| Critical | VC 2.0 issuance still requires a secured representation | Open |
| Critical | BBS/COSE and status-list implementations lack independent standards conformance evidence | Open |
| Critical | Real PostgreSQL, Redis, RabbitMQ, OIDC and Docker Compose environments were not exercised | Open |
| High | Wallet attestation validates header shape, not wallet trust or attestation identity | Open |
| High | Status-list credential publication is not cryptographically secured | Open |
| High | DGFT proof verifier is local JWT structure verification, not a complete external-wallet conformance implementation | Open |
| High | Metrics route has authentication but no explicit operations role or scrape identity | Open |
| High | Database least-privilege roles and network segmentation are not provisioned | Open |
| Medium | Independent backup, restore, failover and disaster-recovery tests are absent | Open |
| Medium | Load, soak and concurrency tests are absent | Open |
| Medium | No external HSM/KMS integration evidence | Open |

## Validation Evidence

### Executable checks

- `npm run build`: passed.
- `npm test`: 31/31 passed.
- `npm audit --omit=dev`: 14 vulnerabilities: 2 low, 5 moderate, 6 high, 1 critical.
- Docker and Docker Compose executables: unavailable in the audit environment.
- PostgreSQL/Redis/RabbitMQ services: not validated by integration execution.
- OIDC issuer/JWKS endpoint: not exercised against a live issuer.

### Repository state

The following fixes were implemented in this audit cycle:

- [Dockerfile](Dockerfile)
- [docker-compose.yml](docker-compose.yml)
- [package.json](package.json)
- [src/config/env.ts](src/config/env.ts)
- [src/server.ts](src/server.ts)
- [dgft-adapter.service.ts](src/integrations/dgft/dgft-adapter.service.ts)
- [dgft-integration.service.ts](src/integrations/dgft/dgft-integration.service.ts)
- [sharded-status-list.service.ts](src/modules/issuer-status/services/sharded-status-list.service.ts)
- [credential-profile.service.ts](src/modules/key-management/services/credential-profile.service.ts)
- [openID4VCI service](src/modules/issuer-status/services/openid4vci.service.ts)
- [core-invariants.test.ts](tests/core-invariants.test.ts)

## Architecture and Deployment Findings

### PR-01: Docker runtime mismatch — resolved

Evidence:
- Package requirement: Node 24.
- Before: Docker runtime used Node 22.
- After: Docker runtime uses Node 24 in [Dockerfile](Dockerfile).

Validation: build passes locally.

### PR-02: Migrations may not run before startup — resolved

Evidence:
- Before: `npm start` executed the server without migration deployment.
- After: `npm start` executes `prisma migrate deploy` before server startup in [package.json](package.json).

Residual risk:
- Migration execution, rollback behavior and zero-downtime deployment have not been tested with real PostgreSQL.

### PR-03: Production defaults can silently activate development infrastructure — resolved

Evidence:
- Before: `DATABASE_URL`, Redis, RabbitMQ, OIDC issuer and JWKS could fall back to localhost.
- After: production mode requires these variables in [src/config/env.ts](src/config/env.ts).

Residual risk:
- Production secrets are still only shape-validated; HSM/KMS, secret rotation and envelope decryption workflows require operational verification.

### PR-04: Compose loaded development environment values — resolved

Evidence:
- Before: `env_file: [.env.example]` could override `NODE_ENV` and inject development values.
- After: Compose explicitly sets `NODE_ENV=production` and requires production secrets in [docker-compose.yml](docker-compose.yml).

Residual risk:
- Docker CLI is unavailable in this audit environment, so rendered Compose output was not executed.

### PR-05: PostgreSQL healthcheck used a mismatched identity — resolved

Evidence:
- Before: healthcheck used `postgres` while compose may create `entitylocker_app`.
- After: healthcheck uses `${POSTGRES_USER}`.

Residual risk:
- PostgreSQL 18 startup and migrations were not exercised.

### PR-06: Metrics were anonymous — resolved

Evidence:
- Before: `/metrics` was public.
- After: `/metrics` requires OIDC authentication in [src/server.ts](src/server.ts).

Residual risk:
- Prometheus scrape integration, service identity and metrics role are not configured.
- Global mutation hook requires DPoP and privileged roles; the metrics route only uses Bearer authentication because it is GET.

### PR-07: Status-list resource is public but the credential is unsecured — open

Evidence:
- `/v2/status/lists/:shardId` is public for verifiers.
- The resource uses a JSON VC-shaped object but no W3C proof or VC-JWT/SD-JWT secured representation.

Remediation:
- Generate a signed `BitstringStatusListCredential` using the issuer's assertion key.
- Publish the exact media type and cache policy.
- Preserve status list URL immutability and versioning.

### PR-08: VC 2.0 issuance is fail-safe, not operational — open

Evidence:
- [credential-issuance.service.ts](src/modules/issuer-status/services/credential-issuance.service.ts) now throws `VC2_SECURED_REPRESENTATION_REQUIRED`.
- [src/server.ts](src/server.ts) returns issuance failure rather than persisting an unsecured credential.

Remediation:
- Implement VC-JWT, SD-JWT VC or Data Integrity LDP issuance.
- Store immutable credential payload or compact encoding.
- Bind issued credential ID to status and lifecycle state.

### PR-09: Wallet attestation is shape-only — open

Evidence:
- [src/server.ts](src/server.ts) recognizes compact JWT or PEM-shaped attestations but does not verify trust, wallet binding or replay.

Remediation:
- Verify attestation JWT/certificate signatures.
- Validate attesting platform or wallet identity.
- Bind wallet ID, IEC, public key and JTI/nonce.
- Consume attestation JTIs replay-safe in Redis/PostgreSQL.

### PR-10: DGFT proof handling needs conformance evidence — open

Evidence:
- [dgft-adapter.service.ts](src/integrations/dgft/dgft-adapter.service.ts) validates EdDSA JWT structure and claims.
- No real wallet proof vectors or external DGFT endpoint were tested.

Remediation:
- Run external DGFT wallet proof vectors for key registration, holder proof and storage receipt.
- Verify exact JWT protected headers and claim sets.
- Add independent replay, expiry and issuer/audience negative vectors.

## Dependency Readiness

Fresh `npm audit --omit=dev` result:

- 14 vulnerabilities
- 1 critical
- 6 high
- 5 moderate
- 2 low

Primary chains:

- `elliptic` through `cose-js`
- `tar` through `@mattrglobal/node-bbs-signatures`
- `effect` through Prisma configuration dependencies
- `glob` and `minimatch` through BBS/native tooling

The recommended fixes require breaking upgrades or package replacement. Forced upgrades were not applied because they can alter cryptographic behavior and Prisma behavior without conformance coverage.

Required actions:

1. Replace or upgrade the COSE implementation to remove the risky Elliptic chain.
2. Replace or upgrade BBS tooling and native dependencies.
3. Upgrade Prisma only with migration, adapter and lockfile regression testing.
4. Pin and continuously scan the production image.
5. Enforce a release gate: no critical/high vulnerability without approved exception and compensating controls.

## Database and Migration Readiness

### Positive evidence

- Three migrations exist in deterministic order.
- DGFT external integration tables have foreign keys and replay/idempotency indexes.
- Immutable audit table has update/delete trigger protection.
- Status allocation and credential relationships have uniqueness constraints.

### Remaining risks

- No PostgreSQL migration execution was performed.
- No database role separation exists in the migration evidence.
- No point-in-time restore test exists.
- No migration rollback test exists.
- No concurrency test proves status-index allocation and idempotency under duplicate traffic.
- No check constraints prove validity windows, terminal state transitions or key lifecycle invariants.
- The immutable audit trigger protects update/delete but does not cryptographically sign or externally anchor new inserts.

Required migration gates:

- Fresh database migration succeeds.
- Upgrade from each previous migration succeeds.
- Migration replay/deployment succeeds as a separate pod/job.
- Application database role cannot alter or drop schema.
- Backup restore recovers all audit and DGFT state.
- Concurrent idempotency and status allocation tests pass.

## Security Boundary Findings

### Positive evidence

- Mutating `/v2/*` routes use global authentication and DPoP policy checks.
- Tenant mismatch is checked where body tenant/entity/subject fields exist.
- DGFT status routes remain owner-bound.
- Replay guards exist for DPoP JTIs and DGFT challenges.
- CORS is disabled for cross-origin requests.
- Helmet and rate limiting are enabled.

### Open risks

- `/v2/cnonce` is anonymously accessible; ensure this endpoint is intentionally public and rate-limited.
- `/metrics` needs a service-role/scrape policy instead of only general authentication.
- DGFT wallet `getConnection`, challenge and complete routes rely on header-shaped wallet attestation rather than verified attestation.
- Public routes include `/UAT_CP/oid4vci/offers/:offerId`, while offer secrecy and retrieval authorization should be reviewed against OID4VCI threat models.
- DPoP implementation needs independent test vectors for `htu`, `htm`, `ath`, `jti`, key binding and clock skew.
- Privileged route authorization is coarse: one broad role set is accepted for most mutations.
- No external Web Application Firewall, egress controls or service mesh policy is present in repository evidence.

## Operability Findings

### Present

- Liveness endpoint.
- Readiness endpoint checks PostgreSQL and Redis.
- Prometheus-style metrics endpoint.
- Request trace IDs.
- OpenTelemetry instrumentation.
- Graceful SIGTERM/SIGINT shutdown.
- RabbitMQ plugin registration.

### Missing

- Startup migration lock and timeout policy.
- Redis replica/failover validation.
- RabbitMQ durable topology validation.
- Structured alert rules and SLOs.
- Key and certificate rotation runbook execution evidence.
- Secret rotation compatibility windows.
- Database and Redis backup/restore evidence.
- Runbooks for partial outage, replay-window recovery and status-list publication.
- Horizontal scale tests for in-memory nonce/maps and status allocation state.

## Resolved Production Fixes

1. Node runtime aligned to 24.
2. Prisma migrations added to application start sequence.
3. Production infrastructure variables made mandatory.
4. Compose development env-file injection removed.
5. Compose secrets and OIDC values made explicit.
6. PostgreSQL healthcheck user corrected.
7. Metrics endpoint authentication added.
8. Status-list public route and cache policy added.
9. DID verification-method fragment serialization corrected.
10. DGFT proof verification moved from synthesized JSON signatures to claim-bound JWT parsing.
11. SD-JWT VC now requires `vct` and `_sd_alg`.
12. Unsecured VC 2.0 route now fails closed.
13. False legacy `Draft8` label removed.

## Remaining Remediation Backlog

### Phase 1: Blocking security and infrastructure

- Obtain and test independent cryptographic conformance vectors.
- Replace vulnerable COSE/BBS/transitive dependency chains.
- Exercise PostgreSQL migrations and least-privilege roles.
- Exercise Redis, RabbitMQ and OIDC integration in deployed environments.
- Implement real wallet attestation verification.
- Sign status-list credentials.

### Phase 2: Standards-secured issuance

- Implement and test VC-JWT/SD-JWT VC/Data Integrity issuance.
- Implement status-list credential endpoint with external verifier conformance.
- Complete OpenID4VCI 1.0 and OpenID4VP 1.0 flows.
- Add external wallet and verifier interoperability tests.

### Phase 3: Operational resilience

- Add backup/restore and disaster-recovery evidence.
- Add load, soak, failover and migration-runway tests.
- Add alert rules and SLO/SLA dashboards.
- Document key, certificate and secret rotation.
- Add horizontal scaling and replay-store consistency tests.

## Regression Test Plan

1. Production startup with every required variable missing.
2. Production startup with malformed master keys and secrets.
3. Fresh database migration and migration upgrade from each previous version.
4. Database role attempting schema alteration; expect denial.
5. Redis/RabbitMQ/PostgreSQL outage and recovery behavior.
6. OIDC key rotation and JWKS cache behavior.
7. DPoP replay, audience, method, URI and token hash vectors.
8. Cross-tenant and cross-user mutation/polling tests.
9. DGFT challenge, proof and receipt replay vectors.
10. Wallet attestation chain/identity binding vectors.
11. Status-list revoke/allocation concurrency and restore vectors.
12. Signed VC 2.0 issuance and independent verification.
13. SD-JWT VC and disclosure vectors.
14. Metrics authentication and scrape service-role tests.
15. Backup, restore, failover and audit reconstruction tests.

## Production Acceptance Criteria

EntityLocker may be considered production-ready only when:

- There are zero unresolved critical or high dependency findings or documented risk exceptions approved by security governance.
- Real Docker Compose or Kubernetes deployment succeeds on a clean environment.
- PostgreSQL migrations, restore and upgrade tests pass.
- OIDC, Redis, RabbitMQ and telemetry integrations pass live tests.
- External wallet/verifier standards conformance is demonstrated.
- VC 2.0 credentials are cryptographically secured and independently verified.
- Status-list credentials are signed and independently decoded.
- Wallet attestation is cryptographically verified and replay-resistant.
- Audit ledger reconstruction and external anchoring pass independent verification.
- Backup/restore, failover and key rotation drills pass.
- Load tests meet approved latency, throughput and availability targets.
- No route accepts attacker-controlled identifiers as authorization substitutes.

## Final Rating

| Dimension | Rating |
|---|---|
| Application build | **Pass** |
| Unit test suite | **Pass for current scope** |
| Deployment configuration | **Improved, Docker untested** |
| Database migration evidence | **Incomplete** |
| Dependency security | **Fail** |
| Standards interoperability | **Incomplete** |
| Wallet/DGFT production integration | **Incomplete** |
| Live infrastructure readiness | **Not verified** |
| Audit and observability | **Partial** |
| Disaster recovery | **Not verified** |
| Overall production readiness | **NO-GO** |
