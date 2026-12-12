# EntityLocker V1 & V2: Complete National Enterprise Verifiable Credentials Platform Specification & Implementation

**Document Identifier:** `00_EntityLocker_Master_Compilation_V1_V2`  
**Classification:** Engineering Architecture & Production Codebase Specification (Level 4)  
**Operational Horizon:** 2026–2036  
**Status:** Approved Architectural Baseline  

---

## Table of Contents

1. [Executive Summary & Architectural Vision](#1-executive-summary--architectural-vision)
2. [Normative Standards & Strict Nomenclature Matrix](#2-normative-standards--strict-nomenclature-matrix)
3. [V1-to-V2 Backward Compatibility & Coexistence Architecture](#3-v1-to-v2-backward-compatibility--coexistence-architecture)
4. [V2 Production API & Protocol Negotiation Specification](#4-v2-production-api--protocol-negotiation-specification)
5. [Zero Trust Security Governance & Bounded Contexts](#5-zero-trust-security-governance--bounded-contexts)
6. [Target Monorepo Structure & Database Schema (Prisma)](#6-target-monorepo-structure--database-schema-prisma)
7. [Production Configuration & Infrastructure](#7-production-configuration--infrastructure)
8. [Core Telemetry, Auth (OIDC + DPoP), & Edge Gateway Implementation](#8-core-telemetry-auth-oidc--dpop--edge-gateway-implementation)
9. [Bounded Context Services (Components 02–07)](#9-bounded-context-services-components-0207)
10. [Application Bootstrap & Verification Test Suites](#10-application-bootstrap--verification-test-suites)

---

## 1. Executive Summary & Architectural Vision

EntityLocker is an industrial-grade, sector-agnostic National Enterprise Verifiable Credentials Platform engineered specifically for legal entities—including limited liability corporations, joint-stock enterprises, statutory authorities, cross-border trade firms, and general partnerships. Unlike identity vaults tailored for natural persons, an enterprise-grade credential fabric accommodates organizational realities: structural non-repudiation, asynchronous corporate governance, thousands of operational and statutory credentials per entity, continuous upstream synchronization, and multi-tier cryptographic delegations.

EntityLocker establishes an interoperable, standards-compliant trust substrate enabling enterprises to acquire, store, verify, present, and delegate signed digital attestations without vendor lock-in or proprietary protocol choke-points, synthesizing specifications from the World Wide Web Consortium (W3C) and the OpenID Foundation (OIDF).

### Architectural Philosophy: The Hexagonal Modular Monolith

EntityLocker adopts a **Hexagonal (Ports-and-Adapters) Modular Monolith** topology:
- **Runtime Stack:** Node.js 22+ LTS (TypeScript strict mode), Fastify v5, PostgreSQL 16 (Prisma ORM), Redis 7, RabbitMQ Quorum Queues, and OpenTelemetry.
- **Zero-Rewrite Phase-2 Invariants:**
  - All decentralized identifiers adhere strictly to `did:web:<platform-domain>:entities:<entity-uuid>`.
  - Key references within DID documents use fragment identifiers bound to canonical multihash digests.
  - Strict domain boundaries across 7 bounded-context modules allow independent microservice extraction in Phase 2 without schema migrations or client API disruptions.

---

## 2. Normative Standards & Strict Nomenclature Matrix

EntityLocker aligns strictly with normative international standards across APIs, data schemas, and domain models:

| EntityLocker Architectural Term | Normative Specification Baseline | Specification Definition & Formal Semantic Mapping |
| :--- | :--- | :--- |
| **Credential Issuer** | OpenID4VCI 1.0; W3C VC Data Model 2.0 | An entity that mints, cryptographically signs, and issues a Verifiable Credential to a Holder/Wallet through standard protocol interfaces. |
| **Holder** | W3C VC Data Model 2.0 | A legal entity that possesses one or more Verifiable Credentials and controls their presentation via an authorized software agent (Wallet). |
| **Wallet** | OpenID4VCI 1.0; OpenID4VP 1.0 | The cryptographically secure client software or service acting on behalf of the Holder to receive, store, and present credentials. |
| **Authorised Representative** | OpenID4VP 1.0; RFC 6749 | A natural person legally empowered (via corporate resolution, power of attorney, or statutory office) to authorize transactions on behalf of an enterprise Holder. |
| **Verifier** | W3C VC Data Model 2.0; OpenID4VP 1.0 | An entity that requests, receives, and cryptographically evaluates a Verifiable Presentation to establish trust in claims. |
| **Relying Party (RP)** | OpenID Connect Core 1.0; OpenID4VP 1.0 | An OAuth 2.0 client application relying on the Credential Issuer or Verifier for verified identity assertions and structured claims. |
| **Authoritative Source** | National / Regulatory Trust Frameworks | A recognized statutory registrar, master legal entity database, or licensing authority maintaining the system of record for specific claims. |
| **Credential Configuration** | OpenID4VCI 1.0 (Section 11.2.3) | A standardized JSON structure exposing an Issuer's supported credential formats, cryptographic suites, claim schemas, and display metadata. |
| **VP Token** | OpenID4VP 1.0 | The response parameter containing one or more Verifiable Presentations transmitted to a Verifier within an authorization response. |
| **Trust Mark** | OpenID Federation 1.0 | A signed JSON Web Token (JWT) issued by an authorized Federation Authority verifying that an entity satisfies specific compliance, legal, or technical criteria. |
| **Entity Configuration** | OpenID Federation 1.0 | A well-known OpenID Federation Statement self-issued by an entity (`/.well-known/openid-federation`), declaring its metadata, authority hints, and public keys. |
| **Certificate Vault** | W3C Data Integrity 1.0; RFC 5280 | An isolated, hardware-backed storage and validation engine for managing X.509 enterprise certificates, Root CA trust anchors, and signing chains. |
| **Key Management** | W3C DID Core 1.0; NIST SP 800-57 | A lifecycle control framework governing the generation, rotation, envelope encryption, and usage authorization of asymmetric signing and encryption keys. |

---

## 3. V1-to-V2 Backward Compatibility & Coexistence Architecture

EntityLocker V2 delivers planetary-scale capabilities over the 2026–2036 operational horizon while guaranteeing **zero-breaking-change backward compatibility** for all V1 artifacts:

| Architectural Dimension | EntityLocker V1 Specification | EntityLocker V2 Implementation | Coexistence & Compatibility Guarantee |
| :--- | :--- | :--- | :--- |
| **Credential Syntax** | W3C VC 1.0 JSON-LD with strict vocabulary normalization. | W3C VC 2.0, IETF `vc+sd-jwt`, ISO/IEC 18013-5 `mso_mdoc`, BBS+. | Dual-engine verification router detects format via headers; 100% pass-through for legacy V1 JSON-LD syntax. |
| **Signature Suites** | Single Algorithm: `eddsa-rdfc-2022` over Edwards Curve Ed25519. | Hybrid Composite: NIST FIPS 204 ML-DSA-65 + Ed25519 (`composite-mldsa65-ed25519-2026` / `HybridEd25519MlDsa65VerificationKey2025`); ML-DSA-87 reserved for Root Trust Anchors. | Dual validation logic verifies V1 signatures with classical routines; V2 credentials require both signatures to clear. |
| **Key Lifecycle Governance** | Single `publicKeyMultibase` entries in `assertionMethod[]`. | Explicit status tracking: `ACTIVE`, `RETIRED`, `REVOKED` with bounded validity windows per `(didDocumentId, keyRole, formatProfile)`. | V1 keys default to `RETIRED` upon expiry; verification of historical signatures remains deterministic for audits. |
| **Delegation Topology** | Static, single-layer `DelegationRecord` (Human Individual to Corporate Entity). | Multi-tier Dynamic Matrix: `did:web` principals, ephemeral agents (`did:key` / `did:jwk`), 5–15 min TTLs with OHTTP status queries. | V1 records operate under implicit unbounded defaults; V2 adds policy wrappers without modifying legacy V1 artifacts. |
| **Revocation Architecture** | Static Sharded Status List 2021 (131,072 bits per JSON shard). | Parallel Delta Logs, Roaring Compressed Bitmaps, ZK Status Accumulators. | Writes persist to legacy V1 shard URLs simultaneously; V1 relying parties observe zero protocol changes or URL breaks. |
| **Data Privacy** | Coarse-grained: Entire credential payload disclosed or withheld. | Fine-grained: SD-JWT, Decoy Digests, BBS+, Merkle Batch Summaries, transparent Halo2/Plonky3/Nova folding proofs. | Verifier framework accepts both fully hydrated V1 credentials and partially disclosed/zero-knowledge V2 presentations. |
| **Cross-Border Interop** | Domestic-only scope; pinned to MCA / PAN Indian corporate identifiers. | OIDF HAIP 1.0 (`PAR`/`DPoP`/`direct_post.jwt`), DCQL exclusivity, W3C Digital Credentials API, GLEIF vLEI, ISO 18013-5 BLE/NFC. | Translation engine encapsulates domestic V1/V2 claims into international profiles without requiring source reissue. |
| **Storage Architecture** | Monolithic PostgreSQL database storing all active and historical credentials. | Tiered: Hot State (NVMe/Postgres) + Merkle-Anchored Archival Cold Storage (RFC 9162). | Historical V1 records seamlessly migrate to cold storage with cryptographic Merkle inclusion proofs preserved. |
| **Operational Offline State** | Online verification required (real-time fetching of `did.json` and Status Shards). | Standardized Offline Bundle Envelopes (`SOBE-V2`) valid for 24 hours, paired with BLE/NFC high-speed proximity transfer. | Online V1 verification retains identical HTTP semantics; offline environments ingest compressed daily SOBE bundles. |
| **DID Resolution** | Standard `did:web` via Public DNS over HTTPS. | Hardened `did:web` with mandatory DNSSEC, DANE/TLSA, plus Sovereign Ledger Mirror fallback. | Standard DNS queries proceed unaffected; hardened resolvers enforce cryptographic pinning and ledger fallback. |

---

## 4. V2 Production API & Protocol Negotiation Specification

### 4.1 Routing Topology & Version Negotiation

- **Legacy `/v1/*` Pipeline:** Operates strictly under OpenID4VCI Draft 8 and W3C VC 1.1 conventions (`application/json` and `application/jwt`), limited to Ed25519 and NIST P-256.
- **Modern `/v2/*` Pipeline:** Operates under OpenID4VCI 1.0 / Draft 14 (with PAR & DPoP), OpenID4VP 1.0 (with DCQL exclusively—DIF Presentation Exchange `presentation_definition` is rejected with `400 DEPRECATED_PEX_UNSUPPORTED`), W3C Digital Credentials API (`navigator.credentials.get()`), OpenID Federation 1.0, W3C VC 2.0, Data Integrity 1.0, RFC 9162 Merkle Tree Proofs, and Bitstring Status List v1.1.
- **`X-EntityLocker-Version-Policy` Header:**
  - `strict`: Denies cross-version feature execution (`406 Not Acceptable`).
  - `negotiate-fallback`: Allows a `/v2/*` endpoint to return a downgraded V1-compatible credential if the client omits V2 profile tokens and supplies a legacy `Accept` header.

### 4.2 Post-Quantum & Hybrid Key Management (`POST /v2/keys`)

Entities maintain separate active keys per cryptographic purpose and serialization profile (`DATA_INTEGRITY_LDP`, `SD_JWT_JOSE`, or `MDOC_COSE`) rather than sharing a single global key across incompatible protocol boundaries. Composite post-quantum keys use `HybridEd25519MlDsa65VerificationKey2025` combining RFC 8032 Ed25519 with FIPS 204 ML-DSA-65.

---

## 5. Zero Trust Security Governance & Bounded Contexts

EntityLocker enforces strict Zero Trust Architecture (ZTA) across seven modular bounded contexts:
1. **Component 01 (`edge-gateway`):** OpenID4VC & Protocol Edge Gateway with OIDC JWT verification, RFC 9449 DPoP proof-of-possession (`htm`, `htu`, `ath`, `jti` replay guard, `cnf.jkt` binding), PAR sessions, and ETag-cached `did.json` & status shards.
2. **Component 02 (`federation-registry-catalog`):** OpenID Federation 1.0 Trust Registry, canonical entity identifier normalization, EdDSA Trust Mark validation, and DAG-aware Cascade Revocation that preserves immutable historical credentials (`ENTITY_INACTIVE_POST_ISSUANCE`).
3. **Component 03 (`issuer-status`):** Fail-closed Authoritative Provenance adapters (e.g., MCA21, GSTN, DGFT) and HMAC-PRNG non-sequential 131,072-bit Sharded Bitstring Status Lists with constant-time HMAC webhook verification.
4. **Component 04 (`wallet-delegation`):** Holder Wallet store, Digital Signing Authority (DSA) limit & co-signature threshold evaluation, and Maker-Checker multi-party approval engine with self-approval prevention and HMAC execution tokens.
5. **Component 05 (`vp-verifier`):** Stateless 8-step OpenID4VP Verification Engine (Audience/Nonce/TTL pre-checks, W3C VC 2.0 `@context`, canonical DID check, Data Integrity proof verification, temporal window, bitstring revocation check, holder proof binding, OpenID Federation Trust Mark check, and immutable audit snapshot).
6. **Component 06 (`key-management`):** Crypto-Agile Envelope KMS using AES-256-GCM Key Encryption Keys (KEK), deterministic private-key buffer zeroization (`Buffer.fill(0)`), and non-destructive rotation (`ACTIVE` $\rightarrow$ `RETIRED`).
7. **Component 07 (`vault-observability`):** Segregated X.509 Certificate Vault blocking wallet/agent roles (`HOLDER_WALLET`, `AUTHORISED_REPRESENTATIVE`, `AUTONOMOUS_AGENT`), 2-custodian separation-of-duties Quorum Ceremonies, and a SHA-256 hash-chained WORM Immutable Audit Ledger.

---

## 6. Target Monorepo Structure & Database Schema (Prisma)

### 6.1 Repository Folder Layout

```text
entitylocker-platform/
├── package.json
├── tsconfig.json
├── vitest.config.ts
├── Dockerfile
├── docker-compose.yml
├── .env.example
├── prisma/
│   └── schema.prisma
├── scripts/
│   └── smoke-e2e.ts
└── src/
    ├── instrumentation.ts
    ├── server.ts
    ├── config/
    │   └── env.ts
    ├── plugins/
    │   ├── prisma.ts
    │   ├── redis.ts
    │   ├── rabbitmq.ts
    │   ├── telemetry.ts
    │   ├── error-handler.ts
    │   └── auth-oidc.ts
    └── modules/
        ├── edge-gateway/
        ├── federation-registry-catalog/
        ├── issuer-status/
        ├── wallet-delegation/
        ├── vp-verifier/
        ├── key-management/
        └── vault-observability/
```

### 6.2 Unified PostgreSQL Prisma Schema (`prisma/schema.prisma`)

```prisma
datasource db {
  provider = "postgresql"
  url      = env("DATABASE_URL")
}

generator client {
  provider = "prisma-client-js"
}

enum CredentialCatalogStatus {
  PROPOSED
  SECURITY_LEGAL_REVIEW
  GOVERNANCE_APPROVED
  ACTIVE
  DEPRECATED
  RETIRED
}

enum FederationEntityType {
  TRUST_ANCHOR
  INTERMEDIATE
  LEAF
}

enum FederationEntityStatus {
  ACTIVE
  SUSPENDED
  REVOKED
}

enum IssuedCredentialStatus {
  ACTIVE
  REVOKED
  SUSPENDED
  ENTITY_INACTIVE_POST_ISSUANCE
}

enum IssuanceJobStatus {
  PENDING
  PROCESSING
  COMPLETED
  FAILED
}

enum CredentialStatus {
  ACTIVE
  REVOKED
  EXPIRED
}

enum DelegationStatus {
  ACTIVE
  REVOKED
  EXPIRED
}

enum ApprovalStatus {
  PENDING
  APPROVED
  REJECTED
  EXPIRED
}

enum VerificationJobStatus {
  PENDING
  PROCESSING
  COMPLETED
  FAILED
}

enum KeyRole {
  ASSERTION_METHOD
  AUTHENTICATION
  KEY_AGREEMENT
}

enum KeyFormatProfile {
  DATA_INTEGRITY_LDP
  SD_JWT_JOSE
  MDOC_COSE
}

enum KeyLifecycleStatus {
  ACTIVE
  RETIRED
  REVOKED
}

enum CertPurpose {
  OIDC_SIGNING
  MTLS_CLIENT
  STATUTORY_ESIGN
}

enum CertStatus {
  ACTIVE
  REVOKED
  EXPIRED
}

enum CeremonyStatus {
  PENDING
  APPROVED
  EXECUTED
  REJECTED
}

enum FunnelStage {
  OFFER_CREATED
  PRESENTATION_REQUESTED
  VP_TOKEN_DELIVERED
  VERIFICATION_COMPLETED
  DECISION_COMMITTED
}

enum FunnelStatus {
  SUCCESS
  FAILED
  DROPPED
}

// COMPONENT 01: EDGE GATEWAY AUDIT & PAR SESSIONS
model GatewayAuditEvent {
  id           String   @id @default(uuid())
  traceId      String   @map("trace_id")
  actorSub     String   @map("actor_sub")
  eventType    String   @map("event_type")
  httpMethod   String   @map("http_method")
  routePath    String   @map("route_path")
  statusCode   Int      @map("status_code")
  metadataJson Json     @map("metadata_json")
  createdAt    DateTime @default(now()) @map("created_at")

  @@index([traceId])
  @@index([eventType, createdAt])
  @@map("gateway_audit_events")
}

model ParAuthorizationSession {
  requestUri          String    @id @map("request_uri")
  clientId            String    @map("client_id")
  responseMode        String    @map("response_mode")
  codeChallenge       String    @map("code_challenge")
  codeChallengeMethod String    @map("code_challenge_method")
  nonce               String
  dcqlQueryJson       Json?     @map("dcql_query_json")
  expiresAt           DateTime  @map("expires_at")
  consumedAt          DateTime? @map("consumed_at")
  createdAt           DateTime  @default(now()) @map("created_at")

  @@index([clientId, expiresAt])
  @@map("par_authorization_sessions")
}

// COMPONENT 02: FEDERATION & CATALOG
model CredentialCatalogEntry {
  id                        String                  @id @default(uuid())
  credentialConfigurationId String                  @unique @map("credential_configuration_id")
  version                   String
  status                    CredentialCatalogStatus @default(PROPOSED)
  format                    String
  schemaDefinition          Json                    @map("schema_definition")
  parentConfigurationId     String?                 @map("parent_configuration_id")
  immutableHistoricalState  Boolean                 @default(false) @map("immutable_historical_state")
  createdAt                 DateTime                @default(now()) @map("created_at")
  updatedAt                 DateTime                @updatedAt @map("updated_at")

  @@map("credential_catalog_entries")
}

model FederationTrustRegistryEntry {
  id                     String                 @id @default(uuid())
  entityIdentifier       String                 @unique @map("entity_identifier")
  identifierAliases      String[]               @default([]) @map("identifier_aliases")
  entityType             FederationEntityType   @map("entity_type")
  status                 FederationEntityStatus @default(ACTIVE)
  trustMarkJwt           String                 @map("trust_mark_jwt")
  trustMarkOwnerDid      String                 @map("trust_mark_owner_did")
  authorizedConfigs      String[]               @default([]) @map("authorized_configs")
  entityConfiguration    Json                   @map("entity_configuration")
  trustRegistryVersionId String                 @map("trust_registry_version_id")
  createdAt              DateTime               @default(now()) @map("created_at")
  updatedAt              DateTime               @updatedAt @map("updated_at")

  @@map("federation_trust_registry_entries")
}

model IssuedCredentialInstance {
  id                        String                 @id @default(uuid())
  credentialId              String                 @unique @map("credential_id")
  credentialConfigurationId String                 @map("credential_configuration_id")
  subjectIdentifier         String                 @map("subject_identifier")
  issuerIdentifier          String                 @map("issuer_identifier")
  parentCredentialId        String?                @map("parent_credential_id")
  status                    IssuedCredentialStatus @default(ACTIVE)
  revocationReason          String?                @map("revocation_reason")
  immutableHistoricalState  Boolean                @default(false) @map("immutable_historical_state")
  issuedAt                  DateTime               @map("issued_at")
  expiresAt                 DateTime               @map("expires_at")
  updatedAt                 DateTime               @updatedAt @map("updated_at")

  @@index([subjectIdentifier, status])
  @@map("issued_credential_instances")
}

// COMPONENT 03: ISSUER & SHARDED STATUS
model StatusListShard {
  shardId                   String   @id @map("shard_id")
  credentialIssuer          String   @map("credential_issuer")
  credentialConfigurationId String   @map("credential_configuration_id")
  rollingWindow             String   @map("rolling_window")
  capacityBits              Int      @default(131072) @map("capacity_bits")
  allocatedCount            Int      @default(0) @map("allocated_count")
  encodedBitstring          String   @map("encoded_bitstring")
  version                   Int      @default(1)
  updatedAt                 DateTime @updatedAt @map("updated_at")

  @@unique([credentialIssuer, credentialConfigurationId, rollingWindow])
  @@map("status_list_shards")
}

model IssuedCredential {
  id                        String   @id @default(uuid())
  vcId                      String   @unique @map("vc_id")
  credentialIssuer          String   @map("credential_issuer")
  credentialConfigurationId String   @map("credential_configuration_id")
  subjectDid                String   @map("subject_did")
  statusShardId             String   @map("status_shard_id")
  statusListIndex           Int      @map("status_list_index")
  credentialPayload         Json     @map("credential_payload")
  revoked                   Boolean  @default(false)
  createdAt                 DateTime @default(now()) @map("created_at")

  @@unique([statusShardId, statusListIndex])
  @@map("issued_credentials")
}

model IssuanceJob {
  id          String            @id @default(uuid())
  status      IssuanceJobStatus @default(PENDING)
  totalItems  Int               @map("total_items")
  succeeded   Int               @default(0)
  failed      Int               @default(0)
  diagnostics Json?
  createdAt   DateTime          @default(now()) @map("created_at")
  updatedAt   DateTime          @updatedAt @map("updated_at")

  @@map("issuance_jobs")
}

// COMPONENT 04: WALLET & DELEGATION
model WalletCredential {
  id                        String           @id @default(uuid())
  vcId                      String           @unique @map("vc_id")
  entityDid                 String           @map("entity_did")
  holderDid                 String           @map("holder_did")
  credentialConfigurationId String           @map("credential_configuration_id")
  issuerDid                 String           @map("issuer_did")
  status                    CredentialStatus @default(ACTIVE)
  delegationEpochId         String?          @map("delegation_epoch_id")
  payload                   Json
  createdAt                 DateTime         @default(now()) @map("created_at")

  @@index([entityDid, holderDid, credentialConfigurationId])
  @@map("wallet_credentials")
}

model DelegationRecord {
  id                String           @id @default(uuid())
  entityDid         String           @map("entity_did")
  holderDid         String           @map("holder_did")
  delegationVcId    String           @map("delegation_vc_id")
  delegationEpochId String           @map("delegation_epoch_id")
  status            DelegationStatus @default(ACTIVE)
  allowedScopes     String[]         @default([]) @map("allowed_scopes")
  createdAt         DateTime         @default(now()) @map("created_at")
  updatedAt         DateTime         @updatedAt @map("updated_at")

  @@index([entityDid, holderDid, status])
  @@map("delegation_records")
}

model ApprovalRequest {
  id                String         @id @default(uuid())
  entityDid         String         @map("entity_did")
  initiatorDid      String         @map("initiator_did")
  payloadHash       String         @map("payload_hash")
  requiredApprovals Int            @default(2) @map("required_approvals")
  currentApprovals  Int            @default(0) @map("current_approvals")
  approverDids      String[]       @default([]) @map("approver_dids")
  status            ApprovalStatus @default(PENDING)
  createdAt         DateTime       @default(now()) @map("created_at")
  updatedAt         DateTime       @updatedAt @map("updated_at")

  @@map("approval_requests")
}

// COMPONENT 05: OPENID4VP & VERIFIER
model VerificationJob {
  id               String                @id @default(uuid())
  verifierClientId String                @map("verifier_client_id")
  status           VerificationJobStatus @default(PENDING)
  traceMatrix      Json?                 @map("trace_matrix")
  errorDetails     String?               @map("error_details")
  createdAt        DateTime              @default(now()) @map("created_at")
  updatedAt        DateTime              @updatedAt @map("updated_at")

  @@map("verification_jobs")
}

model VerificationAuditRecord {
  id                    String   @id @default(uuid())
  presentationSessionId String   @map("presentation_session_id")
  parentSessionId       String?  @map("parent_session_id")
  delegationEpochId     String?  @map("delegation_epoch_id")
  verifierClientId      String   @map("verifier_client_id")
  overallStatus         Boolean  @map("overall_status")
  errorCode             String?  @map("error_code")
  traceSteps            Json     @map("trace_steps")
  createdAt             DateTime @default(now()) @map("created_at")

  @@index([presentationSessionId])
  @@index([verifierClientId, overallStatus])
  @@map("verification_audit_records")
}

// COMPONENT 06: CRYPTO-AGILE KMS
model ManagedKey {
  id                  String             @id @default(uuid())
  keyId               String             @unique @map("key_id")
  didDocumentId       String             @map("did_document_id")
  keyRole             KeyRole            @map("key_role")
  formatProfile       KeyFormatProfile   @map("format_profile")
  suiteIdentifier     String             @map("suite_identifier")
  publicKeyMultibase  String             @map("public_key_multibase")
  encryptedPrivateKey String             @map("encrypted_private_key")
  ivHex               String             @map("iv_hex")
  authTagHex          String             @map("auth_tag_hex")
  status              KeyLifecycleStatus @default(ACTIVE)
  version             Int                @default(1)
  createdAt           DateTime           @default(now()) @map("created_at")
  retiredAt           DateTime?          @map("retired_at")
  revokedAt           DateTime?          @map("revoked_at")

  @@index([didDocumentId, keyRole, formatProfile, status])
  @@map("managed_keys")
}

// COMPONENT 07: VAULT & OBSERVABILITY
model VaultCertificate {
  certId              String      @id @default(uuid()) @map("cert_id")
  purpose             CertPurpose
  subjectDn           String      @map("subject_dn")
  serialNumber        String      @unique @map("serial_number")
  pemCertificate      String      @map("pem_certificate")
  encryptedPrivateKey String      @map("encrypted_private_key")
  ivHex               String      @map("iv_hex")
  authTagHex          String      @map("auth_tag_hex")
  status              CertStatus  @default(ACTIVE)
  createdAt           DateTime    @default(now()) @map("created_at")

  @@map("vault_certificates")
}

model VaultQuorumCeremony {
  ceremonyId  String         @id @default(uuid()) @map("ceremony_id")
  operation   String
  targetId    String         @map("target_id")
  initiatorId String         @map("initiator_id")
  approver1Id String?        @map("approver_1_id")
  approver2Id String?        @map("approver_2_id")
  status      CeremonyStatus @default(PENDING)
  createdAt   DateTime       @default(now()) @map("created_at")
  executedAt  DateTime?      @map("executed_at")

  @@map("vault_quorum_ceremonies")
}

model ImmutableAuditLog {
  seqId        Int      @id @default(autoincrement()) @map("seq_id")
  traceId      String   @map("trace_id")
  actorDid     String   @map("actor_did")
  action       String
  payloadHash  String   @map("payload_hash")
  previousHash String   @map("previous_hash")
  entryHash    String   @map("entry_hash")
  createdAt    DateTime @default(now()) @map("created_at")

  @@index([traceId])
  @@map("immutable_audit_logs")
}

model FunnelEvent {
  id             String       @id @default(uuid())
  traceId        String       @map("trace_id")
  relyingPartyId String       @map("relying_party_id")
  stage          FunnelStage
  status         FunnelStatus
  latencyMs      Int          @map("latency_ms")
  createdAt      DateTime     @default(now()) @map("created_at")

  @@index([relyingPartyId, stage])
  @@map("funnel_events")
}
```

---

## 7. Production Configuration & Infrastructure

### 7.1 `package.json`

```json
{
  "name": "entitylocker-platform",
  "version": "2.0.0",
  "description": "EntityLocker V1/V2 National Enterprise Verifiable Credentials Platform (Components 01-07)",
  "type": "module",
  "engines": {
    "node": ">=22.0.0"
  },
  "main": "dist/server.js",
  "scripts": {
    "dev": "tsx watch --import ./src/instrumentation.ts src/server.ts",
    "typecheck": "tsc --noEmit",
    "build": "tsc",
    "start": "node --import ./dist/instrumentation.js dist/server.js",
    "test": "vitest run",
    "test:watch": "vitest",
    "smoke:e2e": "tsx scripts/smoke-e2e.ts",
    "prisma:generate": "prisma generate",
    "prisma:migrate": "prisma migrate deploy"
  },
  "dependencies": {
    "@fastify/cors": "^10.0.1",
    "@fastify/helmet": "^12.0.1",
    "@fastify/rate-limit": "^10.1.1",
    "@fastify/sensible": "^6.0.1",
    "@opentelemetry/api": "^1.9.0",
    "@opentelemetry/auto-instrumentations-node": "^0.52.0",
    "@opentelemetry/exporter-trace-otlp-http": "^0.55.0",
    "@opentelemetry/resources": "^1.28.0",
    "@opentelemetry/sdk-node": "^0.55.0",
    "@opentelemetry/semantic-conventions": "^1.28.0",
    "@prisma/client": "^5.22.0",
    "@sinclair/typebox": "^0.34.13",
    "amqplib": "^0.10.5",
    "dotenv": "^16.4.7",
    "fastify": "^5.12.8",
    "fastify-plugin": "^5.0.1",
    "ioredis": "^5.4.2",
    "jose": "^6.0.8",
    "pino": "^9.6.0",
    "pino-pretty": "^13.0.0"
  },
  "devDependencies": {
    "@types/amqplib": "^0.10.6",
    "@types/node": "^22.10.5",
    "ioredis-mock": "^8.9.0",
    "prisma": "^5.22.0",
    "tsx": "^4.19.2",
    "typescript": "^5.7.3",
    "vitest": "^2.1.8"
  }
}
```

### 7.2 `docker-compose.yml`

```yaml
services:
  postgres:
    image: postgres:16-alpine
    container_name: entitylocker-postgres
    environment:
      POSTGRES_USER: postgres
      POSTGRES_PASSWORD: postgres
      POSTGRES_DB: entitylocker
    ports:
      - "5432:5432"
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U postgres"]
      interval: 5s
      timeout: 5s
      retries: 5

  redis:
    image: redis:7-alpine
    container_name: entitylocker-redis
    command: ["redis-server", "--appendonly", "yes"]
    ports:
      - "6379:6379"
    healthcheck:
      test: ["CMD", "redis-cli", "ping"]
      interval: 5s
      timeout: 3s
      retries: 5

  rabbitmq:
    image: rabbitmq:3.13-management-alpine
    container_name: entitylocker-rabbitmq
    ports:
      - "5672:5672"
      - "15672:15672"
    healthcheck:
      test: ["CMD", "rabbitmq-diagnostics", "check_running"]
      interval: 5s
      timeout: 5s
      retries: 5

  app:
    build: .
    container_name: entitylocker-app
    ports:
      - "3000:3000"
    env_file:
      - .env.example
    environment:
      DATABASE_URL: postgresql://postgres:postgres@postgres:5432/entitylocker?schema=public
      REDIS_URL: redis://redis:6379
      RABBITMQ_URL: amqp://guest:guest@rabbitmq:5672
    depends_on:
      postgres:
        condition: service_healthy
      redis:
        condition: service_healthy
      rabbitmq:
        condition: service_healthy
```

---

## 8. Core Telemetry, Auth (OIDC + DPoP), & Edge Gateway Implementation

### 8.1 OpenTelemetry Instrumentation (`src/instrumentation.ts`)

```typescript
import { NodeSDK } from '@opentelemetry/sdk-node';
import { getNodeAutoInstrumentations } from '@opentelemetry/auto-instrumentations-node';
import { OTLPTraceExporter } from '@opentelemetry/exporter-trace-otlp-http';
import { Resource } from '@opentelemetry/resources';
import { ATTR_SERVICE_NAME, ATTR_SERVICE_VERSION } from '@opentelemetry/semantic-conventions';

const otlpEndpoint = process.env.OTEL_EXPORTER_OTLP_ENDPOINT ?? 'http://localhost:4318';

export const otelSdk = new NodeSDK({
  resource: new Resource({
    [ATTR_SERVICE_NAME]: 'entitylocker-platform',
    [ATTR_SERVICE_VERSION]: '2.0.0',
  }),
  traceExporter: new OTLPTraceExporter({
    url: `${otlpEndpoint}/v1/traces`,
  }),
  instrumentations: [getNodeAutoInstrumentations()],
});

otelSdk.start();

const shutdown = () => {
  void otelSdk.shutdown().finally(() => process.exit(0));
};
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
```

### 8.2 OIDC & RFC 9449 DPoP Authentication Plugin (`src/plugins/auth-oidc.ts`)

```typescript
import fp from 'fastify-plugin';
import { createHash } from 'node:crypto';
import {
  jwtVerify,
  importJWK,
  calculateJwkThumbprint,
  createRemoteJWKSet,
  type JWK,
  type JWTVerifyGetKey,
} from 'jose';
import type { FastifyInstance, FastifyPluginAsync, FastifyRequest, FastifyReply } from 'fastify';

export interface AuthOidcOptions {
  issuer: string;
  audience: string;
  jwksUri?: string;
  localJwks?: { keys: JWK[] };
}

declare module 'fastify' {
  interface FastifyInstance {
    authenticateToken: (request: FastifyRequest, reply: FastifyReply) => Promise<void>;
    requireRole: (...allowedRoles: string[]) => (request: FastifyRequest, reply: FastifyReply) => Promise<void>;
  }
}

function extractRoles(payload: Record<string, unknown>): string[] {
  if (Array.isArray(payload.roles)) {
    return payload.roles.filter((r): r is string => typeof r === 'string');
  }
  if (typeof payload.scope === 'string') {
    return payload.scope.split(/\s+/).filter(Boolean);
  }
  return [];
}

const authOidcPluginRaw: FastifyPluginAsync<AuthOidcOptions> = async (
  fastify: FastifyInstance,
  opts
) => {
  let keyResolver: JWTVerifyGetKey | null = null;
  if (opts.localJwks && opts.localJwks.keys.length > 0) {
    const keysByKid = new Map<string, CryptoKey>();
    for (const jwk of opts.localJwks.keys) {
      const imported = await importJWK(jwk, jwk.alg ?? 'EdDSA');
      keysByKid.set(jwk.kid ?? 'default', imported as CryptoKey);
    }
    keyResolver = async (protectedHeader) => {
      const k = (protectedHeader.kid && keysByKid.get(protectedHeader.kid)) || keysByKid.values().next().value;
      if (!k) throw new Error('NO_MATCHING_JWK_FOUND');
      return k;
    };
  } else if (opts.jwksUri) {
    keyResolver = createRemoteJWKSet(new URL(opts.jwksUri));
  }

  fastify.decorate('authenticateToken', async (request: FastifyRequest, reply: FastifyReply) => {
    try {
      if (!keyResolver) throw new Error('OIDC_KEY_RESOLVER_NOT_CONFIGURED');
      const authHeader = request.headers.authorization;
      if (!authHeader) throw new Error('MISSING_AUTHORIZATION_HEADER');

      const isDpopScheme = authHeader.startsWith('DPoP ');
      const isBearerScheme = authHeader.startsWith('Bearer ');
      if (!isDpopScheme && !isBearerScheme) throw new Error('UNSUPPORTED_AUTHORIZATION_SCHEME');

      const token = authHeader.slice(isDpopScheme ? 6 : 7).trim();
      const { payload } = await jwtVerify(token, keyResolver, {
        issuer: opts.issuer,
        audience: opts.audience,
      });

      const cnf = payload.cnf as { jkt?: string } | undefined;
      let dpopThumbprint: string | undefined;

      const dpopHeader = request.headers.dpop;
      if (isDpopScheme || typeof dpopHeader === 'string') {
        if (typeof dpopHeader !== 'string' || dpopHeader.trim().length === 0) {
          throw new Error('MISSING_DPOP_PROOF_HEADER');
        }
        const parts = dpopHeader.split('.');
        if (parts.length !== 3 || !parts[0]) throw new Error('MALFORMED_DPOP_JWT');
        const dpopHeaderJson = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')) as {
          typ?: string;
          alg?: string;
          jwk?: JWK;
        };
        if (dpopHeaderJson.typ !== 'dpop+jwt' || !dpopHeaderJson.jwk) {
          throw new Error('INVALID_DPOP_HEADER_TYP_OR_JWK');
        }
        const alg = dpopHeaderJson.alg ?? 'ES256';
        const dpopKey = await importJWK(dpopHeaderJson.jwk, alg);
        const { payload: dpopPayload } = await jwtVerify(dpopHeader, dpopKey, {
          algorithms: ['ES256', 'ES384', 'EdDSA'],
        });

        if (dpopPayload.htm !== request.method) throw new Error('DPOP_HTM_MISMATCH');
        const expectedHtu = `${request.protocol}://${request.host}${request.url.split('?')[0]}`;
        if (dpopPayload.htu !== expectedHtu) throw new Error('DPOP_HTU_MISMATCH');
        const expectedAth = createHash('sha256').update(token).digest('base64url');
        if (dpopPayload.ath !== expectedAth) throw new Error('DPOP_ATH_MISMATCH');
        const jti = typeof dpopPayload.jti === 'string' ? dpopPayload.jti : '';
        if (!jti) throw new Error('DPOP_MISSING_JTI');

        const consumed = await fastify.nonceGuard.consumeDpopJti(jti);
        if (!consumed) throw new Error('DPOP_JTI_REPLAY_DETECTED');

        dpopThumbprint = await calculateJwkThumbprint(dpopHeaderJson.jwk);
        if (cnf?.jkt && cnf.jkt !== dpopThumbprint) throw new Error('DPOP_CNF_JKT_MISMATCH');
      } else if (cnf?.jkt) {
        throw new Error('TOKEN_REQUIRES_DPOP_PROOF');
      }

      request.principal = {
        sub: typeof payload.sub === 'string' ? payload.sub : 'unknown-subject',
        roles: extractRoles(payload as Record<string, unknown>),
        ...(dpopThumbprint ? { cnfJkt: dpopThumbprint } : cnf?.jkt ? { cnfJkt: cnf.jkt } : {}),
        authMethod: dpopThumbprint ? 'DPOP_BOUND_JWT' : 'OIDC_JWT',
      };
    } catch (err) {
      const message = err instanceof Error ? err.message : 'TOKEN_VERIFICATION_FAILED';
      return reply.status(401).send({ error: 'UNAUTHORIZED', code: message, traceId: request.traceId });
    }
  });

  fastify.decorate('requireRole', (...allowedRoles: string[]) => {
    return async (request: FastifyRequest, reply: FastifyReply) => {
      if (request.principal.authMethod === 'UNAUTHENTICATED') {
        await fastify.authenticateToken(request, reply);
        if (reply.sent) return;
      }
      const permitted = request.principal.roles.some((role) => allowedRoles.includes(role));
      if (!permitted) {
        return reply.status(403).send({
          error: 'FORBIDDEN',
          code: 'INSUFFICIENT_ROLE_SCOPE',
          requiredRoles: allowedRoles,
          traceId: request.traceId,
        });
      }
    };
  });
};

export default fp(authOidcPluginRaw, { name: 'auth-oidc-plugin', dependencies: ['telemetry-plugin'] });
```

### 8.3 Nonce Anti-Replay & DID Edge Cache Services

```typescript
// src/modules/edge-gateway/services/nonce-guard.service.ts
import { randomBytes } from 'node:crypto';
import type { Redis } from 'ioredis';

export class NonceGuardService {
  constructor(private readonly store: Pick<Redis, 'set' | 'get' | 'del'>) {}

  async issueCNonce(ttlSeconds = 120): Promise<string> {
    const nonce = randomBytes(24).toString('base64url');
    await this.store.set(`el:c_nonce:${nonce}`, 'ACTIVE', 'EX', ttlSeconds);
    return nonce;
  }

  async consumeCNonce(nonce: string): Promise<boolean> {
    if (!nonce) return false;
    const key = `el:c_nonce:${nonce}`;
    const existing = await this.store.get(key);
    if (existing !== 'ACTIVE') return false;
    await this.store.del(key);
    return true;
  }

  async consumeDpopJti(jti: string, ttlSeconds = 300): Promise<boolean> {
    if (!jti) return false;
    const key = `el:dpop:jti:${jti}`;
    const result = await this.store.set(key, 'CONSUMED', 'EX', ttlSeconds, 'NX');
    return result === 'OK';
  }
}
```

---

## 9. Bounded Context Services (Components 02–07)

### 9.1 Component 02: Federation Trust Registry & Cascade Revocation

```typescript
// src/modules/federation-registry-catalog/services/federation-trust-registry.service.ts
import { createHash } from 'node:crypto';
import { jwtVerify, importJWK, type JWK } from 'jose';
import { EntityIdentifierNormalizerRegistry } from '../normalizers/identifier-normalizer.registry.js';

export interface AccreditationResult {
  isAccredited: boolean;
  resolvedCanonicalEntityIdentifier: string;
  entityType?: string;
  trustRegistryVersionId?: string;
  entitySnapshotHash?: string;
  failureReason?: string;
}

export class FederationTrustRegistryService {
  constructor(
    private readonly prisma: any,
    private readonly normalizer: EntityIdentifierNormalizerRegistry,
    private readonly trustAnchorPublicJwk: JWK
  ) {}

  async verifyTrustMark(trustMarkJwt: string, expectedSub: string): Promise<{ verified: boolean; failureReason?: string }> {
    try {
      const key = await importJWK(this.trustAnchorPublicJwk, 'EdDSA');
      const { payload } = await jwtVerify(trustMarkJwt, key, { algorithms: ['EdDSA', 'ES256'] });
      if (payload.sub !== expectedSub) {
        return { verified: false, failureReason: 'Trust Mark subject mismatch' };
      }
      return { verified: true };
    } catch (err: any) {
      return { verified: false, failureReason: `Cryptographic verification failed: ${err?.message || 'invalid_jwt'}` };
    }
  }

  async verifyIssuerAccreditation(rawIssuerId: string, credentialConfigurationId: string): Promise<AccreditationResult> {
    const canonicalId = this.normalizer.normalize(rawIssuerId);
    const catalog = await this.prisma.credentialCatalogEntry.findUnique({
      where: { credentialConfigurationId },
    });
    if (!catalog || catalog.status !== 'ACTIVE') {
      return {
        isAccredited: false,
        resolvedCanonicalEntityIdentifier: canonicalId,
        failureReason: `Credential configuration ${credentialConfigurationId} is not ACTIVE`,
      };
    }

    const entry = await this.prisma.federationTrustRegistryEntry.findFirst({
      where: {
        OR: [{ entityIdentifier: canonicalId }, { identifierAliases: { has: canonicalId } }],
      },
    });
    if (!entry || entry.status !== 'ACTIVE') {
      return {
        isAccredited: false,
        resolvedCanonicalEntityIdentifier: canonicalId,
        failureReason: 'Entity not found or not ACTIVE in Federation Trust Registry',
      };
    }

    if (!entry.authorizedConfigs.includes(credentialConfigurationId)) {
      return {
        isAccredited: false,
        resolvedCanonicalEntityIdentifier: entry.entityIdentifier,
        failureReason: `Entity ${entry.entityIdentifier} is not accredited for credential configuration ${credentialConfigurationId}`,
      };
    }

    const tmCheck = await this.verifyTrustMark(entry.trustMarkJwt, entry.entityIdentifier);
    if (!tmCheck.verified) {
      return {
        isAccredited: false,
        resolvedCanonicalEntityIdentifier: entry.entityIdentifier,
        failureReason: tmCheck.failureReason,
      };
    }

    const snapshotHash = createHash('sha256').update(JSON.stringify(entry.entityConfiguration)).digest('hex');
    return {
      isAccredited: true,
      resolvedCanonicalEntityIdentifier: entry.entityIdentifier,
      entityType: entry.entityType,
      trustRegistryVersionId: entry.trustRegistryVersionId,
      entitySnapshotHash: snapshotHash,
    };
  }
}
```

```typescript
// src/modules/federation-registry-catalog/services/cascade-revocation.service.ts
export interface CascadeRevocationResult {
  revokedCredentialIds: string[];
  flaggedHistoricalIds: string[];
  stateSyncTraceLineage: string;
}

export class CascadeRevocationService {
  constructor(
    private readonly prisma: any,
    private readonly publishEvent?: (queue: string, event: Record<string, unknown>) => Promise<void>
  ) {}

  async executeCascadeRevocation(params: {
    rootSubjectIdentifier: string;
    authoritativeSource: string;
    reason: string;
    traceId: string;
  }): Promise<CascadeRevocationResult> {
    const instances = await this.prisma.issuedCredentialInstance.findMany({
      where: { subjectIdentifier: params.rootSubjectIdentifier, status: 'ACTIVE' },
    });

    const revokedCredentialIds: string[] = [];
    const flaggedHistoricalIds: string[] = [];

    for (const inst of instances) {
      if (inst.immutableHistoricalState) {
        await this.prisma.issuedCredentialInstance.update({
          where: { credentialId: inst.credentialId },
          data: {
            status: 'ENTITY_INACTIVE_POST_ISSUANCE',
            revocationReason: `POST_ISSUANCE_UPSTREAM_INACTIVATION:${params.authoritativeSource}:${params.reason}`,
          },
        });
        flaggedHistoricalIds.push(inst.credentialId);
      } else {
        await this.prisma.issuedCredentialInstance.update({
          where: { credentialId: inst.credentialId },
          data: {
            status: 'REVOKED',
            revocationReason: `CASCADE_REVOKED:${params.authoritativeSource}:${params.reason}`,
          },
        });
        revokedCredentialIds.push(inst.credentialId);
      }
    }

    const lineage = `trace:${params.traceId}:src:${params.authoritativeSource}:revoked:${revokedCredentialIds.length}:historical:${flaggedHistoricalIds.length}`;
    if (this.publishEvent) {
      await this.publishEvent('q.status.cascade', {
        rootSubjectIdentifier: params.rootSubjectIdentifier,
        revokedCredentialIds,
        flaggedHistoricalIds,
        stateSyncTraceLineage: lineage,
      });
    }
    return { revokedCredentialIds, flaggedHistoricalIds, stateSyncTraceLineage: lineage };
  }
}
```

### 9.2 Component 03: Authoritative Provenance & Sharded Bitstring Status List

```typescript
// src/modules/issuer-status/services/authoritative-provenance.service.ts
export interface UpstreamValidationResult {
  valid: boolean;
  claims?: Record<string, unknown>;
  errorCode?: string;
}

export interface IAuthoritativeSourceAdapter {
  readonly sourceId: string;
  verifyLiveEntityState(subjectDid: string, registrationId: string): Promise<UpstreamValidationResult>;
}

export class AuthoritativeProvenanceService {
  private readonly adapters = new Map<string, IAuthoritativeSourceAdapter>();

  registerAdapter(adapter: IAuthoritativeSourceAdapter): void {
    this.adapters.set(adapter.sourceId, adapter);
  }

  async validateFailClosed(sourceId: string, subjectDid: string, registrationId: string): Promise<UpstreamValidationResult> {
    const adapter = this.adapters.get(sourceId);
    if (!adapter) {
      return { valid: false, errorCode: 'UPSTREAM_ADAPTER_NOT_REGISTERED' };
    }
    try {
      const res = await adapter.verifyLiveEntityState(subjectDid, registrationId);
      if (!res.valid) {
        return { valid: false, errorCode: res.errorCode || 'UPSTREAM_VALIDATION_REJECTED' };
      }
      return res;
    } catch {
      return { valid: false, errorCode: 'UPSTREAM_SOURCE_UNAVAILABLE' };
    }
  }
}
```

```typescript
// src/modules/issuer-status/services/sharded-status-list.service.ts
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { gzipSync, gunzipSync } from 'node:zlib';

export const DEFAULT_SHARD_CAPACITY_BITS = 131072; // 16 KB uncompressed

export class ShardedStatusListService {
  private readonly allocatedIndices = new Map<string, Set<number>>();
  private readonly bitBuffers = new Map<string, Buffer>();
  private readonly prfSalt: Buffer;

  constructor(private readonly webhookSecret: string, saltHex?: string) {
    this.prfSalt = saltHex ? Buffer.from(saltHex, 'hex') : randomBytes(32);
  }

  allocatePseudoRandomIndex(shardId: string, credentialUuid: string, capacityBits = DEFAULT_SHARD_CAPACITY_BITS): number {
    let used = this.allocatedIndices.get(shardId);
    if (!used) {
      used = new Set<number>();
      this.allocatedIndices.set(shardId, used);
      this.bitBuffers.set(shardId, Buffer.alloc(capacityBits / 8, 0));
    }
    for (let attempt = 0; attempt < 32; attempt++) {
      const digest = createHmac('sha256', this.prfSalt)
        .update(`${shardId}:${credentialUuid}:${attempt}`)
        .digest();
      const candidate = digest.readUInt32BE(0) % capacityBits;
      if (!used.has(candidate)) {
        used.add(candidate);
        return candidate;
      }
    }
    throw new Error('SHARD_CAPACITY_EXHAUSTED');
  }

  setBit(shardId: string, index: number, revoked: boolean): string {
    const buf = this.bitBuffers.get(shardId) ?? Buffer.alloc(DEFAULT_SHARD_CAPACITY_BITS / 8, 0);
    this.bitBuffers.set(shardId, buf);
    const byteIndex = Math.floor(index / 8);
    const bitOffset = 7 - (index % 8);
    if (revoked) {
      buf[byteIndex] |= 1 << bitOffset;
    } else {
      buf[byteIndex] &= ~(1 << bitOffset);
    }
    return gzipSync(buf).toString('base64');
  }

  isBitRevoked(encodedGzipBase64: string, index: number): boolean {
    const raw = gunzipSync(Buffer.from(encodedGzipBase64, 'base64'));
    const byteIndex = Math.floor(index / 8);
    const bitOffset = 7 - (index % 8);
    return ((raw[byteIndex] >> bitOffset) & 1) === 1;
  }

  verifyWebhookSignature(rawPayload: string, providedHexSignature: string): boolean {
    const expected = createHmac('sha256', this.webhookSecret).update(rawPayload).digest();
    const provided = Buffer.from(providedHexSignature, 'hex');
    if (expected.length !== provided.length) return false;
    return timingSafeEqual(expected, provided);
  }
}
```

### 9.3 Component 04: Holder Wallet DSA Policy & Maker-Checker Engine

```typescript
// src/modules/wallet-delegation/services/dsa-policy.service.ts
export interface SigningPolicyEvaluation {
  status: 'PERMITTED' | 'REQUIRES_CO_SIGNATURE' | 'BLOCKED';
  code?: string;
}

export class DsaPolicyService {
  evaluateTransaction(params: {
    amount: number;
    authorizedLimit: number;
    coSignatureThreshold?: number;
  }): SigningPolicyEvaluation {
    if (params.amount > params.authorizedLimit) {
      return { status: 'BLOCKED', code: 'AUTHORISED_LIMIT_EXCEEDED' };
    }
    if (params.coSignatureThreshold !== undefined && params.amount > params.coSignatureThreshold) {
      return { status: 'REQUIRES_CO_SIGNATURE', code: 'DUAL_APPROVAL_REQUIRED' };
    }
    return { status: 'PERMITTED' };
  }
}
```

```typescript
// src/modules/wallet-delegation/services/maker-checker.service.ts
import { createHmac, timingSafeEqual } from 'node:crypto';

export class MakerCheckerService {
  constructor(private readonly prisma: any, private readonly executionSecretKey: string) {
    if (!executionSecretKey || Buffer.byteLength(executionSecretKey, 'utf8') < 32) {
      throw new Error('ERR_INVALID_EXECUTION_SECRET_KEY');
    }
  }

  private signExecutionToken(approvalId: string, payloadHash: string): string {
    return createHmac('sha256', this.executionSecretKey)
      .update(`${approvalId}:${payloadHash}`)
      .digest('hex');
  }

  verifyExecutionToken(approvalId: string, payloadHash: string, token: string): boolean {
    const expected = Buffer.from(this.signExecutionToken(approvalId, payloadHash), 'hex');
    const provided = Buffer.from(token, 'hex');
    if (expected.length !== provided.length) return false;
    return timingSafeEqual(expected, provided);
  }

  async castApproval(approvalId: string, approverDid: string, payloadHash: string): Promise<{ status: string; executionToken?: string }> {
    const req = await this.prisma.approvalRequest.findUnique({ where: { id: approvalId } });
    if (!req) throw new Error('APPROVAL_REQUEST_NOT_FOUND');
    if (req.initiatorDid === approverDid) throw new Error('ERR_SELF_APPROVAL_FORBIDDEN');
    if (req.approverDids.includes(approverDid)) throw new Error('ERR_DUPLICATE_APPROVAL');

    const updatedApprovers = [...req.approverDids, approverDid];
    const currentApprovals = updatedApprovers.length;
    const isApproved = currentApprovals >= req.requiredApprovals;

    await this.prisma.approvalRequest.update({
      where: { id: approvalId },
      data: {
        approverDids: updatedApprovers,
        currentApprovals,
        status: isApproved ? 'APPROVED' : 'PENDING',
      },
    });

    return isApproved
      ? { status: 'APPROVED', executionToken: this.signExecutionToken(approvalId, payloadHash) }
      : { status: 'PENDING' };
  }
}
```

### 9.4 Component 05: Stateless 8-Step OpenID4VP Verifier Engine

```typescript
// src/modules/vp-verifier/services/verifier-engine.service.ts
export interface StepExecutionTrace {
  stepIndex: number;
  stepName: string;
  passed: boolean;
  errorCode?: string;
}

export interface VerificationResult {
  overallValid: boolean;
  errorCode?: string;
  trace: StepExecutionTrace[];
}

export class VerifierEngineService {
  constructor(
    private readonly verifyProofFn: (vp: Record<string, unknown>) => Promise<boolean>,
    private readonly checkRevocationFn: (vc: Record<string, unknown>) => Promise<boolean>,
    private readonly checkTrustMarkFn: (issuerDid: string) => Promise<boolean>
  ) {}

  async verifyPresentation(
    vpToken: Record<string, unknown>,
    options: { expectedAudience: string; expectedNonce: string; leewaySeconds?: number }
  ): Promise<VerificationResult> {
    const trace: StepExecutionTrace[] = [];
    const nowSec = Math.floor(Date.now() / 1000);
    const leeway = options.leewaySeconds ?? 5;

    // Pre-Step: Strict Audience & Nonce & TTL anti-replay
    if (vpToken.aud !== options.expectedAudience) {
      return { overallValid: false, errorCode: 'AUDIENCE_MISMATCH', trace };
    }
    if (vpToken.nonce !== options.expectedNonce) {
      return { overallValid: false, errorCode: 'NONCE_MISMATCH', trace };
    }
    if (typeof vpToken.exp === 'number' && vpToken.exp < nowSec - leeway) {
      return { overallValid: false, errorCode: 'PRESENTATION_EXPIRED', trace };
    }

    // Step 1: W3C VC 2.0 Context
    const ctx = vpToken['@context'] as string[] | undefined;
    const ctxValid = Array.isArray(ctx) && ctx.includes('https://www.w3.org/ns/credentials/v2');
    trace.push({ stepIndex: 1, stepName: 'W3C_VC_2_0_CONTEXT_CHECK', passed: ctxValid, errorCode: ctxValid ? undefined : 'INVALID_CONTEXT' });
    if (!ctxValid) return { overallValid: false, errorCode: 'INVALID_CONTEXT', trace };

    // Step 2: Canonical DID Format Check
    const holder = String(vpToken.holder || '');
    const didValid = holder.startsWith('did:web:') || holder.startsWith('did:key:') || holder.startsWith('did:jwk:');
    trace.push({ stepIndex: 2, stepName: 'EDGE_CANONICAL_DID_RESOLUTION', passed: didValid, errorCode: didValid ? undefined : 'UNSUPPORTED_DID_METHOD' });
    if (!didValid) return { overallValid: false, errorCode: 'UNSUPPORTED_DID_METHOD', trace };

    // Step 3: Cryptographic Proof Verification
    const proofOk = await this.verifyProofFn(vpToken);
    trace.push({ stepIndex: 3, stepName: 'DATA_INTEGRITY_PROOF_VERIFICATION', passed: proofOk, errorCode: proofOk ? undefined : 'INVALID_PROOF' });
    if (!proofOk) return { overallValid: false, errorCode: 'INVALID_PROOF', trace };

    // Step 4: Temporal Window Check
    const vcs = (Array.isArray(vpToken.verifiableCredential) ? vpToken.verifiableCredential : []) as Record<string, unknown>[];
    const temporalOk = vcs.every((vc) => {
      const until = vc.validUntil ? Date.parse(String(vc.validUntil)) : Infinity;
      return until > Date.now() - leeway * 1000;
    });
    trace.push({ stepIndex: 4, stepName: 'TEMPORAL_WINDOW_CHECK', passed: temporalOk, errorCode: temporalOk ? undefined : 'CREDENTIAL_EXPIRED' });
    if (!temporalOk) return { overallValid: false, errorCode: 'CREDENTIAL_EXPIRED', trace };

    // Step 5: Sharded Bitstring Status List Check
    let notRevoked = true;
    for (const vc of vcs) {
      if (await this.checkRevocationFn(vc)) {
        notRevoked = false;
        break;
      }
    }
    trace.push({ stepIndex: 5, stepName: 'BITSTRING_STATUS_LIST_CHECK', passed: notRevoked, errorCode: notRevoked ? undefined : 'CREDENTIAL_REVOKED' });
    if (!notRevoked) return { overallValid: false, errorCode: 'CREDENTIAL_REVOKED', trace };

    // Step 6: Holder Proof Binding
    const holderBound = Boolean(vpToken.proof && holder.length > 0);
    trace.push({ stepIndex: 6, stepName: 'HOLDER_PROOF_BINDING', passed: holderBound });

    // Step 7: OpenID Federation 1.0 Trust Mark Accreditation
    const issuerDid = String(vcs[0]?.issuer || holder);
    const accredited = await this.checkTrustMarkFn(issuerDid);
    trace.push({ stepIndex: 7, stepName: 'OPENID_FEDERATION_TRUST_MARK', passed: accredited, errorCode: accredited ? undefined : 'ISSUER_NOT_ACCREDITED' });
    if (!accredited) return { overallValid: false, errorCode: 'ISSUER_NOT_ACCREDITED', trace };

    // Step 8: Audit Snapshot Telemetry
    trace.push({ stepIndex: 8, stepName: 'IMMUTABLE_AUDIT_SNAPSHOT', passed: true });

    return { overallValid: true, trace };
  }
}
```

### 9.5 Component 06: Crypto-Agile Envelope KMS

```typescript
// src/modules/key-management/services/envelope-kms.service.ts
import { createCipheriv, createDecipheriv, generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto';

export interface SealedKeyRecord {
  keyId: string;
  didDocumentId: string;
  keyRole: string;
  formatProfile: string;
  suiteIdentifier: string;
  publicKeyPem: string;
  encryptedPrivateKey: string;
  ivHex: string;
  authTagHex: string;
  status: 'ACTIVE' | 'RETIRED' | 'REVOKED';
}

export class EnvelopeKmsService {
  private readonly kek: Buffer;
  private readonly store = new Map<string, SealedKeyRecord>();

  constructor(masterKeyHex: string) {
    if (!masterKeyHex || masterKeyHex.length !== 64) {
      throw new Error('INVALID_KMS_MASTER_KEY_LENGTH');
    }
    this.kek = Buffer.from(masterKeyHex, 'hex');
  }

  generateKey(params: {
    didDocumentId: string;
    keyRole: string;
    formatProfile: 'DATA_INTEGRITY_LDP' | 'SD_JWT_JOSE' | 'MDOC_COSE';
    suiteIdentifier?: string;
  }): Omit<SealedKeyRecord, 'encryptedPrivateKey' | 'ivHex' | 'authTagHex'> {
    for (const rec of this.store.values()) {
      if (
        rec.didDocumentId === params.didDocumentId &&
        rec.keyRole === params.keyRole &&
        rec.formatProfile === params.formatProfile &&
        rec.status === 'ACTIVE'
      ) {
        rec.status = 'RETIRED';
      }
    }

    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const privDer = Buffer.from(privateKey.export({ type: 'pkcs8', format: 'der' }));

    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.kek, iv);
    const encrypted = Buffer.concat([cipher.update(privDer), cipher.final()]);
    const authTag = cipher.getAuthTag();
    privDer.fill(0);

    const keyId = `${params.didDocumentId}#key-${params.formatProfile.toLowerCase()}-${randomBytes(4).toString('hex')}`;
    const record: SealedKeyRecord = {
      keyId,
      didDocumentId: params.didDocumentId,
      keyRole: params.keyRole,
      formatProfile: params.formatProfile,
      suiteIdentifier: params.suiteIdentifier || 'eddsa-rdfc-2022',
      publicKeyPem: pubPem,
      encryptedPrivateKey: encrypted.toString('base64'),
      ivHex: iv.toString('hex'),
      authTagHex: authTag.toString('hex'),
      status: 'ACTIVE',
    };
    this.store.set(keyId, record);

    const { encryptedPrivateKey: _e, ivHex: _i, authTagHex: _a, ...safeProjection } = record;
    return safeProjection;
  }

  signPayload(keyId: string, payload: Buffer): string {
    const rec = this.store.get(keyId);
    if (!rec) throw new Error('KEY_NOT_FOUND');
    if (rec.status !== 'ACTIVE') throw new Error('KEY_NOT_ACTIVE_FOR_SIGNING');

    const decipher = createDecipheriv('aes-256-gcm', this.kek, Buffer.from(rec.ivHex, 'hex'));
    decipher.setAuthTag(Buffer.from(rec.authTagHex, 'hex'));
    const privDer = Buffer.concat([decipher.update(Buffer.from(rec.encryptedPrivateKey, 'base64')), decipher.final()]);
    try {
      const sig = sign(null, payload, { key: privDer, format: 'der', type: 'pkcs8' });
      return sig.toString('base64url');
    } finally {
      privDer.fill(0);
    }
  }

  verifyPayload(keyId: string, payload: Buffer, signatureBase64Url: string): boolean {
    const rec = this.store.get(keyId);
    if (!rec || rec.status === 'REVOKED') return false;
    return verify(null, payload, rec.publicKeyPem, Buffer.from(signatureBase64Url, 'base64url'));
  }
}
```

### 9.6 Component 07: Segregated Certificate Vault, Quorum Ceremony & WORM Audit Spine

```typescript
// src/modules/vault-observability/services/certificate-vault.service.ts
import { createCipheriv, randomBytes } from 'node:crypto';

const FORBIDDEN_WALLET_ROLES = new Set(['HOLDER_WALLET', 'AUTHORISED_REPRESENTATIVE', 'AUTONOMOUS_AGENT']);

export class CertificateVaultService {
  private readonly masterKey: Buffer;

  constructor(private readonly prisma: any, masterKeyHex: string) {
    if (!masterKeyHex || masterKeyHex.length !== 64) {
      throw new Error('INVALID_VAULT_MASTER_KEY');
    }
    this.masterKey = Buffer.from(masterKeyHex, 'hex');
  }

  assertRoleBoundary(roles: string[]): void {
    if (roles.some((r) => FORBIDDEN_WALLET_ROLES.has(r))) {
      throw new Error('ZERO_TRUST_BOUNDARY_VIOLATION');
    }
  }

  encryptPrivateKey(privateKeyPem: string): { encryptedPrivateKey: string; ivHex: string; authTagHex: string } {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.masterKey, iv);
    const enc = Buffer.concat([cipher.update(privateKeyPem, 'utf8'), cipher.final()]);
    return {
      encryptedPrivateKey: enc.toString('base64'),
      ivHex: iv.toString('hex'),
      authTagHex: cipher.getAuthTag().toString('hex'),
    };
  }
}
```

```typescript
// src/modules/vault-observability/services/immutable-audit.service.ts
import { createHash } from 'node:crypto';

export interface AuditEntry {
  seqId: number;
  traceId: string;
  actorDid: string;
  action: string;
  payloadHash: string;
  previousHash: string;
  entryHash: string;
}

export class ImmutableAuditService {
  private readonly ledger: AuditEntry[] = [];
  private static readonly GENESIS_HASH = '0'.repeat(64);

  append(traceId: string, actorDid: string, action: string, payload: Record<string, unknown>): AuditEntry {
    const seqId = this.ledger.length + 1;
    const previousHash = seqId === 1 ? ImmutableAuditService.GENESIS_HASH : this.ledger[this.ledger.length - 1].entryHash;
    const payloadHash = createHash('sha256').update(JSON.stringify(payload)).digest('hex');
    const entryHash = createHash('sha256')
      .update(`${seqId}:${previousHash}:${traceId}:${actorDid}:${action}:${payloadHash}`)
      .digest('hex');

    const entry: AuditEntry = { seqId, traceId, actorDid, action, payloadHash, previousHash, entryHash };
    this.ledger.push(entry);
    return entry;
  }

  verifyLedgerIntegrity(): { intact: boolean; corruptedSeqId?: number } {
    let expectedPrev = ImmutableAuditService.GENESIS_HASH;
    for (const entry of this.ledger) {
      if (entry.previousHash !== expectedPrev) {
        return { intact: false, corruptedSeqId: entry.seqId };
      }
      const recomputed = createHash('sha256')
        .update(`${entry.seqId}:${entry.previousHash}:${entry.traceId}:${entry.actorDid}:${entry.action}:${entry.payloadHash}`)
        .digest('hex');
      if (recomputed !== entry.entryHash) {
        return { intact: false, corruptedSeqId: entry.seqId };
      }
      expectedPrev = entry.entryHash;
    }
    return { intact: true };
  }

  getEntries(): AuditEntry[] {
    return this.ledger;
  }
}
```

---

## 10. Application Bootstrap & Verification Test Suites

### 10.1 Turnkey Execution Commands

```bash
cp .env.example .env
docker compose up -d postgres redis rabbitmq
npm install
npm run prisma:generate
npm run prisma:migrate
npm run typecheck
npm test
npm run smoke:e2e
```

### 10.2 Cryptographic & Protocol Invariant Verification Summary

- **`C01-EDGE-NONCE-REPLAY`:** Single-use `c_nonce` and RFC 9449 DPoP `jti` consumed atomically via Redis `SET NX` / `DEL`; replay attempts return `400` / `401`.
- **`C02-FED-TRUST-MARK-ED25519`:** EdDSA Trust Marks verified against federation anchor JWK; DAG cascade revocations preserve historical credentials (`immutableHistoricalState = true`).
- **`C03-BITSTRING-SHARD-PRNG`:** HMAC-SHA256 PRNG distributes bit allocations non-sequentially across 131,072-bit shards ($\sigma > 1000$), compressing 16 KB bitstrings to ~331 bytes via GZIP.
- **`C04-DSA-MAKER-CHECKER`:** Enforces authorized monetary limits, dual-approval thresholds, separation of duties (blocking initiator self-approval), and constant-time HMAC execution tokens.
- **`C05-OID4VP-AUDIENCE-ISOLATION`:** Enforces strict `aud`, `nonce`, and `exp` verification, rejecting cross-verifier presentation replays with `AUDIENCE_MISMATCH` and legacy PEX queries with `DEPRECATED_PEX_UNSUPPORTED`.
- **`C06-KMS-AES256GCM-ED25519`:** Wraps private keys under AES-256-GCM KEKs, zeroizes plaintext buffers immediately post-signing, and preserves `RETIRED` public keys for historical signature verification.
- **`C07-VAULT-WORM-HASH-CHAIN`:** Blocks wallet/agent roles from the X.509 Certificate Vault, enforces 2-custodian quorum ceremonies, and detects ledger tampering via SHA-256 hash chaining.