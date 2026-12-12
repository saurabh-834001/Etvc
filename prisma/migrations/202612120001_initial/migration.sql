CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TYPE "KeyRole" AS ENUM ('ASSERTION_METHOD', 'AUTHENTICATION', 'KEY_AGREEMENT');
CREATE TYPE "KeyFormatProfile" AS ENUM ('DATA_INTEGRITY_LDP', 'SD_JWT_JOSE', 'MDOC_COSE');
CREATE TYPE "KeyLifecycleStatus" AS ENUM ('ACTIVE', 'RETIRED', 'REVOKED');
CREATE TYPE "CredentialStatus" AS ENUM ('ACTIVE', 'REVOKED', 'EXPIRED');
CREATE TYPE "DelegationStatus" AS ENUM ('ACTIVE', 'REVOKED', 'EXPIRED');
CREATE TYPE "ApprovalStatus" AS ENUM ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED');
CREATE TYPE "IssuedCredentialStatus" AS ENUM ('ACTIVE', 'REVOKED', 'SUSPENDED', 'ENTITY_INACTIVE_POST_ISSUANCE');
CREATE TYPE "FederationEntityType" AS ENUM ('TRUST_ANCHOR', 'INTERMEDIATE', 'LEAF');
CREATE TYPE "FederationEntityStatus" AS ENUM ('ACTIVE', 'SUSPENDED', 'REVOKED');
CREATE TYPE "CredentialCatalogStatus" AS ENUM ('PROPOSED', 'SECURITY_LEGAL_REVIEW', 'GOVERNANCE_APPROVED', 'ACTIVE', 'DEPRECATED', 'RETIRED');
CREATE TYPE "IssuanceJobStatus" AS ENUM ('PENDING', 'PROCESSING', 'COMPLETED', 'FAILED');
CREATE TYPE "VerificationJobStatus" AS ENUM ('PENDING', 'PROCESSING', 'COMPLETED', 'FAILED');
CREATE TYPE "CertPurpose" AS ENUM ('OIDC_SIGNING', 'MTLS_CLIENT', 'STATUTORY_ESIGN');
CREATE TYPE "CertStatus" AS ENUM ('ACTIVE', 'REVOKED', 'EXPIRED');
CREATE TYPE "CeremonyStatus" AS ENUM ('PENDING', 'APPROVED', 'EXECUTED', 'REJECTED');
CREATE TYPE "FunnelStage" AS ENUM ('OFFER_CREATED', 'PRESENTATION_REQUESTED', 'VP_TOKEN_DELIVERED', 'VERIFICATION_COMPLETED', 'DECISION_COMMITTED');
CREATE TYPE "FunnelStatus" AS ENUM ('SUCCESS', 'FAILED', 'DROPPED');

CREATE TABLE "GatewayAuditEvent" ("id" TEXT NOT NULL DEFAULT gen_random_uuid()::TEXT, "traceId" TEXT NOT NULL, "actorSub" TEXT NOT NULL, "eventType" TEXT NOT NULL, "httpMethod" TEXT NOT NULL, "routePath" TEXT NOT NULL, "statusCode" INTEGER NOT NULL, "metadataJson" JSONB NOT NULL, "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP, CONSTRAINT "GatewayAuditEvent_pkey" PRIMARY KEY ("id"));
CREATE INDEX "GatewayAuditEvent_traceId_idx" ON "GatewayAuditEvent"("traceId");

CREATE TABLE "ParAuthorizationSession" ("requestUri" TEXT NOT NULL, "clientId" TEXT NOT NULL, "responseMode" TEXT NOT NULL, "codeChallenge" TEXT NOT NULL, "codeChallengeMethod" TEXT NOT NULL, "nonce" TEXT NOT NULL, "dcqlQueryJson" JSONB, "expiresAt" TIMESTAMP(3) NOT NULL, "consumedAt" TIMESTAMP(3), "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP, CONSTRAINT "ParAuthorizationSession_pkey" PRIMARY KEY ("requestUri"));

CREATE TABLE "CredentialCatalogEntry" ("id" TEXT NOT NULL DEFAULT gen_random_uuid()::TEXT, "credentialConfigurationId" TEXT NOT NULL, "version" TEXT NOT NULL, "status" "CredentialCatalogStatus" NOT NULL DEFAULT 'PROPOSED', "format" TEXT NOT NULL, "schemaDefinition" JSONB NOT NULL, "parentConfigurationId" TEXT, "immutableHistoricalState" BOOLEAN NOT NULL DEFAULT false, "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP, "updatedAt" TIMESTAMP(3) NOT NULL, CONSTRAINT "CredentialCatalogEntry_pkey" PRIMARY KEY ("id"), CONSTRAINT "CredentialCatalogEntry_credentialConfigurationId_key" UNIQUE ("credentialConfigurationId"));

CREATE TABLE "FederationTrustRegistryEntry" ("id" TEXT NOT NULL DEFAULT gen_random_uuid()::TEXT, "entityIdentifier" TEXT NOT NULL, "identifierAliases" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[], "entityType" "FederationEntityType" NOT NULL, "status" "FederationEntityStatus" NOT NULL DEFAULT 'ACTIVE', "trustMarkJwt" TEXT NOT NULL, "trustMarkOwnerDid" TEXT NOT NULL, "authorizedConfigs" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[], "entityConfiguration" JSONB NOT NULL, "trustRegistryVersionId" TEXT NOT NULL, "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP, "updatedAt" TIMESTAMP(3) NOT NULL, CONSTRAINT "FederationTrustRegistryEntry_pkey" PRIMARY KEY ("id"), CONSTRAINT "FederationTrustRegistryEntry_entityIdentifier_key" UNIQUE ("entityIdentifier"));

CREATE TABLE "IssuedCredentialInstance" ("id" TEXT NOT NULL DEFAULT gen_random_uuid()::TEXT, "credentialId" TEXT NOT NULL, "credentialConfigurationId" TEXT NOT NULL, "subjectIdentifier" TEXT NOT NULL, "issuerIdentifier" TEXT NOT NULL, "parentCredentialId" TEXT, "status" "IssuedCredentialStatus" NOT NULL DEFAULT 'ACTIVE', "revocationReason" TEXT, "immutableHistoricalState" BOOLEAN NOT NULL DEFAULT false, "issuedAt" TIMESTAMP(3) NOT NULL, "expiresAt" TIMESTAMP(3) NOT NULL, "updatedAt" TIMESTAMP(3) NOT NULL, CONSTRAINT "IssuedCredentialInstance_pkey" PRIMARY KEY ("id"), CONSTRAINT "IssuedCredentialInstance_credentialId_key" UNIQUE ("credentialId"));

CREATE TABLE "StatusListShard" ("shardId" TEXT NOT NULL, "credentialIssuer" TEXT NOT NULL, "credentialConfigurationId" TEXT NOT NULL, "rollingWindow" TEXT NOT NULL, "capacityBits" INTEGER NOT NULL DEFAULT 131072, "allocatedCount" INTEGER NOT NULL DEFAULT 0, "encodedBitstring" TEXT NOT NULL, "version" INTEGER NOT NULL DEFAULT 1, "updatedAt" TIMESTAMP(3) NOT NULL, CONSTRAINT "StatusListShard_pkey" PRIMARY KEY ("shardId"), CONSTRAINT "StatusListShard_unique" UNIQUE ("credentialIssuer", "credentialConfigurationId", "rollingWindow"));

CREATE TABLE "IssuedCredential" ("id" TEXT NOT NULL DEFAULT gen_random_uuid()::TEXT, "vcId" TEXT NOT NULL, "credentialIssuer" TEXT NOT NULL, "credentialConfigurationId" TEXT NOT NULL, "subjectDid" TEXT NOT NULL, "statusShardId" TEXT NOT NULL, "statusListIndex" INTEGER NOT NULL, "credentialPayload" JSONB NOT NULL, "revoked" BOOLEAN NOT NULL DEFAULT false, "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP, CONSTRAINT "IssuedCredential_pkey" PRIMARY KEY ("id"), CONSTRAINT "IssuedCredential_vcId_key" UNIQUE ("vcId"), CONSTRAINT "IssuedCredential_status_unique" UNIQUE ("statusShardId", "statusListIndex"));

CREATE TABLE "IssuanceJob" ("id" TEXT NOT NULL DEFAULT gen_random_uuid()::TEXT, "status" "IssuanceJobStatus" NOT NULL DEFAULT 'PENDING', "totalItems" INTEGER NOT NULL, "succeeded" INTEGER NOT NULL DEFAULT 0, "failed" INTEGER NOT NULL DEFAULT 0, "diagnostics" JSONB, "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP, "updatedAt" TIMESTAMP(3) NOT NULL, CONSTRAINT "IssuanceJob_pkey" PRIMARY KEY ("id"));

CREATE TABLE "WalletCredential" ("id" TEXT NOT NULL DEFAULT gen_random_uuid()::TEXT, "vcId" TEXT NOT NOT NULL, "entityDid" TEXT NOT NULL, "holderDid" TEXT NOT NULL, "credentialConfigurationId" TEXT NOT NULL, "issuerDid" TEXT NOT NULL, "status" "CredentialStatus" NOT NULL DEFAULT 'ACTIVE', "delegationEpochId" TEXT, "payload" JSONB NOT NULL, "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP, CONSTRAINT "WalletCredential_pkey" PRIMARY KEY ("id"), CONSTRAINT "WalletCredential_vcId_key" UNIQUE ("vcId"));

CREATE TABLE "DelegationRecord" ("id" TEXT NOT NULL DEFAULT gen_random_uuid()::TEXT, "entityDid" TEXT NOT NULL, "holderDid" TEXT NOT NULL, "delegationVcId" TEXT NOT NULL, "delegationEpochId" TEXT NOT NULL, "status" "DelegationStatus" NOT NULL DEFAULT 'ACTIVE', "allowedScopes" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[], "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP, "updatedAt" TIMESTAMP(3) NOT NULL, CONSTRAINT "DelegationRecord_pkey" PRIMARY KEY ("id"));

CREATE TABLE "ApprovalRequest" ("id" TEXT NOT NULL DEFAULT gen_random_uuid()::TEXT, "entityDid" TEXT NOT NULL, "initiatorDid" TEXT NOT NULL, "payloadHash" TEXT NOT NULL, "requiredApprovals" INTEGER NOT NULL DEFAULT 2, "currentApprovals" INTEGER NOT NULL DEFAULT 0, "approverDids" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[], "status" "ApprovalStatus" NOT NULL DEFAULT 'PENDING', "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP, "updatedAt" TIMESTAMP(3) NOT NULL, CONSTRAINT "ApprovalRequest_pkey" PRIMARY KEY ("id"));

CREATE TABLE "VerificationJob" ("id" TEXT NOT NULL DEFAULT gen_random_uuid()::TEXT, "verifierClientId" TEXT NOT NULL, "status" "VerificationJobStatus" NOT NULL DEFAULT 'PENDING', "traceMatrix" JSONB, "errorDetails" TEXT, "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP, "updatedAt" TIMESTAMP(3) NOT NULL, CONSTRAINT "VerificationJob_pkey" PRIMARY KEY ("id"));
CREATE TABLE "VerificationAuditRecord" ("id" TEXT NOT NULL DEFAULT gen_random_uuid()::TEXT, "presentationSessionId" TEXT NOT NULL, "parentSessionId" TEXT, "delegationEpochId" TEXT, "verifierClientId" TEXT NOT NULL, "overallStatus" BOOLEAN NOT NULL, "errorCode" TEXT, "traceSteps" JSONB NOT NULL, "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP, CONSTRAINT "VerificationAuditRecord_pkey" PRIMARY KEY ("id"));
CREATE INDEX "VerificationAuditRecord_presentation_idx" ON "VerificationAuditRecord"("presentationSessionId");

CREATE TABLE "ManagedKey" ("id" TEXT NOT NULL DEFAULT gen_random_uuid()::TEXT, "keyId" TEXT NOT NOT NULL, "didDocumentId" TEXT NOT NULL, "keyRole" "KeyRole" NOT NULL, "formatProfile" "KeyFormatProfile" NOT NULL, "suiteIdentifier" TEXT NOT NULL, "publicKeyMultibase" TEXT NOT NULL, "encryptedPrivateKey" TEXT NOT NULL, "ivHex" TEXT NOT NULL, "authTagHex" TEXT NOT NULL, "status" "KeyLifecycleStatus" NOT NULL DEFAULT 'ACTIVE', "version" INTEGER NOT NULL DEFAULT 1, "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP, "retiredAt" TIMESTAMP(3), "revokedAt" TIMESTAMP(3), CONSTRAINT "ManagedKey_pkey" PRIMARY KEY ("id"), CONSTRAINT "ManagedKey_keyId_key" UNIQUE ("keyId"));

CREATE TABLE "VaultCertificate" ("certId" TEXT NOT NULL DEFAULT gen_random_uuid()::TEXT, "purpose" "CertPurpose" NOT NULL, "subjectDn" TEXT NOT NULL, "serialNumber" TEXT NOT NULL, "pemCertificate" TEXT NOT NULL, "encryptedPrivateKey" TEXT NOT NULL, "ivHex" TEXT NOT NULL, "authTagHex" TEXT NOT NULL, "status" "CertStatus" NOT NULL DEFAULT 'ACTIVE', "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP, CONSTRAINT "VaultCertificate_pkey" PRIMARY KEY ("certId"), CONSTRAINT "VaultCertificate_serialNumber_key" UNIQUE ("serialNumber"));

CREATE TABLE "VaultQuorumCeremony" ("ceremonyId" TEXT NOT NULL DEFAULT gen_random_uuid()::TEXT, "operation" TEXT NOT NULL, "targetId" TEXT NOT NULL, "initiatorId" TEXT NOT NULL, "approver1Id" TEXT, "approver2Id" TEXT, "status" "CeremonyStatus" NOT NULL DEFAULT 'PENDING', "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP, "executedAt" TIMESTAMP(3), CONSTRAINT "VaultQuorumCeremony_pkey" PRIMARY KEY ("ceremonyId"));

CREATE TABLE "FunnelEvent" ("id" TEXT NOT NULL DEFAULT gen_random_uuid()::TEXT, "traceId" TEXT NOT NULL, "relyingPartyId" TEXT NOT NULL, "stage" "FunnelStage" NOT NULL, "status" "FunnelStatus" NOT NULL, "latencyMs" INTEGER NOT NULL, "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP, CONSTRAINT "FunnelEvent_pkey" PRIMARY KEY ("id"));
CREATE INDEX "FunnelEvent_relyingParty_stage_idx" ON "FunnelEvent"("relyingPartyId", "stage");

CREATE TABLE "ImmutableAuditLog" ("seqId" SERIAL NOT NULL, "traceId" TEXT NOT NULL, "actorDid" TEXT NOT NULL, "action" TEXT NOT NULL, "payloadHash" TEXT NOT NULL, "previousHash" TEXT NOT NULL, "entryHash" TEXT NOT NULL, "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP, CONSTRAINT "ImmutableAuditLog_pkey" PRIMARY KEY ("seqId"));

CREATE OR REPLACE FUNCTION prevent_immutable_audit_mutation() RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'IMMUTABLE_AUDIT_LOG_WRITE_BLOCKED';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER immutable_audit_no_update
BEFORE UPDATE OR DELETE ON "ImmutableAuditLog"
FOR EACH ROW EXECUTE FUNCTION prevent_immutable_audit_mutation();
