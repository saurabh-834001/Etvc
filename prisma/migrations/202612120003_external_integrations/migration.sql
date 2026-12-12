CREATE TYPE "ExternalIntegrationStatus" AS ENUM ('ACTIVE', 'SUSPENDED', 'RETIRED');
CREATE TYPE "ExternalTransactionStatus" AS ENUM ('PENDING', 'PROCESSING', 'COMPLETED', 'REJECTED', 'EXPIRED', 'FAILED', 'CANCELLED');

CREATE TABLE "ExternalIntegration" (
  "id" TEXT NOT NULL DEFAULT gen_random_uuid()::TEXT,
  "sourceId" TEXT NOT NULL,
  "apiVersion" TEXT NOT NULL,
  "baseUrl" TEXT NOT NULL,
  "environment" TEXT NOT NULL,
  "status" "ExternalIntegrationStatus" NOT NULL DEFAULT 'ACTIVE',
  "metadataJson" JSONB NOT NULL,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "ExternalIntegration_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "ExternalIntegration_sourceId_key" UNIQUE ("sourceId")
);

CREATE TABLE "ExternalIntegrationTransaction" (
  "id" TEXT NOT NULL DEFAULT gen_random_uuid()::TEXT,
  "sourceId" TEXT NOT NULL,
  "sourceTransactionId" TEXT NOT NULL,
  "entityDid" TEXT,
  "subjectId" TEXT,
  "status" "ExternalTransactionStatus" NOT NULL DEFAULT 'PENDING',
  "payloadHash" TEXT NOT NULL,
  "expiresAt" TIMESTAMP(3),
  "correlationId" TEXT NOT NULL,
  "idempotencyKey" TEXT,
  "responseJson" JSONB,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "ExternalIntegrationTransaction_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "ExternalIntegrationTransaction_sourceTransactionId_key" UNIQUE ("sourceTransactionId")
);

ALTER TABLE "ExternalIntegrationTransaction"
  ADD CONSTRAINT "ExternalIntegrationTransaction_sourceId_fkey"
  FOREIGN KEY ("sourceId") REFERENCES "ExternalIntegration"("sourceId") ON DELETE RESTRICT ON UPDATE CASCADE;

CREATE INDEX "ExternalIntegrationTransaction_sourceId_status_updatedAt_idx"
  ON "ExternalIntegrationTransaction"("sourceId", "status", "updatedAt");
CREATE INDEX "ExternalIntegrationTransaction_subjectId_sourceId_status_idx"
  ON "ExternalIntegrationTransaction"("subjectId", "sourceId", "status");
CREATE INDEX "ExternalIntegrationTransaction_correlationId_idx"
  ON "ExternalIntegrationTransaction"("correlationId");

CREATE TABLE "IdempotencyReceipt" (
  "id" TEXT NOT NULL DEFAULT gen_random_uuid()::TEXT,
  "scope" TEXT NOT NULL,
  "idempotencyKey" TEXT NOT NULL,
  "requestHash" TEXT NOT NULL,
  "responseStatus" INTEGER NOT NULL,
  "responseJson" JSONB NOT NULL,
  "expiresAt" TIMESTAMP(3) NOT NULL,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "IdempotencyReceipt_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "IdempotencyReceipt_scope_key_key" UNIQUE ("scope", "idempotencyKey")
);
CREATE INDEX "IdempotencyReceipt_expiresAt_idx" ON "IdempotencyReceipt"("expiresAt");

CREATE TYPE "DgftWalletConnectionStatus" AS ENUM ('PENDING_WALLET', 'WALLET_OPENED', 'PENDING_CHALLENGE', 'VERIFYING', 'CONNECTED', 'REJECTED', 'EXPIRED', 'FAILED', 'CANCELLED');
CREATE TYPE "DgftIssuanceStatus" AS ENUM ('OFFER_CREATED', 'OFFER_RETRIEVED', 'TOKEN_ISSUED', 'PROOF_PENDING', 'ISSUING', 'ISSUED', 'STORED', 'REJECTED', 'EXPIRED', 'FAILED', 'CANCELLED');
CREATE TYPE "DgftKeyStatus" AS ENUM ('PENDING', 'ACTIVE', 'RETIRED', 'REVOKED');

CREATE TABLE "DgftWalletConnection" (
  "id" TEXT NOT NULL DEFAULT gen_random_uuid()::TEXT,
  "connectionId" TEXT NOT NULL,
  "dgftUserSub" TEXT NOT NULL,
  "iec" TEXT NOT NULL,
  "walletId" TEXT NOT NULL,
  "walletName" TEXT NOT NULL,
  "walletBaseUrl" TEXT NOT NULL,
  "walletConnectUrl" TEXT NOT NULL,
  "credentialReceiveUrl" TEXT NOT NULL,
  "mode" TEXT NOT NULL,
  "status" "DgftWalletConnectionStatus" NOT NULL DEFAULT 'PENDING_WALLET',
  "iecDid" TEXT,
  "keyId" TEXT,
  "keyType" TEXT,
  "publicKeyMultibase" TEXT,
  "keyStatus" "DgftKeyStatus" NOT NULL DEFAULT 'PENDING',
  "expiresAt" TIMESTAMP(3) NOT NULL,
  "completedAt" TIMESTAMP(3),
  "errorCode" TEXT,
  "correlationId" TEXT,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "DgftWalletConnection_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "DgftWalletConnection_connectionId_key" UNIQUE ("connectionId")
);
CREATE INDEX "DgftWalletConnection_dgftUserSub_iec_status_idx" ON "DgftWalletConnection"("dgftUserSub", "iec", "status");
CREATE INDEX "DgftWalletConnection_expiresAt_status_idx" ON "DgftWalletConnection"("expiresAt", "status");

CREATE TABLE "DgftKeyChallenge" (
  "id" TEXT NOT NULL DEFAULT gen_random_uuid()::TEXT,
  "challengeId" TEXT NOT NULL,
  "connectionId" TEXT NOT NULL,
  "challenge" TEXT NOT NULL,
  "action" TEXT NOT NULL,
  "audience" TEXT NOT NULL,
  "nonceJti" TEXT NOT NULL,
  "expiresAt" TIMESTAMP(3) NOT NULL,
  "consumedAt" TIMESTAMP(3),
  "idempotencyKey" TEXT NOT NULL,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "DgftKeyChallenge_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "DgftKeyChallenge_challengeId_key" UNIQUE ("challengeId"),
  CONSTRAINT "DgftKeyChallenge_nonceJti_key" UNIQUE ("nonceJti")
);
ALTER TABLE "DgftKeyChallenge" ADD CONSTRAINT "DgftKeyChallenge_connectionId_fkey" FOREIGN KEY ("connectionId") REFERENCES "DgftWalletConnection"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
CREATE UNIQUE INDEX "DgftKeyChallenge_connectionId_idempotencyKey_key" ON "DgftKeyChallenge"("connectionId", "idempotencyKey");
CREATE INDEX "DgftKeyChallenge_challengeId_expiresAt_consumedAt_idx" ON "DgftKeyChallenge"("challengeId", "expiresAt", "consumedAt");

CREATE TABLE "DgftDiaIssuance" (
  "id" TEXT NOT NULL DEFAULT gen_random_uuid()::TEXT,
  "issuanceId" TEXT NOT NULL,
  "offerId" TEXT NOT NULL,
  "dgftUserSub" TEXT NOT NULL,
  "iec" TEXT NOT NULL,
  "walletConnectionId" TEXT NOT NULL,
  "walletId" TEXT NOT NULL,
  "holderDid" TEXT NOT NULL,
  "credentialConfigurationId" TEXT NOT NULL,
  "status" "DgftIssuanceStatus" NOT NULL DEFAULT 'OFFER_CREATED',
  "preAuthorizedCodeHash" TEXT NOT NULL,
  "preAuthorizedCode" TEXT,
  "accessTokenHash" TEXT,
  "nonce" TEXT,
  "nonceExpiresAt" TIMESTAMP(3),
  "nonceConsumedAt" TIMESTAMP(3),
  "notificationId" TEXT,
  "issuedAt" TIMESTAMP(3),
  "storedAt" TIMESTAMP(3),
  "expiresAt" TIMESTAMP(3) NOT NULL,
  "errorCode" TEXT,
  "correlationId" TEXT,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "DgftDiaIssuance_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "DgftDiaIssuance_issuanceId_key" UNIQUE ("issuanceId"),
  CONSTRAINT "DgftDiaIssuance_offerId_key" UNIQUE ("offerId")
);
ALTER TABLE "DgftDiaIssuance" ADD CONSTRAINT "DgftDiaIssuance_walletConnectionId_fkey" FOREIGN KEY ("walletConnectionId") REFERENCES "DgftWalletConnection"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
CREATE INDEX "DgftDiaIssuance_dgftUserSub_iec_status_idx" ON "DgftDiaIssuance"("dgftUserSub", "iec", "status");
CREATE INDEX "DgftDiaIssuance_expiresAt_status_idx" ON "DgftDiaIssuance"("expiresAt", "status");

CREATE TABLE "DgftWalletReceipt" (
  "id" TEXT NOT NULL DEFAULT gen_random_uuid()::TEXT,
  "issuanceId" TEXT NOT NULL,
  "notificationId" TEXT NOT NULL,
  "receiptJti" TEXT NOT NULL,
  "walletReceipt" TEXT NOT NULL,
  "storedAt" TIMESTAMP(3) NOT NULL,
  "idempotencyKey" TEXT NOT NULL,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "DgftWalletReceipt_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "DgftWalletReceipt_receiptJti_key" UNIQUE ("receiptJti")
);
ALTER TABLE "DgftWalletReceipt" ADD CONSTRAINT "DgftWalletReceipt_issuanceId_fkey" FOREIGN KEY ("issuanceId") REFERENCES "DgftDiaIssuance"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
CREATE UNIQUE INDEX "DgftWalletReceipt_issuanceId_idempotencyKey_key" ON "DgftWalletReceipt"("issuanceId", "idempotencyKey");
