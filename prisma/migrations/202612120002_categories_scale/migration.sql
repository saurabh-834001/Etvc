CREATE TYPE "CredentialCategoryStatus" AS ENUM ('ACTIVE', 'DEPRECATED', 'RETIRED');
CREATE TYPE "CredentialStorageTier" AS ENUM ('HOT', 'WARM', 'COLD');

CREATE TABLE "CredentialCategory" (
  "id" TEXT NOT NULL DEFAULT gen_random_uuid()::TEXT,
  "code" TEXT NOT NULL,
  "name" TEXT NOT NULL,
  "description" TEXT,
  "formatProfile" "KeyFormatProfile" NOT NULL,
  "status" "CredentialCategoryStatus" NOT NULL DEFAULT 'ACTIVE',
  "hotRetentionDays" INTEGER NOT NULL DEFAULT 365,
  "coldRetentionDays" INTEGER NOT NULL DEFAULT 3650,
  "storageTier" "CredentialStorageTier" NOT NULL DEFAULT 'HOT',
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "CredentialCategory_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "CredentialCategory_code_key" UNIQUE ("code")
);

ALTER TABLE "CredentialCatalogEntry" ADD COLUMN "categoryId" TEXT;
ALTER TABLE "CredentialCatalogEntry" ADD CONSTRAINT "CredentialCatalogEntry_categoryId_fkey" FOREIGN KEY ("categoryId") REFERENCES "CredentialCategory"("id") ON DELETE SET NULL ON UPDATE CASCADE;
CREATE INDEX "CredentialCatalogEntry_categoryId_status_updatedAt_idx" ON "CredentialCatalogEntry"("categoryId", "status", "updatedAt");

ALTER TABLE "IssuedCredentialInstance" ADD COLUMN "categoryId" TEXT;
ALTER TABLE "IssuedCredentialInstance" ADD COLUMN "tenantDid" TEXT;
ALTER TABLE "IssuedCredentialInstance" ADD COLUMN "storageTier" "CredentialStorageTier" NOT NULL DEFAULT 'HOT';
CREATE INDEX "IssuedCredentialInstance_tenantDid_categoryId_status_issuedAt_idx" ON "IssuedCredentialInstance"("tenantDid", "categoryId", "status", "issuedAt");

ALTER TABLE "WalletCredential" ADD COLUMN "categoryId" TEXT;
ALTER TABLE "WalletCredential" ADD COLUMN "tenantDid" TEXT;
ALTER TABLE "WalletCredential" ADD COLUMN "storageTier" "CredentialStorageTier" NOT NULL DEFAULT 'HOT';
CREATE INDEX "WalletCredential_tenantDid_categoryId_status_createdAt_idx" ON "WalletCredential"("tenantDid", "categoryId", "status", "createdAt");
CREATE INDEX "WalletCredential_entityDid_holderDid_credentialConfigurationId_idx" ON "WalletCredential"("entityDid", "holderDid", "credentialConfigurationId");
