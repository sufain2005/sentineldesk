-- Week 1 Additive Migration: MITRE fields, TenantDetectionConfig, Honeytoken, IpListEntry, StateCounter

ALTER TABLE "SecurityAlert"
  ADD COLUMN IF NOT EXISTS "mitreTechnique" TEXT,
  ADD COLUMN IF NOT EXISTS "mitreTactic" TEXT,
  ADD COLUMN IF NOT EXISTS "aiTriageSummary" JSONB;

CREATE TABLE IF NOT EXISTS "TenantDetectionConfig" (
  "id" TEXT PRIMARY KEY,
  "organisationId" TEXT NOT NULL UNIQUE REFERENCES "Organisation"("id") ON DELETE CASCADE,
  "bruteForceThreshold" INTEGER NOT NULL DEFAULT 5,
  "bruteForceWindowSec" INTEGER NOT NULL DEFAULT 300,
  "credStuffingUserThreshold" INTEGER NOT NULL DEFAULT 10,
  "credStuffingWindowSec" INTEGER NOT NULL DEFAULT 300,
  "scanner404Threshold" INTEGER NOT NULL DEFAULT 15,
  "scannerWindowSec" INTEGER NOT NULL DEFAULT 300,
  "updatedById" TEXT,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS "Honeytoken" (
  "id" TEXT PRIMARY KEY,
  "organisationId" TEXT NOT NULL REFERENCES "Organisation"("id") ON DELETE CASCADE,
  "type" TEXT NOT NULL,
  "label" TEXT NOT NULL,
  "username" TEXT,
  "keyHash" TEXT,
  "keyPrefix" TEXT,
  "routePath" TEXT,
  "createdById" TEXT,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS "Honeytoken_organisationId_idx" ON "Honeytoken"("organisationId");

CREATE TABLE IF NOT EXISTS "IpListEntry" (
  "id" TEXT PRIMARY KEY,
  "organisationId" TEXT NOT NULL REFERENCES "Organisation"("id") ON DELETE CASCADE,
  "ipAddress" TEXT NOT NULL,
  "listType" TEXT NOT NULL,
  "reason" TEXT NOT NULL,
  "createdById" TEXT,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE("organisationId", "ipAddress", "listType")
);
CREATE INDEX IF NOT EXISTS "IpListEntry_organisationId_listType_idx" ON "IpListEntry"("organisationId", "listType");

CREATE TABLE IF NOT EXISTS "StateCounter" (
  "id" TEXT PRIMARY KEY,
  "bucketKey" TEXT NOT NULL,
  "member" TEXT NOT NULL,
  "occurredAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "expiresAt" TIMESTAMP(3) NOT NULL,
  UNIQUE("bucketKey", "member")
);
CREATE INDEX IF NOT EXISTS "StateCounter_bucketKey_occurredAt_idx" ON "StateCounter"("bucketKey", "occurredAt");
CREATE INDEX IF NOT EXISTS "StateCounter_expiresAt_idx" ON "StateCounter"("expiresAt");
