-- Additive Adaptive Firewall Phase 1 Migration
-- Creates FirewallPolicy, ClientReputation, and FirewallDecision with strict RLS & sentinel_app grants.
-- Idempotent: safe to apply multiple times.

CREATE TABLE IF NOT EXISTS "FirewallPolicy" (
  "id" TEXT NOT NULL,
  "organisationId" TEXT NOT NULL,
  "mode" TEXT NOT NULL DEFAULT 'MONITOR',
  "killSwitchEnabled" BOOLEAN NOT NULL DEFAULT false,
  "retentionDays" INTEGER NOT NULL DEFAULT 30,
  "maxBlockDurationHours" INTEGER NOT NULL DEFAULT 24,
  "tarpitMaxConcurrency" INTEGER NOT NULL DEFAULT 10,
  "tarpitDelayMs" INTEGER NOT NULL DEFAULT 1500,
  "puzzleDifficulty" INTEGER NOT NULL DEFAULT 4,
  "decayHalfLifeMinutes" INTEGER NOT NULL DEFAULT 60,
  "thresholds" JSONB NOT NULL,
  "signalWeights" JSONB NOT NULL,
  "updatedById" TEXT,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "FirewallPolicy_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX IF NOT EXISTS "FirewallPolicy_organisationId_key"
  ON "FirewallPolicy"("organisationId");

CREATE TABLE IF NOT EXISTS "ClientReputation" (
  "id" TEXT NOT NULL,
  "organisationId" TEXT NOT NULL,
  "ipAddress" TEXT NOT NULL,
  "fingerprint" TEXT NOT NULL,
  "uaHash" TEXT NOT NULL,
  "score" DOUBLE PRECISION NOT NULL DEFAULT 0,
  "totalRequests" INTEGER NOT NULL DEFAULT 0,
  "failedRequests" INTEGER NOT NULL DEFAULT 0,
  "failedChallenges" INTEGER NOT NULL DEFAULT 0,
  "passedChallenges" INTEGER NOT NULL DEFAULT 0,
  "escalationCount" INTEGER NOT NULL DEFAULT 0,
  "blockedUntil" TIMESTAMP(3),
  "permanentBlockRecommended" BOOLEAN NOT NULL DEFAULT false,
  "permanentBlockStatus" TEXT NOT NULL DEFAULT 'NONE',
  "lastAction" TEXT NOT NULL DEFAULT 'ALLOW',
  "lastReasonCodes" JSONB,
  "firstSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "lastSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "ClientReputation_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX IF NOT EXISTS "ClientReputation_organisationId_ipAddress_fingerprint_key"
  ON "ClientReputation"("organisationId", "ipAddress", "fingerprint");
CREATE INDEX IF NOT EXISTS "ClientReputation_organisationId_ipAddress_idx"
  ON "ClientReputation"("organisationId", "ipAddress");
CREATE INDEX IF NOT EXISTS "ClientReputation_organisationId_score_idx"
  ON "ClientReputation"("organisationId", "score" DESC);
CREATE INDEX IF NOT EXISTS "ClientReputation_organisationId_blockedUntil_idx"
  ON "ClientReputation"("organisationId", "blockedUntil");

CREATE TABLE IF NOT EXISTS "FirewallDecision" (
  "id" TEXT NOT NULL,
  "organisationId" TEXT NOT NULL,
  "eventSourceId" TEXT,
  "ipAddress" TEXT NOT NULL,
  "uaHash" TEXT NOT NULL,
  "path" TEXT NOT NULL,
  "method" TEXT NOT NULL,
  "reasonCodes" JSONB NOT NULL,
  "scoreBefore" DOUBLE PRECISION NOT NULL,
  "scoreAfter" DOUBLE PRECISION NOT NULL,
  "action" TEXT NOT NULL,
  "policyMode" TEXT NOT NULL,
  "outcome" TEXT NOT NULL,
  "challengeId" TEXT,
  "retryAfterSec" INTEGER,
  "expiresAt" TIMESTAMP(3),
  "alertId" TEXT,
  "decidedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "FirewallDecision_pkey" PRIMARY KEY ("id")
);

CREATE INDEX IF NOT EXISTS "FirewallDecision_organisationId_decidedAt_idx"
  ON "FirewallDecision"("organisationId", "decidedAt" DESC);
CREATE INDEX IF NOT EXISTS "FirewallDecision_organisationId_ipAddress_decidedAt_idx"
  ON "FirewallDecision"("organisationId", "ipAddress", "decidedAt" DESC);
CREATE INDEX IF NOT EXISTS "FirewallDecision_organisationId_action_idx"
  ON "FirewallDecision"("organisationId", "action");
CREATE INDEX IF NOT EXISTS "FirewallDecision_expiresAt_idx"
  ON "FirewallDecision"("expiresAt");

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'FirewallPolicy_organisationId_fkey') THEN
    ALTER TABLE "FirewallPolicy"
      ADD CONSTRAINT "FirewallPolicy_organisationId_fkey"
      FOREIGN KEY ("organisationId") REFERENCES "Organisation"("id") ON DELETE CASCADE ON UPDATE CASCADE;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ClientReputation_organisationId_fkey') THEN
    ALTER TABLE "ClientReputation"
      ADD CONSTRAINT "ClientReputation_organisationId_fkey"
      FOREIGN KEY ("organisationId") REFERENCES "Organisation"("id") ON DELETE CASCADE ON UPDATE CASCADE;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'FirewallDecision_organisationId_fkey') THEN
    ALTER TABLE "FirewallDecision"
      ADD CONSTRAINT "FirewallDecision_organisationId_fkey"
      FOREIGN KEY ("organisationId") REFERENCES "Organisation"("id") ON DELETE CASCADE ON UPDATE CASCADE;
  END IF;
END $$;

-- Strict Row-Level Security (RLS) enforcement
ALTER TABLE "FirewallPolicy" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "FirewallPolicy" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_firewall_policy ON "FirewallPolicy";
CREATE POLICY tenant_isolation_firewall_policy ON "FirewallPolicy"
  FOR ALL
  USING ("organisationId" = current_setting('app.current_organisation_id', true))
  WITH CHECK ("organisationId" = current_setting('app.current_organisation_id', true));

ALTER TABLE "ClientReputation" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "ClientReputation" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_client_reputation ON "ClientReputation";
CREATE POLICY tenant_isolation_client_reputation ON "ClientReputation"
  FOR ALL
  USING ("organisationId" = current_setting('app.current_organisation_id', true))
  WITH CHECK ("organisationId" = current_setting('app.current_organisation_id', true));

ALTER TABLE "FirewallDecision" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "FirewallDecision" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_firewall_decision ON "FirewallDecision";
CREATE POLICY tenant_isolation_firewall_decision ON "FirewallDecision"
  FOR ALL
  USING ("organisationId" = current_setting('app.current_organisation_id', true))
  WITH CHECK ("organisationId" = current_setting('app.current_organisation_id', true));

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "FirewallPolicy", "ClientReputation", "FirewallDecision" TO sentinel_app;
  END IF;
EXCEPTION WHEN insufficient_privilege THEN
  RAISE NOTICE 'Skipping sentinel_app grants due to insufficient_privilege';
END $$;
