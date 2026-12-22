-- Phase B Additive Migration: Search Indexes, SavedSearch, CorrelationRule, ResponseAction, ResponseSettings + RLS

-- 1. Search Indexes on SecurityEvent
CREATE INDEX IF NOT EXISTS "SecurityEvent_organisationId_sourceIp_idx"
  ON "SecurityEvent"("organisationId", "sourceIp");
CREATE INDEX IF NOT EXISTS "SecurityEvent_organisationId_occurredAt_idx"
  ON "SecurityEvent"("organisationId", "occurredAt" DESC);
CREATE INDEX IF NOT EXISTS "SecurityEvent_organisationId_eventType_idx"
  ON "SecurityEvent"("organisationId", "eventType");

-- 2. SavedSearch (Per-user, Tenant-scoped)
CREATE TABLE IF NOT EXISTS "SavedSearch" (
  "id" TEXT PRIMARY KEY,
  "organisationId" TEXT NOT NULL REFERENCES "Organisation"("id") ON DELETE CASCADE,
  "userId" TEXT NOT NULL,
  "name" TEXT NOT NULL,
  "query" TEXT NOT NULL,
  "filters" JSONB,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS "SavedSearch_organisationId_userId_idx"
  ON "SavedSearch"("organisationId", "userId");

ALTER TABLE "SavedSearch" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "SavedSearch" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_saved_search ON "SavedSearch";
CREATE POLICY tenant_isolation_saved_search ON "SavedSearch"
  FOR ALL
  USING ("organisationId" = current_setting('app.current_organisation_id', true))
  WITH CHECK ("organisationId" = current_setting('app.current_organisation_id', true));

-- 3. CorrelationRule (Per-tenant JSON Rules + False-Positive Tracking)
CREATE TABLE IF NOT EXISTS "CorrelationRule" (
  "id" TEXT PRIMARY KEY,
  "organisationId" TEXT NOT NULL REFERENCES "Organisation"("id") ON DELETE CASCADE,
  "name" TEXT NOT NULL,
  "description" TEXT NOT NULL,
  "ruleType" TEXT NOT NULL,
  "definition" JSONB NOT NULL,
  "severity" "Severity" NOT NULL DEFAULT 'HIGH',
  "mitreTechnique" TEXT,
  "mitreTactic" TEXT,
  "enabled" BOOLEAN NOT NULL DEFAULT true,
  "isBuiltin" BOOLEAN NOT NULL DEFAULT false,
  "autoProposeAction" TEXT,
  "autoRun" BOOLEAN NOT NULL DEFAULT false,
  "falsePositiveCount" INTEGER NOT NULL DEFAULT 0,
  "triggeredCount" INTEGER NOT NULL DEFAULT 0,
  "createdById" TEXT,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS "CorrelationRule_organisationId_enabled_idx"
  ON "CorrelationRule"("organisationId", "enabled");

ALTER TABLE "CorrelationRule" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "CorrelationRule" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_correlation_rule ON "CorrelationRule";
CREATE POLICY tenant_isolation_correlation_rule ON "CorrelationRule"
  FOR ALL
  USING ("organisationId" = current_setting('app.current_organisation_id', true))
  WITH CHECK ("organisationId" = current_setting('app.current_organisation_id', true));

-- 4. ResponseAction (SOAR-lite)
CREATE TABLE IF NOT EXISTS "ResponseAction" (
  "id" TEXT PRIMARY KEY,
  "organisationId" TEXT NOT NULL REFERENCES "Organisation"("id") ON DELETE CASCADE,
  "alertId" TEXT,
  "ruleId" TEXT,
  "actionType" TEXT NOT NULL,
  "target" TEXT NOT NULL,
  "payload" JSONB,
  "status" TEXT NOT NULL,
  "autoRun" BOOLEAN NOT NULL DEFAULT false,
  "proposedById" TEXT,
  "approvedById" TEXT,
  "expiresAt" TIMESTAMP(3),
  "executedAt" TIMESTAMP(3),
  "resultSummary" TEXT,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS "ResponseAction_organisationId_status_idx"
  ON "ResponseAction"("organisationId", "status");
CREATE INDEX IF NOT EXISTS "ResponseAction_expiresAt_idx"
  ON "ResponseAction"("expiresAt");

ALTER TABLE "ResponseAction" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "ResponseAction" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_response_action ON "ResponseAction";
CREATE POLICY tenant_isolation_response_action ON "ResponseAction"
  FOR ALL
  USING ("organisationId" = current_setting('app.current_organisation_id', true))
  WITH CHECK ("organisationId" = current_setting('app.current_organisation_id', true));

-- 5. ResponseSettings (Kill switch, Dry run, Duration & Rate Cap)
CREATE TABLE IF NOT EXISTS "ResponseSettings" (
  "id" TEXT PRIMARY KEY,
  "organisationId" TEXT NOT NULL UNIQUE REFERENCES "Organisation"("id") ON DELETE CASCADE,
  "killSwitchEnabled" BOOLEAN NOT NULL DEFAULT false,
  "dryRunMode" BOOLEAN NOT NULL DEFAULT false,
  "maxBlockDurationHours" INTEGER NOT NULL DEFAULT 24,
  "autoActionMaxPerHour" INTEGER NOT NULL DEFAULT 10,
  "webhookUrl" TEXT,
  "revokeWebhookUrl" TEXT,
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);

ALTER TABLE "ResponseSettings" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "ResponseSettings" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_response_settings ON "ResponseSettings";
CREATE POLICY tenant_isolation_response_settings ON "ResponseSettings"
  FOR ALL
  USING ("organisationId" = current_setting('app.current_organisation_id', true))
  WITH CHECK ("organisationId" = current_setting('app.current_organisation_id', true));
