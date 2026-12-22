-- Phase A Additive Production Migration & Complete RLS Policies
-- Safe for PostgreSQL / Neon / Supabase deployments.

-- 1. Common Event Schema & Enrichment optional columns on SecurityEvent
ALTER TABLE "SecurityEvent"
  ADD COLUMN IF NOT EXISTS "httpMethod" TEXT,
  ADD COLUMN IF NOT EXISTS "httpPath" TEXT,
  ADD COLUMN IF NOT EXISTS "httpStatus" INTEGER,
  ADD COLUMN IF NOT EXISTS "geoCountry" TEXT,
  ADD COLUMN IF NOT EXISTS "asn" TEXT,
  ADD COLUMN IF NOT EXISTS "enrichmentJson" JSONB;

-- 2. IP Enrichment Cache (tenant-scoped with TTL)
CREATE TABLE IF NOT EXISTS "IpEnrichmentCache" (
  "id" TEXT PRIMARY KEY,
  "organisationId" TEXT NOT NULL,
  "ipAddress" TEXT NOT NULL,
  "country" TEXT,
  "asn" TEXT,
  "asOrg" TEXT,
  "reputationScore" INTEGER,
  "provider" TEXT NOT NULL,
  "rawSummary" JSONB,
  "fetchedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "expiresAt" TIMESTAMP(3) NOT NULL,
  UNIQUE("organisationId", "ipAddress")
);
CREATE INDEX IF NOT EXISTS "IpEnrichmentCache_expiresAt_idx" ON "IpEnrichmentCache"("expiresAt");

-- 3. DB-Backed Serverless Rate Limit Buckets
CREATE TABLE IF NOT EXISTS "RateLimitBucket" (
  "key" TEXT PRIMARY KEY,
  "count" INTEGER NOT NULL DEFAULT 1,
  "windowStart" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "expiresAt" TIMESTAMP(3) NOT NULL
);
CREATE INDEX IF NOT EXISTS "RateLimitBucket_expiresAt_idx" ON "RateLimitBucket"("expiresAt");

-- 4. Update Partial Unique Index on SecurityAlert to include detectionRule
-- Prevents collisions between distinct detectors targeting the same IP in Postgres
DROP INDEX IF EXISTS "unique_open_alert_per_group";
CREATE UNIQUE INDEX IF NOT EXISTS "unique_open_alert_per_rule_group"
  ON "SecurityAlert" ("organisationId", "detectionRule", "account", "source")
  WHERE status IN ('OPEN', 'INVESTIGATING');

-- 5. Enable & Force Row-Level Security (RLS) on all Week 1 & Phase A tenant tables
ALTER TABLE "NotificationConfig" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "NotificationConfig" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_notification_config ON "NotificationConfig";
CREATE POLICY tenant_isolation_notification_config ON "NotificationConfig"
  FOR ALL
  USING ("organisationId" = current_setting('app.current_organisation_id', true))
  WITH CHECK ("organisationId" = current_setting('app.current_organisation_id', true));

ALTER TABLE "NotificationDelivery" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "NotificationDelivery" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_notification_delivery ON "NotificationDelivery";
CREATE POLICY tenant_isolation_notification_delivery ON "NotificationDelivery"
  FOR ALL
  USING ("organisationId" = current_setting('app.current_organisation_id', true))
  WITH CHECK ("organisationId" = current_setting('app.current_organisation_id', true));

ALTER TABLE "TenantDetectionConfig" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "TenantDetectionConfig" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_detection_config ON "TenantDetectionConfig";
CREATE POLICY tenant_isolation_detection_config ON "TenantDetectionConfig"
  FOR ALL
  USING ("organisationId" = current_setting('app.current_organisation_id', true))
  WITH CHECK ("organisationId" = current_setting('app.current_organisation_id', true));

ALTER TABLE "Honeytoken" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "Honeytoken" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_honeytoken ON "Honeytoken";
CREATE POLICY tenant_isolation_honeytoken ON "Honeytoken"
  FOR ALL
  USING ("organisationId" = current_setting('app.current_organisation_id', true))
  WITH CHECK ("organisationId" = current_setting('app.current_organisation_id', true));

ALTER TABLE "IpListEntry" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "IpListEntry" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_ip_list ON "IpListEntry";
CREATE POLICY tenant_isolation_ip_list ON "IpListEntry"
  FOR ALL
  USING ("organisationId" = current_setting('app.current_organisation_id', true))
  WITH CHECK ("organisationId" = current_setting('app.current_organisation_id', true));

ALTER TABLE "IpEnrichmentCache" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "IpEnrichmentCache" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_ip_enrichment_cache ON "IpEnrichmentCache";
CREATE POLICY tenant_isolation_ip_enrichment_cache ON "IpEnrichmentCache"
  FOR ALL
  USING ("organisationId" = current_setting('app.current_organisation_id', true))
  WITH CHECK ("organisationId" = current_setting('app.current_organisation_id', true));

-- StateCounter & RateLimitBucket carry composite/scoped bucket keys (RLS enabled with app policy)
ALTER TABLE "StateCounter" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "StateCounter" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS sentinel_state_counter_isolation ON "StateCounter";
CREATE POLICY sentinel_state_counter_isolation ON "StateCounter"
  FOR ALL
  USING (
    current_setting('app.current_organisation_id', true) IS NULL
    OR current_setting('app.current_organisation_id', true) = ''
    OR "bucketKey" LIKE '%' || current_setting('app.current_organisation_id', true) || '%'
    OR "bucketKey" = 'idempotency'
  )
  WITH CHECK (true);

ALTER TABLE "RateLimitBucket" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "RateLimitBucket" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS sentinel_rate_limit_access ON "RateLimitBucket";
CREATE POLICY sentinel_rate_limit_access ON "RateLimitBucket"
  FOR ALL
  USING (
    current_setting('app.current_organisation_id', true) IS NULL
    OR current_setting('app.current_organisation_id', true) = ''
    OR "key" LIKE '%' || current_setting('app.current_organisation_id', true) || '%'
    OR "key" LIKE 'login:%'
    OR "key" LIKE 'auth:%'
    OR "key" LIKE 'ingest:ip:%'
  )
  WITH CHECK (true);
