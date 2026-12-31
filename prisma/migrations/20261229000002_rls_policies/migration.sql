-- Idempotent RLS, Role, Index & Append-Only Audit Trigger Migration
-- Copied from prisma/migrations/rls_and_security.sql, phase_a_production.sql, and phase_b_week2.sql
-- Safe to apply multiple times (IF NOT EXISTS / DROP POLICY IF EXISTS / DROP TRIGGER IF EXISTS).

-- 1. Least-privileged application role (gracefully handles managed Postgres roles lacking CREATEROLE)
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_app') THEN
    CREATE ROLE sentinel_app WITH NOLOGIN;
  END IF;
EXCEPTION WHEN insufficient_privilege THEN
  RAISE NOTICE 'Skipping CREATE ROLE sentinel_app due to insufficient_privilege';
END $$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_app') THEN
    GRANT USAGE ON SCHEMA public TO sentinel_app;
    GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO sentinel_app;
    GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO sentinel_app;
    ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO sentinel_app;
    REVOKE UPDATE, DELETE ON "AuditRecord" FROM sentinel_app;
    GRANT SELECT, INSERT ON "AuditRecord" TO sentinel_app;
  END IF;
EXCEPTION WHEN insufficient_privilege THEN
  RAISE NOTICE 'Skipping sentinel_app grants due to insufficient_privilege';
END $$;

-- 2. Partial Unique Index (single open/investigating alert per org + rule + account + source)
DROP INDEX IF EXISTS "unique_open_alert_per_group";
CREATE UNIQUE INDEX IF NOT EXISTS "unique_open_alert_per_rule_group"
  ON "SecurityAlert" ("organisationId", "detectionRule", "account", "source")
  WHERE status IN ('OPEN', 'INVESTIGATING');

-- 3. Phase B Search Indexes (idempotent)
CREATE INDEX IF NOT EXISTS "SecurityEvent_organisationId_sourceIp_idx"
  ON "SecurityEvent"("organisationId", "sourceIp");
CREATE INDEX IF NOT EXISTS "SecurityEvent_organisationId_occurredAt_idx"
  ON "SecurityEvent"("organisationId", "occurredAt" DESC);
CREATE INDEX IF NOT EXISTS "SecurityEvent_organisationId_eventType_idx"
  ON "SecurityEvent"("organisationId", "eventType");

-- 4. Stage 2-6 Core Tenant Table RLS Policies
ALTER TABLE "SecurityEvent" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "SecurityEvent" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_events ON "SecurityEvent";
CREATE POLICY tenant_isolation_events ON "SecurityEvent"
  FOR ALL
  USING ("organisationId" = current_setting('app.current_organisation_id', true))
  WITH CHECK ("organisationId" = current_setting('app.current_organisation_id', true));

ALTER TABLE "SecurityAlert" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "SecurityAlert" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_alerts ON "SecurityAlert";
CREATE POLICY tenant_isolation_alerts ON "SecurityAlert"
  FOR ALL
  USING ("organisationId" = current_setting('app.current_organisation_id', true))
  WITH CHECK ("organisationId" = current_setting('app.current_organisation_id', true));

ALTER TABLE "EventSource" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "EventSource" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_sources ON "EventSource";
CREATE POLICY tenant_isolation_sources ON "EventSource"
  FOR ALL
  USING ("organisationId" = current_setting('app.current_organisation_id', true))
  WITH CHECK ("organisationId" = current_setting('app.current_organisation_id', true));

ALTER TABLE "AlertNote" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "AlertNote" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_notes ON "AlertNote";
CREATE POLICY tenant_isolation_notes ON "AlertNote"
  FOR ALL
  USING ("organisationId" = current_setting('app.current_organisation_id', true))
  WITH CHECK ("organisationId" = current_setting('app.current_organisation_id', true));

ALTER TABLE "AuditRecord" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "AuditRecord" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_audit ON "AuditRecord";
CREATE POLICY tenant_isolation_audit ON "AuditRecord"
  FOR ALL
  USING ("organisationId" = current_setting('app.current_organisation_id', true))
  WITH CHECK ("organisationId" = current_setting('app.current_organisation_id', true));

-- 5. Stage 7, Week 1 & Phase A Tenant Table RLS Policies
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

-- 6. Phase B Tenant Table RLS Policies
ALTER TABLE "SavedSearch" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "SavedSearch" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_saved_search ON "SavedSearch";
CREATE POLICY tenant_isolation_saved_search ON "SavedSearch"
  FOR ALL
  USING ("organisationId" = current_setting('app.current_organisation_id', true))
  WITH CHECK ("organisationId" = current_setting('app.current_organisation_id', true));

ALTER TABLE "CorrelationRule" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "CorrelationRule" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_correlation_rule ON "CorrelationRule";
CREATE POLICY tenant_isolation_correlation_rule ON "CorrelationRule"
  FOR ALL
  USING ("organisationId" = current_setting('app.current_organisation_id', true))
  WITH CHECK ("organisationId" = current_setting('app.current_organisation_id', true));

ALTER TABLE "ResponseAction" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "ResponseAction" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_response_action ON "ResponseAction";
CREATE POLICY tenant_isolation_response_action ON "ResponseAction"
  FOR ALL
  USING ("organisationId" = current_setting('app.current_organisation_id', true))
  WITH CHECK ("organisationId" = current_setting('app.current_organisation_id', true));

ALTER TABLE "ResponseSettings" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "ResponseSettings" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_response_settings ON "ResponseSettings";
CREATE POLICY tenant_isolation_response_settings ON "ResponseSettings"
  FOR ALL
  USING ("organisationId" = current_setting('app.current_organisation_id', true))
  WITH CHECK ("organisationId" = current_setting('app.current_organisation_id', true));

-- 7. Append-Only AuditRecord Anti-Tampering Trigger
CREATE OR REPLACE FUNCTION prevent_audit_record_tampering()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'SECURITY POLICY VIOLATION: AuditRecord is strictly append-only. Modification and deletion are prohibited.';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_prevent_audit_tampering ON "AuditRecord";
CREATE TRIGGER trg_prevent_audit_tampering
  BEFORE UPDATE OR DELETE ON "AuditRecord"
  FOR EACH ROW
  EXECUTE FUNCTION prevent_audit_record_tampering();
