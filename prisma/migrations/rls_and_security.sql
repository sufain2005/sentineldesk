-- ==============================================================================
-- SENTINEL DESK: DATABASE SECURITY, RLS & LEAST-PRIVILEGE ROLE SETUP
-- ==============================================================================
-- This SQL script establishes defense-in-depth isolation at the PostgreSQL engine level:
-- 1. Limited-Permission Application User ('sentinel_app')
-- 2. Row Level Security (RLS) on all tenant-scoped tables
-- 3. Tenant context session parameter enforcement ('app.current_organisation_id')
-- ==============================================================================

-- 1. CREATE A DEDICATED, LEAST-PRIVILEGED APPLICATION ROLE
-- The web application NEVER connects as a superuser ('postgres') in production.
-- 'sentinel_app' can only read/write data; it cannot alter schemas, drop tables, or bypass RLS.
DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'sentinel_app') THEN
    CREATE ROLE sentinel_app WITH LOGIN PASSWORD 'change_this_to_a_strong_password_in_prod';
  END IF;
END $$;

-- Grant schema usage
GRANT USAGE ON SCHEMA public TO sentinel_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO sentinel_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO sentinel_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO sentinel_app;

-- 2. ENABLE ROW LEVEL SECURITY (RLS) ON TENANT TABLES
ALTER TABLE "SecurityEvent" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "SecurityAlert" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "EventSource" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "AlertNote" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "AuditRecord" ENABLE ROW LEVEL SECURITY;

-- Ensure RLS is enforced even if table owner runs queries (FORCE)
ALTER TABLE "SecurityEvent" FORCE ROW LEVEL SECURITY;
ALTER TABLE "SecurityAlert" FORCE ROW LEVEL SECURITY;
ALTER TABLE "EventSource" FORCE ROW LEVEL SECURITY;
ALTER TABLE "AlertNote" FORCE ROW LEVEL SECURITY;
ALTER TABLE "AuditRecord" FORCE ROW LEVEL SECURITY;

-- 3. DEFINE ISOLATION POLICIES USING PostgreSQL SESSION CONTEXT
-- When a backend worker or request runs a query, it executes:
-- SET LOCAL app.current_organisation_id = 'org_acme_corp';
-- The policy below guarantees the database engine rejects any row belonging to other orgs.

-- SecurityEvent Policy
DROP POLICY IF EXISTS tenant_isolation_events ON "SecurityEvent";
CREATE POLICY tenant_isolation_events ON "SecurityEvent"
  FOR ALL
  USING (
    "organisationId" = current_setting('app.current_organisation_id', true)
  )
  WITH CHECK (
    "organisationId" = current_setting('app.current_organisation_id', true)
  );

-- SecurityAlert Policy
DROP POLICY IF EXISTS tenant_isolation_alerts ON "SecurityAlert";
CREATE POLICY tenant_isolation_alerts ON "SecurityAlert"
  FOR ALL
  USING (
    "organisationId" = current_setting('app.current_organisation_id', true)
  )
  WITH CHECK (
    "organisationId" = current_setting('app.current_organisation_id', true)
  );

-- EventSource Policy
DROP POLICY IF EXISTS tenant_isolation_sources ON "EventSource";
CREATE POLICY tenant_isolation_sources ON "EventSource"
  FOR ALL
  USING (
    "organisationId" = current_setting('app.current_organisation_id', true)
  )
  WITH CHECK (
    "organisationId" = current_setting('app.current_organisation_id', true)
  );

-- AlertNote Policy
DROP POLICY IF EXISTS tenant_isolation_notes ON "AlertNote";
CREATE POLICY tenant_isolation_notes ON "AlertNote"
  FOR ALL
  USING (
    "organisationId" = current_setting('app.current_organisation_id', true)
  )
  WITH CHECK (
    "organisationId" = current_setting('app.current_organisation_id', true)
  );

-- AuditRecord Policy (Append-only / Select-only)
DROP POLICY IF EXISTS tenant_isolation_audit ON "AuditRecord";
CREATE POLICY tenant_isolation_audit ON "AuditRecord"
  FOR ALL
  USING (
    "organisationId" = current_setting('app.current_organisation_id', true)
  )
  WITH CHECK (
    "organisationId" = current_setting('app.current_organisation_id', true)
  );

-- ==============================================================================
-- 4. CONCURRENCY SAFETY: SINGLE OPEN ALERT PER MATCHING GROUP (STAGE 5)
-- ==============================================================================
-- Guarantees that concurrent requests cannot spawn duplicate OPEN or INVESTIGATING
-- alerts for the same organisation, targeted account, and event source.
CREATE UNIQUE INDEX IF NOT EXISTS "unique_open_alert_per_group"
  ON "SecurityAlert" ("organisationId", "account", "source")
  WHERE status IN ('OPEN', 'INVESTIGATING');

-- ==============================================================================
-- 5. APPEND-ONLY, TAMPER-EVIDENT AUDIT HISTORY & OWASP PROTECTION (STAGE 6)
-- ==============================================================================
-- NOTE ON IMMUTABILITY: An ordinary database administrator (DBA) can modify or
-- delete database rows unless independent WORM (Write Once Read Many) storage or
-- an external log vault is used. We label this "append-only, tamper-evident audit history".
--
-- 1. REVOKE UPDATE & DELETE from application role
REVOKE UPDATE, DELETE ON "AuditRecord" FROM sentinel_app;
GRANT SELECT, INSERT ON "AuditRecord" TO sentinel_app;

-- 2. HARD PREVENT UPDATE OR DELETE ON AUDIT RECORDS VIA DATABASE TRIGGER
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

-- 3. OWASP LOG PROTECTION AND RETENTION POLICY
-- - Unauthorized Alteration: Blocked via Postgres trigger + revoked permissions + SHA-256 hash chains.
-- - Secret Exclusion: Passwords, tokens, and credentials are redacted prior to audit writes.
-- - Retention & Disposal: Standard policy retains audit history for 365 days online,
--   followed by signed export to cold storage with cryptographic verification before disposal.
-- ==============================================================================
