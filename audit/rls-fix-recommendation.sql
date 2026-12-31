-- ==============================================================================
-- RECOMMENDED PRODUCTION FIX: NON-OWNER APP ROLE + COMPLETE FORCE RLS
-- DO NOT RUN BLINDLY WITHOUT CREATING / STORING A STRONG APP ROLE PASSWORD
-- IN YOUR SECRET MANAGER FIRST.
-- ==============================================================================
-- Audit Findings on Neon Test Branch:
-- 1. `DATABASE_URL` currently connects as `neondb_owner`, which owns every table
--    AND has `rolbypassrls = true` (`BYPASSRLS`). PostgreSQL skips ALL RLS checks
--    for roles with BYPASSRLS even when `FORCE ROW LEVEL SECURITY` is enabled.
-- 2. The `"Membership"` table had RLS disabled (`rls_enabled = false`, `NONE`).
-- 3. App queries in `src/` do not currently execute `SET LOCAL app.current_organisation_id`
--    inside a database transaction wrapper before querying tenant-scoped tables.
-- ==============================================================================

-- Step 1: Create a dedicated non-owner, NOBYPASSRLS application role
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_app') THEN
    CREATE ROLE sentinel_app WITH LOGIN PASSWORD '<REPLACE_WITH_STRONG_RANDOM_PASSWORD>';
  ELSE
    ALTER ROLE sentinel_app WITH LOGIN PASSWORD '<REPLACE_WITH_STRONG_RANDOM_PASSWORD>';
  END IF;
END $$;

-- Step 2: Grant minimal schema/data privileges to `sentinel_app`
-- (Tables stay owned by `neondb_owner` so DDL migrations run only under DIRECT_URL)
GRANT USAGE ON SCHEMA public TO sentinel_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO sentinel_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO sentinel_app;
ALTER DEFAULT PRIVILEGES FOR ROLE neondb_owner IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO sentinel_app;

-- Step 3: Enforce append-only AuditRecord privileges for `sentinel_app`
REVOKE UPDATE, DELETE ON "AuditRecord" FROM sentinel_app;
GRANT SELECT, INSERT ON "AuditRecord" TO sentinel_app;

-- Step 4: Add missing RLS + FORCE ROW LEVEL SECURITY to `"Membership"`
ALTER TABLE "Membership" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "Membership" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_membership ON "Membership";
CREATE POLICY tenant_isolation_membership ON "Membership"
  FOR ALL
  USING (
    current_setting('app.current_organisation_id', true) IS NULL
    OR current_setting('app.current_organisation_id', true) = ''
    OR "organisationId" = current_setting('app.current_organisation_id', true)
  )
  WITH CHECK ("organisationId" = current_setting('app.current_organisation_id', true));

-- Step 5: Ensure FORCE ROW LEVEL SECURITY on all remaining tenant tables
ALTER TABLE "SecurityEvent" FORCE ROW LEVEL SECURITY;
ALTER TABLE "SecurityAlert" FORCE ROW LEVEL SECURITY;
ALTER TABLE "EventSource" FORCE ROW LEVEL SECURITY;
ALTER TABLE "AlertNote" FORCE ROW LEVEL SECURITY;
ALTER TABLE "AuditRecord" FORCE ROW LEVEL SECURITY;
ALTER TABLE "NotificationConfig" FORCE ROW LEVEL SECURITY;
ALTER TABLE "NotificationDelivery" FORCE ROW LEVEL SECURITY;
ALTER TABLE "TenantDetectionConfig" FORCE ROW LEVEL SECURITY;
ALTER TABLE "Honeytoken" FORCE ROW LEVEL SECURITY;
ALTER TABLE "IpListEntry" FORCE ROW LEVEL SECURITY;
ALTER TABLE "IpEnrichmentCache" FORCE ROW LEVEL SECURITY;
ALTER TABLE "SavedSearch" FORCE ROW LEVEL SECURITY;
ALTER TABLE "CorrelationRule" FORCE ROW LEVEL SECURITY;
ALTER TABLE "ResponseAction" FORCE ROW LEVEL SECURITY;
ALTER TABLE "ResponseSettings" FORCE ROW LEVEL SECURITY;

-- Step 6 (Application Runtime Requirement):
-- 1. Point runtime `DATABASE_URL` to `postgresql://sentinel_app:<STRONG_PASSWORD>@ep-...neon.tech/neondb?...`
--    while keeping `DIRECT_URL` as `neondb_owner` solely for `prisma migrate deploy`.
-- 2. Wrap tenant queries/writes in `prisma.$transaction`:
--    await tx.$executeRaw`SELECT set_config('app.current_organisation_id', orgId, true)`;
