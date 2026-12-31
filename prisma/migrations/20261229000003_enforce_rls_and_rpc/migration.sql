-- Enforce strict RLS on Membership + narrow SECURITY DEFINER RPC helpers for pre-tenant auth
-- Safe to run idempotently via CREATE OR REPLACE / DROP POLICY IF EXISTS.

-- 1. Enable & FORCE RLS on Membership (strict tenant isolation; no NULL bypass)
ALTER TABLE "Membership" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "Membership" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_membership ON "Membership";
CREATE POLICY tenant_isolation_membership ON "Membership"
  FOR ALL
  USING ("organisationId" = current_setting('app.current_organisation_id', true))
  WITH CHECK ("organisationId" = current_setting('app.current_organisation_id', true));

-- 2. Narrow SECURITY DEFINER helpers for pre-tenant authentication lookups
-- Allows EventSource and Membership tables to keep strict RLS (0 rows without tenant context)
-- while still authenticating an ingestion Bearer token hash or login/membership request.

CREATE OR REPLACE FUNCTION sentinel_lookup_active_source_by_hash(p_hash TEXT)
RETURNS TABLE (
  "id" TEXT,
  "name" TEXT,
  "type" TEXT,
  "organisationId" TEXT,
  "status" TEXT,
  "expiresAt" TIMESTAMP(3)
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT es."id", es."name", es."type", es."organisationId", es."status", es."expiresAt"
  FROM "EventSource" es
  WHERE es."apiKeyHash" = p_hash
  LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION sentinel_touch_event_source_heartbeat(p_source_id TEXT, p_ts TIMESTAMPTZ)
RETURNS VOID
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
AS $$
  UPDATE "EventSource"
  SET "lastHeartbeat" = p_ts, "updatedAt" = NOW()
  WHERE "id" = p_source_id;
$$;

CREATE OR REPLACE FUNCTION sentinel_verify_membership(p_user_id TEXT, p_org_id TEXT)
RETURNS TABLE (
  "userId" TEXT,
  "userEmail" TEXT,
  "userName" TEXT,
  "organisationId" TEXT,
  "organisationName" TEXT,
  "organisationSlug" TEXT,
  "role" TEXT
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT
    u."id" AS "userId",
    u."email" AS "userEmail",
    u."name" AS "userName",
    o."id" AS "organisationId",
    o."name" AS "organisationName",
    o."slug" AS "organisationSlug",
    m."role"::TEXT AS "role"
  FROM "Membership" m
  JOIN "User" u ON u."id" = m."userId"
  JOIN "Organisation" o ON o."id" = m."organisationId"
  WHERE m."userId" = p_user_id AND m."organisationId" = p_org_id
  LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION sentinel_list_memberships_for_user(p_user_id TEXT)
RETURNS TABLE (
  "organisationId" TEXT,
  "organisationName" TEXT,
  "organisationSlug" TEXT,
  "role" TEXT
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT
    o."id" AS "organisationId",
    o."name" AS "organisationName",
    o."slug" AS "organisationSlug",
    m."role"::TEXT AS "role"
  FROM "Membership" m
  JOIN "Organisation" o ON o."id" = m."organisationId"
  WHERE m."userId" = p_user_id
  ORDER BY m."createdAt" ASC;
$$;

CREATE OR REPLACE FUNCTION sentinel_has_any_admin()
RETURNS BOOLEAN
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT EXISTS (
    SELECT 1 FROM "Membership" WHERE "role" = 'ADMIN'::"Role"
  );
$$;

-- 3. Grant execute and data privileges to sentinel_app cleanly
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_app') THEN
    GRANT USAGE ON SCHEMA public TO sentinel_app;
    GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO sentinel_app;
    GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO sentinel_app;
    REVOKE UPDATE, DELETE ON "AuditRecord" FROM sentinel_app;
    GRANT SELECT, INSERT ON "AuditRecord" TO sentinel_app;
    GRANT EXECUTE ON FUNCTION sentinel_lookup_active_source_by_hash(TEXT) TO sentinel_app;
    GRANT EXECUTE ON FUNCTION sentinel_touch_event_source_heartbeat(TEXT, TIMESTAMPTZ) TO sentinel_app;
    GRANT EXECUTE ON FUNCTION sentinel_verify_membership(TEXT, TEXT) TO sentinel_app;
    GRANT EXECUTE ON FUNCTION sentinel_list_memberships_for_user(TEXT) TO sentinel_app;
    GRANT EXECUTE ON FUNCTION sentinel_has_any_admin() TO sentinel_app;
  END IF;
EXCEPTION WHEN insufficient_privilege THEN
  RAISE NOTICE 'Skipping sentinel_app privilege grant due to insufficient_privilege';
END $$;
