-- Additive Adaptive Firewall Phase 3 Migration
-- 1. Allow global tarpit concurrency lease keys in StateCounter alongside tenant-isolated keys.
-- 2. Add narrow SECURITY DEFINER lookup for canary API key hashes (used when an attacker presents
--    a decoy canary token directly as a Bearer credential before tenant context is known).

DROP POLICY IF EXISTS sentinel_state_counter_isolation ON "StateCounter";
CREATE POLICY sentinel_state_counter_isolation ON "StateCounter"
  FOR ALL
  USING (
    current_setting('app.current_organisation_id', true) IS NULL
    OR current_setting('app.current_organisation_id', true) = ''
    OR "bucketKey" LIKE '%' || current_setting('app.current_organisation_id', true) || '%'
    OR "bucketKey" = 'idempotency'
    OR "bucketKey" LIKE 'fw:tarpit:global%'
  )
  WITH CHECK (true);

CREATE OR REPLACE FUNCTION sentinel_lookup_honeytoken_by_key_hash(p_hash TEXT)
RETURNS TABLE (
  "id" TEXT,
  "organisationId" TEXT,
  "label" TEXT,
  "type" TEXT,
  "keyPrefix" TEXT
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT ht."id", ht."organisationId", ht."label", ht."type", ht."keyPrefix"
  FROM "Honeytoken" ht
  WHERE ht."keyHash" = p_hash
  LIMIT 1;
$$;
