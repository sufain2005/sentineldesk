-- Additive Adaptive Firewall Phase 2 Migration: FirewallChallenge with strict RLS
-- Idempotent: safe to run multiple times.

CREATE TABLE IF NOT EXISTS "FirewallChallenge" (
  "id" TEXT NOT NULL,
  "organisationId" TEXT NOT NULL,
  "ipAddress" TEXT NOT NULL,
  "uaHash" TEXT NOT NULL,
  "bindingHash" TEXT NOT NULL,
  "challengeType" TEXT NOT NULL,
  "difficulty" INTEGER NOT NULL DEFAULT 4,
  "salt" TEXT NOT NULL,
  "promptText" TEXT NOT NULL,
  "altPromptText" TEXT NOT NULL,
  "answerHash" TEXT NOT NULL,
  "minSolveMs" INTEGER NOT NULL DEFAULT 500,
  "attempts" INTEGER NOT NULL DEFAULT 0,
  "maxAttempts" INTEGER NOT NULL DEFAULT 3,
  "cooldownUntil" TIMESTAMP(3),
  "issuedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "expiresAt" TIMESTAMP(3) NOT NULL,
  "usedAt" TIMESTAMP(3),
  "passed" BOOLEAN NOT NULL DEFAULT false,
  CONSTRAINT "FirewallChallenge_pkey" PRIMARY KEY ("id")
);

CREATE INDEX IF NOT EXISTS "FirewallChallenge_organisationId_expiresAt_idx"
  ON "FirewallChallenge"("organisationId", "expiresAt");
CREATE INDEX IF NOT EXISTS "FirewallChallenge_organisationId_bindingHash_issuedAt_idx"
  ON "FirewallChallenge"("organisationId", "bindingHash", "issuedAt" DESC);

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'FirewallChallenge_organisationId_fkey') THEN
    ALTER TABLE "FirewallChallenge"
      ADD CONSTRAINT "FirewallChallenge_organisationId_fkey"
      FOREIGN KEY ("organisationId") REFERENCES "Organisation"("id") ON DELETE CASCADE ON UPDATE CASCADE;
  END IF;
END $$;

ALTER TABLE "FirewallChallenge" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "FirewallChallenge" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_firewall_challenge ON "FirewallChallenge";
CREATE POLICY tenant_isolation_firewall_challenge ON "FirewallChallenge"
  FOR ALL
  USING ("organisationId" = current_setting('app.current_organisation_id', true))
  WITH CHECK ("organisationId" = current_setting('app.current_organisation_id', true));

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "FirewallChallenge" TO sentinel_app;
  END IF;
EXCEPTION WHEN insufficient_privilege THEN
  RAISE NOTICE 'Skipping sentinel_app grants due to insufficient_privilege';
END $$;
