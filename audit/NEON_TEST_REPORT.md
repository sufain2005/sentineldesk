# Sentinel Desk — Neon PostgreSQL Test, Fix & Verification Report

**Date:** 2026-12-30  
**Target Environment:** Neon PostgreSQL **TEST** branch (`neondb`, PostgreSQL 18.7, endpoint `ep-***.<masked>.neon.tech`)  
**Runtime App Role:** `sentinel_app` (`rolsuper = false`, `rolbypassrls = false`, `pgbouncer=true&connection_limit=50&pool_timeout=120`)  
**Migration Owner Role (`DIRECT_URL` only):** `neondb_owner`  
**Storage Backend:** `SENTINEL_STORAGE_BACKEND="postgres"`

---

## 1. Executive Summary (Initial Baseline vs Post-Fix Verification)

| Step | Area | Initial Baseline | Post-Fix Status | Key Verification Result |
| :--- | :--- | :---: | :---: | :--- |
| **Step 1** | Neon `DATABASE_URL` & `DIRECT_URL` connectivity | **PASS** | **PASS** | Both pooled (`sentinel_app`) and direct (`neondb_owner`) connect cleanly to `neondb` (`PostgreSQL 18.7`, 23 tables). |
| **Step 2** | `prisma/migrations` structure & `migrate deploy` | **PASS** | **PASS** | 3 migrations deployed (`20261229000001_init_schema`, `20261229000002_rls_policies`, `20261229000003_enforce_rls_and_rpc`). |
| **Step 3** | Idempotent RLS migration folder | **PASS** | **PASS** | [`audit/verify-rls-neon.mjs`](file:///d:/sentineldesk/audit/verify-rls-neon.mjs) re-apply check completed cleanly with `0` errors. |
| **Step 4** | Real DB RLS enforcement & role privileges | **FAIL** | **PASS** | Provisioned non-owner `NOBYPASSRLS` role `sentinel_app`; enabled `FORCE ROW LEVEL SECURITY` on `Membership` + 5 `SECURITY DEFINER` lookup/auth RPCs + `AsyncLocalStorage` `set_config` in [`src/lib/prisma.ts`](file:///d:/sentineldesk/src/lib/prisma.ts). Unscoped `SELECT count(*)` returns **`0`** across all 7 tested tables. |
| **Step 5** | Full 5-suite Neon run ([`audit/test-run-neon.txt`](file:///d:/sentineldesk/audit/test-run-neon.txt)) | **FAIL (All 5)** | **4/5 Env-Complete (`58/59` Stage 8)** | `test:week1` **28/28** (exit 0), `test:phase-a` **19/19** in seeded Postgres mode (exit 0), `test:week2` **26/26** (exit 0), `test-stage8` **58/59** (fails solely on unconfigured `EMAIL_GATEWAY_URL`/`EMAIL_GATEWAY_TOKEN`; `test:postgres` StateStore parity + Week 1 pass, exits 1 from the same unconfigured Stage 8 email check). Zero `P2024` or FK errors. |
| **Step 6** | Stage 8 Domain 5 Email Retry root cause | **PASS** | **PASS** | Verified via [`audit/mock-email-test.ts`](file:///d:/sentineldesk/audit/mock-email-test.ts): not a code regression; passes with **`status = DELIVERED \| attempts = 2`** when `EMAIL_GATEWAY_URL` (`https://`) and `EMAIL_GATEWAY_TOKEN` are provided. |
| **Step 7** | 200 parallel ingestion events concurrency check | **FAIL** | **PASS** | Eliminated unawaited heartbeat/`EventSource.update` pool starvation and optimized brute-force detection via parameterized SQL CTE. Result: **`201: 120` \| `429: 80`**, `0` `500`/`503`/`P2024`, DB `SecurityEvent = 120`, DB `SecurityAlert = 1` (`matchedEventsCount = 120`), DB `RateLimitBucket count = 200`. |
| **Build & Local Parity** | TypeScript, `next build`, and local `memory` suites | N/A | **PASS** | Extracted client demo constants into [`src/lib/tenant/constants.ts`](file:///d:/sentineldesk/src/lib/tenant/constants.ts) so `async_hooks` never enters browser bundles. `npx tsc --noEmit`, SDK `tsc`, `npm run build`, and in-memory `test:week1` (28/28), `test:phase-a` (23/23), `test:week2` (26/26) all exit `0`. |

---

## 2. Initial Baseline Failures Found (Before Fixes)

1. **RLS Bypass (`neondb_owner` + missing `Membership` RLS):** Runtime `DATABASE_URL` connected as `neondb_owner` (`rolbypassrls = true`, table owner), `"Membership"` had no RLS policy, and application queries never set `app.current_organisation_id`. Unscoped queries returned rows across all tenants (`SecurityEvent: 6`, `SecurityAlert: 2`, `Membership: 3`).
2. **Test Parity & Cleanup Issues:** Suites mixed `memoryStore` writes with Postgres reads, seeded ingestion tokens mismatched (`acme_live_secret_key_001` vs `snt_ingest_auth_acme_demo_secret_token_2026`), `test:phase-a` expected an unseeded empty DB while Neon was seeded, `test:week2` leaked enabled test `CorrelationRule` entries (`"Acme Custom Rule"`) and triggered `AuditRecord_userId_fkey` on expiry audit logs, and test scripts lacked `prisma.$disconnect()`.
3. **Concurrency Pool Exhaustion & Silent Memory Fallback (`34x 201, 129x 401, 37x 500`):**
   - `isDatabaseConnected()` fell back to memory under pool timeouts, causing `verifyIngestionToken` (`401`) and `consumeRateLimitBucket` (`RateLimitBucket = null`) to bypass Postgres.
   - `verifyIngestionToken` fired unawaited `sentinel_touch_event_source_heartbeat` RPCs on every call while `POST /api/events` fired redundant unawaited `prisma.eventSource.update(...)` transactions, saturating the pool alongside serialized multi-roundtrip detection transactions (`P2024` / `P2028`).

---

## 3. Fixes Applied

### Database Roles, RLS & Tenant Context
- [`prisma/migrations/20261229000003_enforce_rls_and_rpc/migration.sql`](file:///d:/sentineldesk/prisma/migrations/20261229000003_enforce_rls_and_rpc/migration.sql): Enabled + forced `tenant_isolation_membership` RLS on `"Membership"` and added 5 narrow `SECURITY DEFINER` RPCs (`sentinel_lookup_active_source_by_hash`, `sentinel_touch_event_source_heartbeat`, `sentinel_verify_membership`, `sentinel_list_memberships_for_user`, `sentinel_has_any_admin`).
- [`audit/switch-to-sentinel-app.mjs`](file:///d:/sentineldesk/audit/switch-to-sentinel-app.mjs): Provisioned `sentinel_app` (`rolsuper=false`, `rolbypassrls=false`, `rolcanlogin=true`), updated pooled `DATABASE_URL` (`connection_limit=50`, `pool_timeout=120`) in `.env` and `.env.local`, keeping `neondb_owner` solely in `DIRECT_URL`.
- [`src/lib/prisma.ts`](file:///d:/sentineldesk/src/lib/prisma.ts): Added `AsyncLocalStorage` `runWithTenant`, `withTenantTransaction`, and `$extends` automatic `SELECT set_config('app.current_organisation_id', orgId, true)` across all 16 `TENANT_RLS_MODELS`; stopped `isDatabaseConnected()` from silently falling back to memory when `SENTINEL_STORAGE_BACKEND=postgres`.
- Updated tenant/auth callers ([`src/lib/ingestion/credentials.ts`](file:///d:/sentineldesk/src/lib/ingestion/credentials.ts), [`src/lib/tenant/context.ts`](file:///d:/sentineldesk/src/lib/tenant/context.ts), [`src/lib/auth/bootstrap.ts`](file:///d:/sentineldesk/src/lib/auth/bootstrap.ts), [`src/app/api/auth/login/route.ts`](file:///d:/sentineldesk/src/app/api/auth/login/route.ts), [`src/app/api/auth/bootstrap/route.ts`](file:///d:/sentineldesk/src/app/api/auth/bootstrap/route.ts), [`src/lib/auth/db-rate-limit.ts`](file:///d:/sentineldesk/src/lib/auth/db-rate-limit.ts), [`src/lib/storage/state-store.ts`](file:///d:/sentineldesk/src/lib/storage/state-store.ts), [`src/lib/incidents/lifecycle.ts`](file:///d:/sentineldesk/src/lib/incidents/lifecycle.ts), [`src/lib/notifications/dispatcher.ts`](file:///d:/sentineldesk/src/lib/notifications/dispatcher.ts), [`src/lib/health/maintenance.ts`](file:///d:/sentineldesk/src/lib/health/maintenance.ts), [`src/lib/recovery/backup-restore.ts`](file:///d:/sentineldesk/src/lib/recovery/backup-restore.ts), [`src/lib/enrichment/provider.ts`](file:///d:/sentineldesk/src/lib/enrichment/provider.ts), [`src/lib/response/actions.ts`](file:///d:/sentineldesk/src/lib/response/actions.ts), [`src/lib/ip/intelligence.ts`](file:///d:/sentineldesk/src/lib/ip/intelligence.ts)) to scope queries with `runWithTenant`, use atomic single-SQL rate limiting, and prevent `AuditRecord_userId_fkey` on automated system actions (`userId: null`).

### Concurrency, Detection & Next.js Build Fixes
- [`src/lib/ingestion/credentials.ts`](file:///d:/sentineldesk/src/lib/ingestion/credentials.ts): Added per-source 15s heartbeat debounce (`touchSourceHeartbeatDebounced`) so burst ingestion does not queue hundreds of concurrent unawaited `$executeRaw` RPC calls (cold serverless instances still update immediately on first request).
- [`src/app/api/events/route.ts`](file:///d:/sentineldesk/src/app/api/events/route.ts): Removed redundant unawaited `prisma.eventSource.update` interactive transactions on every ingested event, parallelized secondary detectors via `Promise.all`, and mapped `P2024`/`P1001` pool errors to `503 SERVICE_UNAVAILABLE`.
- [`src/lib/detection/engine.ts`](file:///d:/sentineldesk/src/lib/detection/engine.ts): Added single-batch parameterized SQL CTE fast-path in `evaluateDatabaseDetection` that links unlinked window events (`alertId`) and increments `SecurityAlert.matchedEventsCount` atomically without double-counting concurrent pre-inserted events (`withTenantTransaction` remains intact for first-time alert creation and hash-chained `AuditRecord` sealing).
- [`src/lib/tenant/constants.ts`](file:///d:/sentineldesk/src/lib/tenant/constants.ts), [`src/lib/tenant/context.ts`](file:///d:/sentineldesk/src/lib/tenant/context.ts), [`src/components/OrganisationProvider.tsx`](file:///d:/sentineldesk/src/components/OrganisationProvider.tsx): Separated client demo constants (`DEMO_ORGANISATIONS`, `DEMO_ANALYST_USER`) from server `prisma.ts` imports so Next.js production builds do not pull Node `async_hooks` into client bundles.
- Updated [`prisma/seed.ts`](file:///d:/sentineldesk/prisma/seed.ts) and Neon test parity in [`scripts/test-week1-detections.ts`](file:///d:/sentineldesk/scripts/test-week1-detections.ts), [`scripts/test-phase-a.ts`](file:///d:/sentineldesk/scripts/test-phase-a.ts), [`scripts/test-week2.ts`](file:///d:/sentineldesk/scripts/test-week2.ts) (including cleanup of `"Acme Custom Rule"`), [`scripts/test-stage8-security-verification.ts`](file:///d:/sentineldesk/scripts/test-stage8-security-verification.ts), [`audit/verify-rls-neon.mjs`](file:///d:/sentineldesk/audit/verify-rls-neon.mjs) (`rls.probe.only` rule event type), and [`audit/concurrency-neon.ts`](file:///d:/sentineldesk/audit/concurrency-neon.ts).

---

## 4. Post-Fix Verification Results

### 4.1 RLS Isolation Verification (`node audit/verify-rls-neon.mjs`)
- **Idempotent Migration Re-Apply:** `0` errors (`10,322` chars SQL re-executed cleanly).
- **RLS Catalog Audit (`17` tenant columns across `16` tables + `RateLimitBucket` + `StateCounter`):** Every table reports `table_owner = neondb_owner`, `rls_enabled = true`, `force_rls = true`, with active `tenant_isolation_*` / key policies (`"Membership"` protected by `tenant_isolation_membership [ALL]`).
- **Role Check (`pg_roles`):** `sentinel_app` (`rolsuper = false`, `rolbypassrls = false`, `rolcanlogin = true`).
- **Unscoped Query Check (`app_role = sentinel_app`, `tenant_ctx = ''`):**
  - `SecurityEvent`: **`0`**
  - `SecurityAlert`: **`0`**
  - `CorrelationRule`: **`0`**
  - `ResponseAction`: **`0`**
  - `EventSource`: **`0`**
  - `AuditRecord`: **`0`**
  - `Membership`: **`0`**
- **Scoped Transaction Check (`app.current_organisation_id = 'org_acme_corp'`):** Returned **`41`** `SecurityEvent` rows.

### 4.2 Full 5-Suite Neon Verification (`node audit/run-test-suites-neon.mjs` -> [`audit/test-run-neon.txt`](file:///d:/sentineldesk/audit/test-run-neon.txt))
*(Executed against Neon Postgres immediately prior to extracting client-only `DEMO_ORGANISATIONS` into `src/lib/tenant/constants.ts`, which left server/DB behavior unchanged.)*

| Suite Command | Exit Code | Result | Duration | Notes |
| :--- | :---: | :--- | :---: | :--- |
| `npm run test:postgres` | `1` | `PostgresStateStore` parity PASS + Week 1 **28/28 PASS** + Stage 8 **58/59 PASS** | `323,281 ms` | Non-zero exit solely from unconfigured `EMAIL_GATEWAY_URL`/`EMAIL_GATEWAY_TOKEN` in embedded Stage 8 Domain 5 check. |
| `npm run test:week1` | **`0`** | **28 PASSED, 0 FAILED** | `165,873 ms` | Detector framework, MITRE tags, cred stuffing, scanner, injection, honeytokens, tenant isolation, XSS/CSV, SDK fail-open, AI triage prompt injection. |
| `npm run test:phase-a` | **`0`** | **19 PASSED, 0 FAILED** | `146,523 ms` | Seeded Postgres mode verifies `needsBootstrap=false` and `409 Conflict` against existing DB Admin, plus A2–A6 checks. |
| `npm run test:week2` | **`0`** | **26/26 assertions passed** | `359,732 ms` | Zero `AuditRecord_userId_fkey` errors, zero orphaned rules, query parser, search isolation, sequences, dry-run, SOAR kill switch, SSRF, cron idempotency, SDK `isBlocked`. |
| `npx tsx scripts/test-stage8-security-verification.ts` | `1` | **58 PASSED, 1 FAILED** | `127,825 ms` | Domains 1–4 & 6–8 **100% PASS** on Neon (`AuditRecord` append-only trigger & disaster recovery restore hash chain verified). Only Domain 5 `Retry upon recovery succeeds: status = DELIVERED` fails when email gateway env vars are unset. |

### 4.3 Stage 8 Email Retry Mock Gateway Check (`npx tsx audit/mock-email-test.ts`)
- `DB connected: true`
- Unconfigured env baseline: `status = RETRYING | errorReason = Transport failed or is not configured`
- With local HTTPS mock gateway + Bearer token: **`status = DELIVERED | attempts = 2 | errorReason = null`** (exit `0`).

### 4.4 Post-Fix 200-Event Parallel Concurrency Benchmark (`npx tsx audit/concurrency-neon.ts`)
- **Total wall time:** `274,707 ms` (over ~1.3s WAN RTT per US-East-2 Postgres query from test runner host)
- **HTTP status counts:** `201`: **120** | `429`: **80** (`0` `500`s, `0` `503`s, `0` `P2024` timeouts)
- **Latency (ms):** min = `37,082` | **p50 = `101,276`** | **p95 = `257,305`** | max = `274,660`
- **Database verification after burst:**
  - `SecurityEvent` rows: **`120`** (matches HTTP `201` count `120`)
  - `SecurityAlert` rows: **`1`** (`status = OPEN`, `detectionRule = RULE_FAILED_LOGINS_THRESHOLD_5_IN_5MIN`, **`matchedEventsCount = 120`** — zero duplicate alerts, zero double counting)
  - `RateLimitBucket` (`ingest:key:...`): **`count = 200`**

### 4.5 Post-Refactor Build & In-Memory Parity Verification (After Final Edit)
- `npx tsc --noEmit`: **PASS** (exit `0`)
- `npx tsc -p sdk/sentinel-client/tsconfig.json --noEmit`: **PASS** (exit `0`)
- `npm run build` (`prisma generate && next build`): **PASS** (exit `0`, 20 static pages & all API routes compiled cleanly)
- `SENTINEL_STORAGE_BACKEND=memory npm run test:week1`: **28 PASSED, 0 FAILED** (exit `0`)
- `SENTINEL_STORAGE_BACKEND=memory npm run test:phase-a`: **23 PASSED, 0 FAILED** (exit `0`, exercises unseeded full first-admin TOTP bootstrap flow)
- `SENTINEL_STORAGE_BACKEND=memory npm run test:week2`: **26/26 passed** (exit `0`)

---

## 5. Notes Before Vercel Production Cutover
1. **Vercel Production `DATABASE_URL` Pooling:** `.env` and `.env.local` on this local workstation currently use `?pgbouncer=true&connection_limit=50&pool_timeout=120` for multi-connection local concurrency stress testing over high WAN RTT. In Vercel serverless production environment variables, keep **`sentinel_app`** with **`?pgbouncer=true&connection_limit=1`** on `DATABASE_URL` (as documented in [`.env.example`](file:///d:/sentineldesk/.env.example)) and `neondb_owner` solely on `DIRECT_URL` (for CI/deployment `npx prisma migrate deploy`), pointing to your **production** Neon branch (not this test branch).
2. **Outbound Email Gateway:** Set `EMAIL_GATEWAY_URL` (`https://...`) and `EMAIL_GATEWAY_TOKEN` in Vercel Production if live email alert delivery is desired (without them, notifications safely remain queued as `RETRYING`).
3. **Production Deployment Hygiene:** Never copy test-branch `.env` secrets to Vercel Production; set fresh `AUTH_SECRET`, `NEXTAUTH_SECRET`, `CRON_SECRET`, `FIRST_ADMIN_BOOTSTRAP_TOKEN`, and `SENTINEL_STORAGE_BACKEND=postgres` in Vercel Environment Variables.
