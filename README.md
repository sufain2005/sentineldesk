# Sentinel Desk — Multi-Tenant Security Operations Center (SOC)

**Sentinel Desk** is a production-grade, multi-tenant Security Operations Center (SOC) monitoring, telemetry ingestion, and incident response platform built with **Next.js (App Router)**, **TypeScript**, **Tailwind CSS**, and **PostgreSQL (via Prisma)**.

It is architected from the ground up around **OWASP ASVS** & **OWASP Top 10** security principles: strict server-side tenant isolation, write-only SHA-256 hashed ingestion credentials, sliding-window brute-force detection with mutex concurrency control, tamper-evident SHA-256 hash-chained audit logs, and SSRF-protected notification pipelines.

---

## System Architecture

```mermaid
flowchart LR
    App["Customer Apps & Services"] -->|"POST /api/events\nWrite-Only Bearer Token"| Ingest["Ingestion Gateway\n(Schema, 64KB Cap, Quota, Redaction)"]
    Ingest -->|"Idempotent Write\n(sourceId + eventId)"| DB[("PostgreSQL + Prisma\nRLS & Tenant Scoped")]
    Ingest -->|"Mutex Lock\n(org + source + account)"| Engine["Brute-Force Detection Engine\n(5 failures / 5-min window)"]
    Engine -->|"Create / Update Alert"| DB
    Engine -->|"Queue Minimal Alert"| Notify["Notification Dispatcher\n(SSRF Validator + Retry Queue)"]
    SOC["SOC Admin & Analysts\n(JWT + Admin TOTP MFA + Sudo)"] -->|"Server-Verified\nRBAC & Tenant Scope"| UI["Sentinel Desk Console\n(Events, Alerts, Audit, Health)"]
    UI -->|"Append-Only Write"| Audit["Tamper-Evident Audit Chain\n(SHA-256 Linked Blocks)"]
```

---

## Core Capabilities

| Domain | Implemented Controls |
| :--- | :--- |
| **Multi-Tenant Isolation** | Server-side membership checks ([`verifyServerTenantMembership`](file:///d:/sentineldesk/src/lib/tenant/context.ts)); zero trust in client `organisationId`; composite tenant indexes & PostgreSQL Row-Level Security ([`rls_and_security.sql`](file:///d:/sentineldesk/prisma/migrations/rls_and_security.sql)). |
| **Authentication & RBAC** | `ADMIN` vs `ANALYST` roles; mandatory RFC-6238 TOTP MFA for Admins; JOSE HS256 JWT cookies with session revocation; login rate limiting (5 attempts / 15 min); 5-minute Sudo reauthentication for sensitive changes; CSRF header verification. |
| **Secure Telemetry Ingestion** | Write-only `snt_ingest_*` Bearer tokens stored strictly as SHA-256 hashes; one-time token display; key rotation & revocation; 64 KB payload cap (`HTTP 413`); 120 events/min per-source quota (`HTTP 429`); duplicate prevention; automatic secret redaction. |
| **Detection Engine** | Sliding-window brute-force detection (5 failed logins in 5 minutes using `occurredAt`); per-group mutex serialization preventing duplicate alerts under concurrent bursts. |
| **Incident Management** | `OPEN` → `INVESTIGATING` → `RESOLVED` lifecycle; mandatory resolution reasons (`CONFIRMED_INCIDENT`, `FALSE_POSITIVE`, `EXPECTED_ACTIVITY`); controlled reopening with justification; analyst assignment & investigation notes. |
| **Tamper-Evident Audit History** | Append-only audit trail sealed with sequential SHA-256 hash chains (`previousHash` → `recordHash`); PostgreSQL `UPDATE`/`DELETE` revocation trigger; one-click cryptographic chain verifier & formula-safe CSV/JSON export. |
| **Health & Notifications** | Admin-restricted alert dispatch settings; minimal-sensitive notification payloads; retryable outbound delivery queue; `occurredAt` vs `receivedAt` processing delay percentiles; source heartbeat liveness ("silence ≠ safety"); SSRF webhook validator. |
| **Verification & Recovery** | Sealed JSON backup & restore with SHA-256 integrity checksums ([`backup-restore.ts`](file:///d:/sentineldesk/src/lib/recovery/backup-restore.ts)); untrusted log XSS & CSV injection sanitization ([`xss-sanitizer.ts`](file:///d:/sentineldesk/src/lib/security/xss-sanitizer.ts)); threat model in [`THREAT_MODEL.md`](file:///d:/sentineldesk/THREAT_MODEL.md). |

---

## OWASP Top 10 Alignment

| OWASP Category | Sentinel Desk Defense |
| :--- | :--- |
| **A01: Broken Access Control** | Every protected endpoint verifies the signed `sentinel_session` cookie, enforces tenant scope on the server, and restricts admin actions (`ADMIN` + Sudo). |
| **A02: Cryptographic Failures** | Passwords hashed with `bcryptjs`; ingestion keys & reset tokens stored as SHA-256 hashes; audit records chained with SHA-256; HttpOnly/SameSite session cookies. |
| **A03: Injection & XSS** | Parameterized Prisma ORM queries; strict ingestion schema validation; HTML entity escaping & CSV formula neutralization (`'`) on untrusted log fields. |
| **A04: Insecure Design** | Write-only ingestion credentials cannot read logs; mutex locks prevent alert race conditions; separate `occurredAt` and server `receivedAt` timestamps. |
| **A05: Security Misconfiguration** | Explicit `mfa_pending` token rejection in session verification; minimal error disclosure; database role privilege separation. |
| **A07: Identification & Authentication Failures** | Login brute-force lockout (`429`), Admin TOTP MFA, session revocation list, and out-of-band password reset tokens. |
| **A09: Security Logging & Monitoring Failures** | Append-only, tamper-evident audit chain for role changes, key provisioning/rotation, exports, and incident transitions; source heartbeat monitoring. |
| **A10: Server-Side Request Forgery (SSRF)** | Outbound webhook validator blocks loopback, RFC 1918 private networks, link-local/cloud metadata IPs, and non-HTTPS schemes. |

---

## Quick Start

### Option 1: Instant Local Run (In-Memory Mode, No Database Required)
```bash
npm install
npm run dev
```
Open **[http://localhost:3000/login](http://localhost:3000/login)** in your browser.

### Option 2: Full PostgreSQL + Prisma Mode
1. Copy `.env.example` to `.env` and configure `DATABASE_URL` and `AUTH_SECRET`.
2. Push the Prisma schema and seed demo data:
   ```bash
   npm run prisma:push
   npm run prisma:seed
   ```
3. Start the server:
   ```bash
   npm run dev
   ```

---

## Seeded Accounts

| Role | Tenant | Email | Password | MFA |
| :--- | :--- | :--- | :--- | :--- |
| **ADMIN** | Acme Corp (FinTech) | `morgan.admin@sentineldesk.internal` | `SentinelAdmin2026!` | TOTP Secret: `JBSWY3DPEHPK3PXP` |
| **ANALYST** | Acme Corp (FinTech) | `alex.chen@sentineldesk.internal` | `SentinelAnalyst2026!` | None |
| **ANALYST** | CyberShield Logistics | `taylor.reed@cybershield.logistics` | `CyberShield2026!` | None |

---

## Verification & Test Suites

Run any of the automated security and functional verification suites using `tsx`:

```bash
npx tsx scripts/test-stage4-ingestion.ts
npx tsx scripts/test-stage4-api.ts
npx tsx scripts/test-stage5-detection.ts
npx tsx scripts/test-stage6-incident-management.ts
npx tsx scripts/test-stage7-monitoring.ts
npx tsx scripts/test-stage8-security-verification.ts
```

For production builds on Windows:
```bash
npm run build
npm start
```


## Security fixes: deployment requirements

- Set `AUTH_SECRET` (or `NEXTAUTH_SECRET`) to a cryptographically random secret of at least 32 bytes. There is no built-in signing key, including in local development.
- Production requires a reachable `DATABASE_URL`. Database failures reject requests; demo accounts and in-memory credentials are only available outside production.
- Configure `EMAIL_GATEWAY_URL` (HTTPS) and `EMAIL_GATEWAY_TOKEN` for recovery and alert emails. The gateway receives `POST` JSON `{ "to": "...", "subject": "...", "text": "..." }` with a Bearer token. It must return a successful HTTP status only after accepting delivery. Missing/rejected transport never marks an alert delivered. Recovery is unavailable without this configuration. Webhook configuration is currently rejected until a safe transport is implemented.
- Existing audit records and backups using the earlier hash format require an explicitly reviewed migration/archive procedure before rollout. The new verifier seals actor ID and IP address and rejects missing hashes; it deliberately does not silently re-seal historical data. Keep original audit archives intact.
- Restore supports the original tenant only, validates the audit chain before overwriting, and verifies database records inside the transaction. Database roles with append-only audit triggers may require a separately authorized recovery role; failed transactions roll back.
- Run `npm run test:security`, `npx tsc --noEmit --incremental false`, and `npm run build`. Regression tests use isolated in-memory state and do not connect to the configured database. Database-backed and email-provider integration checks still require a staging environment.

---

## Week 1 Routes Inventory

- **UI Pages:** `/detections` (Honeytokens & Per-Tenant Thresholds), `/ip-intel` (Suspicious IPs & Blocklist/Allowlist)
- **APIs:** `/api/honeytokens`, `/api/detections/config`, `/api/ip-intelligence`, `/api/ip-lists`, `/api/blocklist` (ingestion-key read-only), `/api/alerts/[id]/ai-triage` (off by default)

---

## Moving to Vercel Later (Deployment Checklist)

1. **Provision Hosted PostgreSQL** (e.g., Neon, Supabase, or Vercel Postgres) and copy the connection string.
2. **Configure Environment Variables in Vercel:**
   - `DATABASE_URL` = your hosted PostgreSQL URL (**required**; in `NODE_ENV=production`, in-memory fallback refuses to start without `DATABASE_URL`)
   - `SENTINEL_STORAGE_BACKEND` = `"postgres"` (switches sliding windows, rate limits, and idempotency from in-memory to `StateCounter` in Postgres)
   - `NEXTAUTH_SECRET` = strong 32+ byte random secret (`openssl rand -base64 32`)
   - `NEXTAUTH_URL` = your deployed Vercel `https://...` URL
   - `AI_TRIAGE_ENABLED` = `"false"` (or `"true"` with `AI_PROVIDER` + `GEMINI_API_KEY` / `ANTHROPIC_API_KEY`)
3. **Run Prisma Migrations Against Production DB:**
   ```bash
   npx prisma migrate deploy
   ```
   *(And apply [`prisma/migrations/rls_and_security.sql`](file:///d:/sentineldesk/prisma/migrations/rls_and_security.sql) and [`prisma/migrations/week1_detections.sql`](file:///d:/sentineldesk/prisma/migrations/week1_detections.sql) if not using Prisma Migrate history.)*
4. **Update External Website (`Rameez Kitchen`) Env Vars:**
   - Set `SENTINEL_URL` to your deployed Sentinel Vercel URL and `SENTINEL_KEY` to a freshly provisioned `snt_ingest_...` key.
5. **Redeploy** both Sentinel Desk and your website on Vercel.


---

## Week 2 (Phase A & Phase B) Routes Inventory

- **Phase A Production & Health APIs:**
  - `POST /api/events/batch` (up to 100 events per request, Common Event Schema v1 normalizer, partial accept/reject)
  - `GET /api/cron/maintenance` (Vercel Cron maintenance route protected by `CRON_SECRET`)
  - `GET / POST /api/auth/bootstrap` (First-admin bootstrap flow with forced TOTP MFA when `NODE_ENV=production`)
- **Phase B1 Event Search UI & APIs:**
  - `/search` (Event Search Explorer, saved searches, detail drawer, CSV export)
  - `GET /api/search` (Parameterized search with cursor pagination), `GET / POST / DELETE /api/search/saved`, `GET /api/search/export`
- **Phase B2 Correlation Engine UI & APIs:**
  - `/rules` (Admin Correlation Rule Builder + Dry Run simulator)
  - `GET / POST / PATCH /api/rules`, `POST /api/rules/dry-run`
- **Phase B3 SOAR-Lite Response Actions UI & APIs:**
  - `/responses` (Kill Switch, Dry-Run toggle, webhook config, approval/execution queue)
  - `GET / POST / PATCH /api/responses`, `GET / PATCH /api/responses/settings`

See **[docs/DEPLOY_VERCEL.md](file:///d:/sentineldesk/docs/DEPLOY_VERCEL.md)** for full Neon/Supabase Vercel deployment instructions.

### Adaptive Firewall Routes & Simulation Commands

See **[docs/FIREWALL.md](file:///d:/sentineldesk/docs/FIREWALL.md)** for firewall scoring thresholds, Monitor-to-Enforce rollout steps, allowlisting, and emergency kill-switch usage.

| Route | Auth / Scope | Purpose |
| --- | --- | --- |
| `GET /firewall` | Verified Session (All roles view; Admin Sudo edits) | Firewall decisions history, analytics charts, per-IP timeline & controls |
| `GET /fw/challenge` | Public Visitor (`challengeId` HMAC-bound) | Browser PoW, logic puzzle, timing & accessible challenge verification UI |
| `POST /api/firewall/decide` | Bearer Ingestion Key (`snt_ingest_...`) | Sub-150ms score evaluation, escalation ladder & async decision persistence |
| `GET /api/firewall/challenge` | Public (`30/min` IP cap + pre-auth drop-fast) | Fetch challenge prompt payload bound to caller IP + UA |
| `POST /api/firewall/challenge/verify` | Public (`30/min` IP cap + pre-auth drop-fast) | Verify puzzle response & mint HMAC IP+UA-bound pass cookie/token |
| `POST /api/firewall/tarpit` | Bearer Ingestion Key | Execute concurrency-capped `<= 3s` tarpit delay with `429` fallback |
| `GET/POST /api/firewall/decoy` | Bearer Ingestion Key | Serve safe fake recon traps & hashed canary credentials |
| `GET/PATCH /api/firewall/policy` | Session (`PATCH`: Admin + Sudo + CSRF) | Read/update mode (`MONITOR`/`ENFORCE`), kill switch, thresholds & retention |
| `GET /api/firewall/history` | Session (Tenant-scoped) | Filtered firewall decisions, analytics, top offenders & IP timeline |
| `POST /api/firewall/actions` | Session (Admin + Sudo + CSRF) | Manual block/unblock, allowlist edits & permanent block recommendation review |
| `GET /api/firewall/export` | Session (`export:events` + Audit Log) | Formula-injection-safe CSV export of firewall decisions |
