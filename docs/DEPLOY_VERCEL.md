# Deploying Sentinel Desk to Vercel (Serverless + Hosted PostgreSQL)

This guide covers deploying **Sentinel Desk** to **Vercel** using a serverless-compatible hosted PostgreSQL provider (**Neon** or **Supabase**).

---

## 1. Hosted PostgreSQL Setup (Pooled vs. Direct URLs)

Serverless functions open short-lived connections at high concurrency, so Prisma requires **two separate connection strings**:

1. **`DATABASE_URL` (Pooled / PgBouncer / Transaction Pooler)** — Used by the Next.js serverless runtime on Vercel (`prisma` client queries).
   - **Neon:** Select the **Pooled connection** string (includes `-pooler` in hostname and `?sslmode=require&pgbouncer=true`).
   - **Supabase:** Use the **Transaction Pooler** URI (port `6543`, `?pgbouncer=true&connection_limit=1`).
2. **`DIRECT_URL` (Direct / Non-Pooled Session Connection)** — Used strictly during build/CI migrations (`prisma migrate deploy` and schema DDL/RLS scripts).
   - **Neon:** Select the **Direct connection** string (no `-pooler`, port `5432`).
   - **Supabase:** Use the **Session / Direct** URI (port `5432` or direct DB host).

> [!IMPORTANT]
> **Use separate databases for Preview vs. Production deployments.**
> Never point Vercel Preview branches at your Production database so unreviewed PR code, schema experiments, or test runs cannot pollute or mutate live customer SOC telemetry.

---

## 2. Vercel Environment Variables

Configure these environment variables in **Vercel Project Settings -> Environment Variables** (scope Preview secrets separately from Production secrets):

| Variable | Required in Prod | Example / Notes |
| :--- | :--- | :--- |
| `DATABASE_URL` | **Yes** | Pooled PostgreSQL URL (`?sslmode=require&pgbouncer=true`) |
| `DIRECT_URL` | **Yes** | Direct PostgreSQL URL for `prisma migrate deploy` |
| `SENTINEL_STORAGE_BACKEND` | **Yes** | Must be `"postgres"` (in-memory fallback refuses to start in production) |
| `AUTH_SECRET` | **Yes** | Random >= 32-byte secret (`openssl rand -base64 32`) |
| `CRON_SECRET` | **Yes** | Random >= 16-char secret (`openssl rand -hex 24`) for `/api/cron/maintenance` |
| `FIRST_ADMIN_BOOTSTRAP_TOKEN` | **Initial setup** | One-time secret token to create the initial Admin + MFA account |
| `RESPONSE_WEBHOOK_SECRET` | Recommended | Dedicated HMAC-SHA256 signing secret for outbound SOAR webhooks |
| `EMAIL_GATEWAY_URL` | Optional | HTTPS transactional email relay URL |
| `EMAIL_GATEWAY_TOKEN` | Optional | Bearer token for `EMAIL_GATEWAY_URL` |
| `ABUSEIPDB_API_KEY` | Optional | Enables live AbuseIPDB threat-intel enrichment (cached in DB, fail-open) |
| `AI_TRIAGE_ENABLED` | Optional | `"false"` by default (`"true"` requires `GEMINI_API_KEY` or `ANTHROPIC_API_KEY`) |
| `SENTINEL_PUBLIC_URL` | Recommended | Deployed HTTPS origin (e.g. `https://soc.yourdomain.com`) |

---

## 3. Vercel Deployment Protection on Preview Deployments

Before pushing feature branches to Vercel:
1. Open **Vercel Dashboard -> Project -> Settings -> Deployment Protection**.
2. Set **Vercel Authentication** (or **Password Protection**) to **Enabled for Preview Deployments** (and keep Production public for the login screen & ingestion endpoints).
3. Why: Ensures unauthenticated external users cannot access preview SOC consoles or staging endpoints.

---

## 4. Database Migrations & Row-Level Security (RLS)

During your CI pipeline or from a trusted deployment shell (with Production `DATABASE_URL` & `DIRECT_URL` set):

1. Deploy Prisma schema migrations (never run `prisma migrate reset` on production):
   ```bash
   npx prisma migrate deploy
   ```
2. Apply tenant isolation RLS policies and append-only audit triggers:
   ```bash
   psql "$DIRECT_URL" -f prisma/migrations/rls_and_security.sql
   psql "$DIRECT_URL" -f prisma/migrations/week1_detections.sql
   psql "$DIRECT_URL" -f prisma/migrations/phase_b_week2.sql
   ```

*(Alternatively, configure Vercel's Build Command carefully if desired: `npx prisma generate && npx prisma migrate deploy && npm run build`, ensuring `DIRECT_URL` is set in Build env.)*

---

## 5. `CRON_SECRET` & Scheduled Maintenance (`vercel.json`)

Sentinel Desk computes source heartbeat liveness lazily on request and performs batch cleanup/retries via **`GET /api/cron/maintenance`**.

1. Verify `vercel.json` at the repo root schedules `/api/cron/maintenance` (e.g., every 10–15 minutes or daily on Hobby plans; note Vercel Hobby plan allows 1 cron invocation/day whereas Pro allows sub-hourly):
   ```json
   {
     "crons": [
       {
         "path": "/api/cron/maintenance",
         "schedule": "0 0 * * *"
       }
     ]
   }
   ```
2. Vercel Cron automatically sends `Authorization: Bearer <CRON_SECRET>` when `CRON_SECRET` is configured in Vercel Environment Variables.
3. Missing or mismatched `CRON_SECRET` headers always return `HTTP 401`.

---

## 6. First-Admin Bootstrap (Production Login)

Demo/seed accounts (`alex.chen@...`, `morgan.admin@...`) are **strictly disabled** when `NODE_ENV=production`.

To provision your first production administrator:
1. Temporarily set `FIRST_ADMIN_BOOTSTRAP_TOKEN` in Vercel Environment Variables and redeploy.
2. Call `POST /api/auth/bootstrap` (`action: "start"`) with `{ bootstrapToken, email, name, password, organisationName }` to generate your TOTP MFA QR/secret.
3. Scan the TOTP secret into an authenticator app and call `POST /api/auth/bootstrap` (`action: "confirm"`) with the 6-digit TOTP code to activate the Admin account (`isMfaVerified: true`).
4. Remove or clear `FIRST_ADMIN_BOOTSTRAP_TOKEN` from Vercel Environment Variables once bootstrapped (subsequent calls also return `409 Conflict`).

---

## 7. Post-Deploy Smoke Test Checklist

Replace `<PROD_URL>`, `<INGEST_KEY>`, and `<CRON_SECRET>` with your production values:

1. **Cron Maintenance Auth & Health:**
   ```bash
   # Expect 401
   curl -i "https://<PROD_URL>/api/cron/maintenance"
   # Expect 200 JSON { success: true, mode: "postgres", ... }
   curl -i -H "Authorization: Bearer <CRON_SECRET>" "https://<PROD_URL>/api/cron/maintenance"
   ```
2. **Security Headers Verification:**
   ```bash
   curl -I "https://<PROD_URL>/login"
   # Confirm Content-Security-Policy (frame-ancestors 'none'), X-Content-Type-Options: nosniff, Referrer-Policy
   ```
3. **Production Demo Login Disabled Check:**
   - Visit `https://<PROD_URL>/login` and verify preset demo credentials fail (`401`).
   - Sign in with your bootstrapped Admin email/password + TOTP MFA code.
4. **Telemetry Ingestion & Batch Check:**
   ```bash
   curl -X POST "https://<PROD_URL>/api/events/batch" \
     -H "Authorization: Bearer <INGEST_KEY>" \
     -H "Content-Type: application/json" \
     -d '{"events":[{"schemaVersion":"1.0","event":{"id":"smoke_1","type":"http.scan.probe"},"outcome":"BLOCKED","source":{"ip":"198.51.100.42"},"user":{"id":"smoke"},"http":{"method":"GET","path":"/.env","status":404}}]}'
   ```
5. **Search, Correlation Dry-Run, & SOAR Blocklist Check:**
   - Open `/search` -> query `ip:198.51.100.42` -> confirm the event renders and CSV export downloads with `TELEMETRY_EXPORTED` logged in `/audit`.
   - Open `/rules` -> run **Dry Run** on `Recon-then-Exploit Chain` -> confirm preview counts work without creating false alerts.
   - Open `/responses` -> verify Kill Switch & Dry-Run toggles prompt for Admin Sudo MFA before changing state.
   - Confirm monitored site reads `GET https://<PROD_URL>/api/blocklist` cleanly with the ingestion key.
