# Sentinel Desk — Project Progress & Roadmap

**Sentinel Desk** is a Security Operations Center (SOC) monitoring and incident response web application built with **Next.js (App Router)**, **TypeScript**, **Tailwind CSS**, and **PostgreSQL (via Prisma)**.

---

## 🚦 Roadmap & Implementation Stages

| Stage | Focus Area | Status | Notes |
|---|---|---|---|
| **Stage 1** | Responsive Dashboard, Light & Dark Themes, & Events UI | **✅ Completed** | Synthetic demo dataset, loading/empty/error states, responsive layout, one-click Light & Dark theme toggle |
| **Stage 2** | Database Layer & Organisation Isolation (PostgreSQL + Prisma) | **✅ Completed** | Multi-tenant schema, server-verified memberships, scoped queries, RLS policies, seed script, cross-tenant 403 block |
| **Stage 3** | Authentication, Sessions & Permissions | **✅ Completed** | Bcrypt & JOSE JWT sessions, Admin MFA (TOTP), login rate limits, reauthentication sudo mode, account recovery, CSRF defense |
| **Stage 4** | Secure Event Sources & Ingestion API | **✅ Completed** | Write-only Bearer tokens, SHA-256 key hashing, one-time token display, schema validation, duplicate idempotency block, secret redaction |
| **Stage 5** | Brute-Force Alert Detection Engine | **✅ Completed** | 5 failed logins in 5-minute sliding window; single open alert per matching group; concurrency mutex & transaction safety |
| **Stage 6** | Incident Management & Protected Audit History | **✅ Completed** | Case triage, notes, priority, related timelines, controlled reopening, resolution reasons, append-only tamper-evident hash chains, OWASP log protection |
| **Stage 7** | Notifications & Monitoring Health | **✅ Completed** | Minimal-sensitive alert dispatch, Admin-only config, delivery retry queue, processing delay percentiles, heartbeat liveness ("silence ≠ safety"), SSRF defense |
| **Stage 8** | Testing & Security Verification — Expanded | **✅ Completed** | Threat model, cross-tenant isolation, analyst/admin permissions, token revocation, exact boundary detection, idempotency, untrusted log XSS defense, resource caps, backup & disaster recovery |
| **Stage 9** | Production README, Portfolio & Deployment | **✅ Completed** | Complete `README.md` with Mermaid architecture diagram, OWASP alignment matrix, quick start, and operational verification guide |

---

## 📦 What Was Built in Stage 6: Incident Management & Protected Audit History

### 1. Incident Lifecycle & Controlled Reopening ([`src/lib/incidents/lifecycle.ts`](file:///d:/sentineldesk/src/lib/incidents/lifecycle.ts))
* **Structured Status Transitions**:
  * `OPEN` → `INVESTIGATING`: When an analyst accepts and begins active investigation.
  * `INVESTIGATING` → `RESOLVED`: Requires an authoritative **Resolution Reason** and optional closure notes.
  * `OPEN` → `RESOLVED`: Direct resolution, also enforcing a valid resolution reason.
* **Controlled Reopening Policy**:
  * Transitioning from `RESOLVED` back to `INVESTIGATING` or `OPEN` is strictly regulated.
  * **Mandatory Justification**: Requires an explicit reopening rationale (e.g., repeated unauthorized activity observed from a new IP) that is permanently documented in the audit chain. Reopening attempts without justification are rejected with `HTTP 400`.

### 2. Resolution Reasons & Closure Categories
* Supported authoritative resolution reasons:
  * **`CONFIRMED_INCIDENT`**: Verified security threat or unauthorized access attempt that has been contained and neutralized.
  * **`FALSE_POSITIVE`**: Benign user action or system misconfiguration confirmed not to be malicious.
  * **`EXPECTED_ACTIVITY`**: Authorized operational activity, maintenance window, or penetration testing exercise.

### 3. Case Assignment, Priority & Investigation Notes
* **Analyst Assignment**:
  * Incidents can be assigned to verified analysts (e.g., Alex Chen, Morgan Vance) or unassigned.
  * **Cross-Tenant Assignment Defense**: Assignment requests are strictly validated on the server. Attempting to assign an alert to a user from another organisation is blocked with `IncidentAccessDeniedError`.
* **Dynamic Priority / Severity**:
  * Analysts can adjust severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`) based on triage findings, with changes logged in the audit trail.
* **Investigation Notes ([`src/app/api/alerts/[id]/notes/route.ts`](file:///d:/sentineldesk/src/app/api/alerts/[id]/notes/route.ts))**:
  * SOC analysts can append timestamped notes with findings, forensic evidence, and remediation steps. Author identity is authoritatively bound to the authenticated analyst.

### 4. Related-Event Attack Timelines
* Each incident alert correlates telemetry events targeting the same account and source during the attack window.
* Visual timeline component in [`src/app/alerts/page.tsx`](file:///d:/sentineldesk/src/app/alerts/page.tsx) renders the sequence of security events leading to the incident.

### 5. Append-Only, Tamper-Evident Audit History ([`src/lib/audit/hash.ts`](file:///d:/sentineldesk/src/lib/audit/hash.ts), [`src/lib/audit/tamper-evident.ts`](file:///d:/sentineldesk/src/lib/audit/tamper-evident.ts))
* **Terminology & Architectural Reality**:
  * In compliance with security best practices, we replace the term *“immutable audit log”* with **“append-only, tamper-evident audit history”**.
  * **Why?** An ordinary database administrator (DBA) can modify database rows unless independent WORM (Write Once Read Many) storage or external log vaults are implemented.
* **Cryptographic SHA-256 Hash Chains**:
  * Every audit record computes a cryptographic seal:
    $$\text{recordHash} = \text{SHA-256}(\text{previousHash} \parallel \text{id} \parallel \text{organisationId} \parallel \text{action} \parallel \text{targetType} \parallel \text{targetId} \parallel \text{createdAt} \parallel \text{details})$$
  * Modifying or deleting any historical record immediately breaks the mathematical link in the chain.
* **Verification Engine (`verifyAuditChain`)**:
  * An automated verifier walks the audit chain from genesis to the latest record, verifying continuity and re-computing SHA-256 hashes.
  * If any record has been modified or deleted, the tool immediately detects the compromise and pinpoints the compromised record ID.

### 6. Database Privileges & Append-Only Trigger ([`prisma/migrations/rls_and_security.sql`](file:///d:/sentineldesk/prisma/migrations/rls_and_security.sql))
* **Privilege Separation**:
  ```sql
  REVOKE UPDATE, DELETE ON "AuditRecord" FROM sentinel_app;
  GRANT SELECT, INSERT ON "AuditRecord" TO sentinel_app;
  ```
* **PostgreSQL Trigger**:
  ```sql
  CREATE TRIGGER trg_prevent_audit_tampering
    BEFORE UPDATE OR DELETE ON "AuditRecord"
    FOR EACH ROW
    EXECUTE FUNCTION prevent_audit_record_tampering();
  ```
  Physically raises an exception on any attempted UPDATE or DELETE at the database engine level.

### 7. Comprehensive Audit Categories Covered
Audit records are automatically generated with cryptographic seals across all requested security operations:
1. **Role Changes**: `USER_ROLE_CHANGED` (e.g. promoting a user between ANALYST and ADMIN via [`/api/tenant/users/role`](file:///d:/sentineldesk/src/app/api/tenant/users/role)).
2. **Credential Changes**: `CREDENTIAL_PROVISIONED`, `CREDENTIAL_ROTATED`, `CREDENTIAL_REVOKED` via [`/api/sources`](file:///d:/sentineldesk/src/app/api/sources).
3. **Data Exports**: `AUDIT_LOGS_EXPORTED`, `TELEMETRY_EXPORTED` via [`/api/audit/export`](file:///d:/sentineldesk/src/app/api/audit/export).
4. **Detection Rules**: `DETECTION_RULE_UPDATED`.
5. **Investigations**: `ALERT_ASSIGNED`, `ALERT_STATUS_CHANGED`, `ALERT_RESOLVED`, `ALERT_REOPENED`, `ALERT_SEVERITY_CHANGED`, `INVESTIGATION_NOTE_ADDED`.

### 8. OWASP Logging & Secret Exclusion Compliance
* **Secret Redaction**: Passwords, tokens, API keys, and credit card PANs are recursively sanitized before audit writes (`"[REDACTED_SECRET]"`). Secrets are never written to audit tables.
* **Retention Policy**: Recommended active retention of 365 days online, followed by signed export to cold storage with cryptographic verification before disposal.

### 9. Protected Audit UI & Incident Case Drawer
* **Dedicated Audit History Page ([`src/app/audit/page.tsx`](file:///d:/sentineldesk/src/app/audit/page.tsx))**:
  * Live table of all append-only records with SHA-256 hash chips.
  * One-click **"Verify Hash Chain"** button displaying cryptographic integrity status.
  * One-click **"Export JSON"** and **"Export CSV"** buttons.
* **Interactive Incident Triage View ([`src/app/alerts/page.tsx`](file:///d:/sentineldesk/src/app/alerts/page.tsx))**:
  * Triage modal with lifecycle transition buttons (`Start Investigation`, `Resolve Incident`, `Reopen Incident`).
  * Assignee dropdown and priority selector.
  * Investigation notes editor with instant author attribution.
  * Correlated threat telemetry timeline.

---

## 📁 File Structure

```
sentineldesk/
├── prisma/
│   ├── schema.prisma                  # SecurityAlert resolution fields & AuditRecord hash chain fields
│   └── migrations/
│       └── rls_and_security.sql       # Append-only trigger & revoked UPDATE/DELETE privileges
├── scripts/
│   ├── test-stage4-ingestion.ts       # Stage 4 ingestion test suite (21 passed)
│   ├── test-stage4-api.ts             # Stage 4 API endpoint test suite (12 passed)
│   ├── test-stage5-detection.ts       # Stage 5 sliding-window detection test suite (36 passed)
│   └── test-stage6-incident-management.ts # Stage 6 incident triage & audit test suite (31 passed)
├── src/
│   ├── app/
│   │   ├── alerts/
│   │   │   └── page.tsx               # Reactive alert queue + incident triage modal & timeline
│   │   ├── audit/
│   │   │   └── page.tsx               # Protected Audit History page with cryptographic verifier
│   │   └── api/
│   │       ├── alerts/
│   │       │   └── [id]/
│   │       │       ├── route.ts       # PATCH: status, assign, priority / GET: incident details
│   │       │       └── notes/route.ts # POST: add investigation note
│   │       ├── audit/
│   │       │   ├── route.ts           # GET: scoped audit history & hash chain verification
│   │       │   └── export/route.ts    # GET: CSV/JSON audit export with auto-audit logging
│   │       └── tenant/users/role/     # POST: Sudo-guarded role change endpoint
│   ├── components/
│   │   └── Sidebar.tsx                # Added Audit History navigation link
│   └── lib/
│       ├── audit/
│       │   ├── hash.ts                # Deterministic JSON canonicalization & SHA-256 seal computation
│       │   └── tamper-evident.ts      # Cryptographic chain verification & audit write engine
│       └── incidents/
│           └── lifecycle.ts           # Status transitions, controlled reopening, assignment & notes
```

---

## 🚀 How to Run and Check Stage 6

1. **Run the Automated Incident Management & Audit Test Suite**:
   ```powershell
   npx tsx scripts/test-stage6-incident-management.ts
   ```
   *Expected output*: **`31 PASSED, 0 FAILED`**.

2. **Verify Production Build**:
   ```powershell
   npm run build
   ```
   *Expected output*: **`✓ Compiled successfully`**, all 14 routes compile with zero type errors.

3. **Start Development Server**:
   ```powershell
   npm run dev
   ```
   Open [http://localhost:3000](http://localhost:3000) in your browser.

4. **Test Incident Triage in the UI**:
   * Open [http://localhost:3000/alerts](http://localhost:3000/alerts).
   * Click **"Investigate / Triage"** on any incident card:
     * **Assignment**: Change the assigned analyst to **Alex Chen**. Notice the assignee updates in real time.
     * **Notes**: Write an investigation note (e.g. *"Checked IP 198.51.100.42; perimeter rule applied"*) and click **"Add Note"**. The note appears with author name and timestamp.
     * **Status Transition**: Click **"Start Investigation"** (`INVESTIGATING`).
     * **Resolution**: Click **"Resolve Incident"** → select **Confirmed Incident** and add resolution notes → click **Confirm Resolution**. The incident badge turns green (`RESOLVED`).
     * **Controlled Reopening**: Click **"Reopen Incident"** → enter a reopening justification → click **Reopen Incident**. Notice reopening is allowed only when justification is provided.
     * **Timeline**: View the chronological attack events in the **Correlated Threat Telemetry Timeline**.

5. **Test Protected Audit History in the UI**:
   * Navigate to [http://localhost:3000/audit](http://localhost:3000/audit).
   * Notice all actions taken in step 4 (`ALERT_ASSIGNED`, `INVESTIGATION_NOTE_ADDED`, `ALERT_STATUS_CHANGED`, `ALERT_RESOLVED`, `ALERT_REOPENED`) are recorded with cryptographic SHA-256 hash seals.
   * Click the green **"Verify Hash Chain"** button:
     * The banner verifies that all sequential audit records in the tenant chain are mathematically intact.
   * Click **"Export CSV"** or **"Export JSON"**:
     * Your browser downloads the audit history file, and an `AUDIT_LOGS_EXPORTED` audit record is added to the log.

---

## 📦 What Was Built in Stage 7: Notifications & Monitoring Health

### 1. Minimal Sensitive Detail Alert Notifications ([`src/lib/notifications/dispatcher.ts`](file:///d:/sentineldesk/src/lib/notifications/dispatcher.ts))
* **OWASP & SOC Security Principle**:
  * Notifications dispatched to email inboxes, chat channels, or paging systems must **NEVER** include raw passwords, private keys, bearer credentials, or unredacted packet dumps.
  * Notifications contain minimal, actionable threat intelligence:
    * Alert ID & Title
    * Severity Level (`CRITICAL`, `HIGH`, etc.)
    * Detection Rule Triggered (`RULE_FAILED_LOGINS_THRESHOLD_5_IN_5MIN`)
    * Target Account & Event Source
    * Matched Events Count
    * Deep-link to authenticated SOC Incident Console (`/alerts?alertId=...`)
    * Tenant Scope

### 2. Admin-Restricted Notification Settings with Audit Logging ([`src/app/api/notifications/config/route.ts`](file:///d:/sentineldesk/src/app/api/notifications/config/route.ts))
* **Role-Based Authorization**:
  * Scoped exclusively to users with the **`ADMIN`** role.
  * Analysts or unauthenticated users attempting to view or alter notification dispatch settings receive `HTTP 403 Forbidden`.
* **Configurable Parameters**:
  * Active status toggle (Enabled / Disabled)
  * Recipient email address (with format validation)
  * Minimum severity filter (`CRITICAL` vs `HIGH` vs `MEDIUM`) preventing alert noise fatigue
* **Audit Trail**: Every modification is sealed into the cryptographic append-only audit history (`NOTIFICATION_CONFIG_UPDATED`).

### 3. Outbound Notification Delivery Queue & Retry Lifecycle
* **State Machine**: `PENDING` → `DELIVERED`, `RETRYING`, or `FAILED`.
* **Controlled Retry Policy**:
  * Failed transmissions transition to `RETRYING` with failure diagnostics recorded.
  * Retries increment the attempt counter up to `maxAttempts: 3`.
  * After 3 failed attempts, the status permanently transitions to `FAILED`.
* **Manual & Automated Retry API ([`src/app/api/notifications/retry/route.ts`](file:///d:/sentineldesk/src/app/api/notifications/retry/route.ts))**:
  * SOC operators can click **"Retry"** in the UI to trigger immediate redelivery upon transport recovery.
  * Every retry appends a `NOTIFICATION_RETRIED` audit record.

### 4. Telemetry Heartbeat: Distinguishing "No Attacks" from "Source Stopped Reporting" ([`src/lib/health/monitoring.ts`](file:///d:/sentineldesk/src/lib/health/monitoring.ts))
* **CRITICAL SOC BLINDSPOT DEFENSE**:
  * In security operations, zero alerts is often dangerously misinterpreted as "our systems are completely safe".
  * If a server daemon crashes, a network link drops, or an attacker terminates a logging agent, zero alerts are generated.
  * Sentinel Desk continuously tracks the `lastHeartbeat` / latest event timestamp for each source.
  * If a source remains silent for **> 15 minutes**, Sentinel Desk flags it with status **`SILENT_WARNING`**:
    > *"Source '{name}' stopped reporting 25 mins ago. Silence does NOT imply security."*
  * Renders a high-priority warning banner in the System Health Console.

### 5. Ingestion Lag, Latency & Storage Metrics
* **Processing Delay Percentiles**:
  * Measures time delta between client `occurredAt` and authoritative server `receivedAt`.
  * Calculates sample count, median lag (50th percentile), 95th percentile (p95) lag, and max lag.
  * Classifies lag health: `HEALTHY` (< 2,000ms), `DEGRADED` (2,000ms - 10,000ms), `CRITICAL` (> 10,000ms).
* **Ingestion Rejection Counter**:
  * Tracks rejected events across categories: `429` (Quota exceeded), `400` (Schema invalid), `401` (Unauthorized token), `413` (Payload > 64 KB).
* **Database Ping & Latency**:
  * Measures roundtrip latency of `SELECT 1` ping.
  * Displays active database engine mode (`PostgreSQL` vs `In-Memory Fallback`).
* **Storage Estimation**:
  * Counts total events, open alerts, and audit records with estimated bytes and formatted size.

### 6. Outbound Webhook Security & SSRF Defense Architecture ([`src/lib/notifications/webhook-validator.ts`](file:///d:/sentineldesk/src/lib/notifications/webhook-validator.ts))
* **Server-Side Request Forgery (SSRF) Mitigations**:
  * When organizations configure outbound webhook endpoints (e.g. Slack, PagerDuty), Sentinel Desk enforces strict destination validation:
    1. **Strict HTTPS**: Rejects plaintext `http://` and non-HTTP protocols (`file://`, `gopher://`, `ftp://`).
    2. **Loopback Block**: Rejects `localhost`, `127.0.0.1`, `::1`.
    3. **Cloud Metadata Endpoint Block**: Rejects AWS/GCP/Azure instance metadata endpoints (`169.254.169.254`, `metadata.google.internal`).
    4. **RFC 1918 Private Subnet Block**: Rejects internal Class A (`10.0.0.0/8`), Class B (`172.16.0.0/12`), and Class C (`192.168.0.0/16`) addresses.
    5. **Internal TLD Block**: Rejects `.internal`, `.local`, `.lan`, `.corp`.
    6. **Port Restrictions**: Limits outbound destinations to standard HTTPS ports (443, 8443).

### 7. System Health Console UI ([`src/app/health/page.tsx`](file:///d:/sentineldesk/src/app/health/page.tsx))
* **Live System Health Console**:
  * Prominent **Silent Source Warning Banner** highlighting any dark or inactive event sources.
  * 4 Real-time Metric Cards: Processing Delay (Median & P95), Database Health, Ingestion Errors, and Storage Estimation.
  * **Event Source Liveness Console**: Table with status badges (`ACTIVE` vs `SILENT_WARNING`), last heartbeat, and diagnostic notes.
  * **Alert Dispatch Settings Card**: Admin-scoped form to configure recipient email, minimum severity threshold, and delivery toggles.
  * **Outbound Notification Delivery Queue**: Full history of sent alerts with status badges (`DELIVERED`, `RETRYING`, `FAILED`), attempts counter (`x/3`), and one-click **"Retry"** redelivery action.

---

## 📦 What Was Built in Stage 8: Testing & Security Verification — Expanded

### 1. Comprehensive Threat Model ([`THREAT_MODEL.md`](file:///d:/sentineldesk/THREAT_MODEL.md))
* Detailed classification of sensitive assets: User password hashes (Bcrypt), Admin TOTP secrets, session keys, write-only ingestion Bearer token hashes, telemetry PII, and append-only audit hash chains.
* Delineation of 6 critical trust boundaries (Ingestion clients, Multi-tenant organization isolation, Browser sessions, Role permissions, Storage/DBA boundary, and Outbound webhooks).
* Abuse cases mapped to architectural controls and automated verification test cases.

### 2. The 8 Core Security Areas Verified

| Area | Essential Check | Architectural Defense | Verification Result |
|---|---|---|---|
| **1. Organisation Isolation** | Company A cannot read or change Company B's records | Server-side membership verification (`verifyServerTenantMembership`); zero trust in client `organisationId`; composite tenant database indexes | **✅ Passed** (0 cross-tenant leaks; cross-tenant 403 blocks) |
| **2. Permissions** | Analysts cannot perform admin actions | Strict server-side RBAC; analysts attempting to alter roles, provision sources, or edit notification settings receive `HTTP 403 Forbidden` | **✅ Passed** (Analyst actions restricted; Admin actions audit-logged) |
| **3. Credentials** | Revoked keys fail; ingestion keys cannot read events | Write-only Bearer token derivation; constant-time SHA-256 hash lookup; immediate revocation check; ingestion tokens cannot query logs | **✅ Passed** (Revoked tokens return 401; ingestion keys blocked from read APIs) |
| **4. Detection** | Thresholds, exact window boundaries, late events, concurrent requests | Sliding window time comparison; 4 attempts = `NONE`, 5th = `CREATED`; 5m01s boundary excluded; late events bucketed by `occurredAt`; 10 simultaneous requests serialized via mutex | **✅ Passed** (Exact thresholds, boundary exclusion, 0 duplicate alerts) |
| **5. Reliability** | Restarts and retries do not lose accepted events or duplicate alerts | Idempotency constraint `(eventSourceId + sourceEventId)` returns 200 `DUPLICATE_IGNORED`; delivery retries update in-place without duplicate rows | **✅ Passed** (Idempotency and retry state machine verified) |
| **6. Untrusted Logs** | Script-like content displays safely | HTML entity encoding (`&lt;script&gt;`); neutralization of `javascript:` schemes; React JSX auto-escaping; CSV formula injection single-quote neutralization | **✅ Passed** (Zero script execution in logs; CSV injection blocked) |
| **7. Resource Limits** | Large requests and event floods are controlled | Maximum 64 KB payload size limit (`HTTP 413`); per-source rate limit quota (120 events/min, `HTTP 429`); strict schema validation | **✅ Passed** (Oversized payloads rejected; quotas enforced) |
| **8. Recovery** | A backup actually restores successfully | Cryptographically sealed JSON snapshots with SHA-256 checksums; full tenant data restore; post-restore SHA-256 audit chain verification | **✅ Passed** (100% data recovery; cryptographic audit chain unbroken) |

### 3. Backup & Disaster Recovery Engine ([`src/lib/recovery/backup-restore.ts`](file:///d:/sentineldesk/src/lib/recovery/backup-restore.ts))
* **Sealed Backup Snapshots**: Exports tenant events, alerts, notes, audit records, sources, and notification settings into a canonical JSON snapshot with a SHA-256 integrity checksum.
* **Tamper Detection**: Altering even one byte of a backup snapshot fails integrity verification.
* **Full Disaster Restoration**: Wipes tenant state and restores all records, re-verifying that the cryptographic audit hash chain remains mathematically intact.

### 4. Untrusted Log & XSS Sanitizer ([`src/lib/security/xss-sanitizer.ts`](file:///d:/sentineldesk/src/lib/security/xss-sanitizer.ts))
* Defends against stored XSS embedded in User-Agents, usernames, or network packet telemetry.
* Escapes raw HTML tags (`<script>`, `<iframe>`, `<img>`).
* Prepend single quotes to prevent CSV formula injection (`=cmd|...`) when SOC analysts export logs to Excel or Google Sheets.

---

## 🧪 Verification & Automated Test Suites

| Suite | Focus | Tests | Status |
|---|---|---|---|
| [`test-stage4-ingestion.ts`](file:///d:/sentineldesk/scripts/test-stage4-ingestion.ts) | Bearer tokens, SHA-256 hashes, 64 KB cap, secret redaction, quota | **21 tests** | **✅ All Passed** |
| [`test-stage4-api.ts`](file:///d:/sentineldesk/scripts/test-stage4-api.ts) | HTTP POST /api/events endpoint, auth headers, schema, idempotency | **12 tests** | **✅ All Passed** |
| [`test-stage5-detection.ts`](file:///d:/sentineldesk/scripts/test-stage5-detection.ts) | 5 failed logins threshold, single open alert, mutex concurrency | **36 tests** | **✅ All Passed** |
| [`test-stage6-incident-management.ts`](file:///d:/sentineldesk/scripts/test-stage6-incident-management.ts) | Case triage, assignment, notes, controlled reopening, hash chains | **31 tests** | **✅ All Passed** |
| [`test-stage7-monitoring.ts`](file:///d:/sentineldesk/scripts/test-stage7-monitoring.ts) | Minimal sensitive detail, Admin config, retry flow, delay percentiles, SSRF, heartbeat | **61 tests** | **✅ All Passed** |
| [`test-stage8-security-verification.ts`](file:///d:/sentineldesk/scripts/test-stage8-security-verification.ts) | 8-domain complete verification (Isolation, RBAC, Revocation, Detection, Idempotency, XSS, Caps, Recovery) | **59 tests** | **✅ All Passed** |
| **Total Automated Tests** | Across all architectural stages | **220 tests** | **✅ 100% Passed** |

---

## 🎉 Stage 9 Completed: Production README & Documentation

* Created [`README.md`](file:///d:/sentineldesk/README.md) featuring system architecture diagrams, core security capabilities, OWASP Top 10 alignment matrix, local & PostgreSQL quick-start instructions, seeded account reference, and automated verification commands.


---

## 🛡️ Week 1 Extension: Multi-Detector Framework, IP Intel, SDK & AI Triage

### Added Features
1. **Storage Interface (`src/lib/storage/state-store.ts`)**: Pluggable `StateStore` (`inMemoryStateStore` locally, `postgresStateStore` in serverless/Vercel via `SENTINEL_STORAGE_BACKEND`), plus production `DATABASE_URL` enforcement.
2. **Detector Framework & MITRE ATT&CK (`src/lib/detections/types.ts`, `brute-force.ts`)**: Unified `Detector` interface with MITRE technique/tactic tags (`T1110.001`) wrapping existing brute-force detection without altering its logic.
3. **New Detections (`src/lib/detections/`)**:
   - **Credential Stuffing / Password Spraying** (`credential-stuffing.ts`, `T1110.003/T1110.004`)
   - **Scanner / Reconnaissance** (`scanner-recon.ts`, `scanner-paths.json`, `T1595`)
   - **Web Injection & SSRF Probing** (`injection-probing.ts`, `T1190`, signal-only)
   - **Honeytokens** (`honeytokens.ts`, `/api/honeytokens`, `T1078`, Admin-only with CSRF + Sudo + audit logging)
   - **Per-Tenant Thresholds** (`tenant-config.ts`, `/api/detections/config`, Admin-only + audit-logged)
   - **UI**: [`src/app/detections/page.tsx`](file:///d:/sentineldesk/src/app/detections/page.tsx)
4. **IP Intelligence & Recommend-Only Blocklist (`src/lib/ip/intelligence.ts`)**:
   - Per-IP risk scoring, top suspicious IPs UI ([`src/app/ip-intel/page.tsx`](file:///d:/sentineldesk/src/app/ip-intel/page.tsx)), Admin blocklist/allowlist (`/api/ip-lists`), and ingestion-key-authenticated read-only `GET /api/blocklist`.
   - Blocks private/loopback IPs and allowlist conflicts from entering the blocklist.
5. **Connector SDK (`/sdk/sentinel-client/`)**: Zero-dependency server-side TypeScript client (`1.5s` timeout, fail-open, retry backoff, hashed user IDs) + Next.js middleware helper (`nextjs-middleware.ts`).
6. **Local Simulation Lab (`scripts/simulate/`)**: Localhost-only attack & baseline traffic simulator (`npm run simulate:all`) and detection verifier (`npm run simulate:verify`).
7. **Advisory AI Triage (`src/lib/ai/triage.ts`, `/api/alerts/[id]/ai-triage`)**: Off by default (`AI_TRIAGE_ENABLED=false`), provider-agnostic (Gemini/Claude), strict `<UNTRUSTED_TELEMETRY_DATA>` delimiting, secret redaction, strict JSON schema validation, labelled `"AI-generated, verify"`.
8. **Week 1 Tests (`scripts/test-week1-detections.ts`)**: Covers all new detections, boundaries, concurrent dedup, tenant isolation, XSS/CSV sanitization, SDK fail-open, blocklist private-IP rejection, and AI prompt-injection resistance.


---

## 🚀 Week 2 Extension (Phase A & Phase B): Serverless Foundation, Event Search, Correlation & SOAR

### Phase A: Production & Vercel Foundation
1. **Serverless Environment & Postgres Parity (`src/lib/env.ts`, `prisma/schema.prisma`, `scripts/test-postgres.ts`)**:
   - Strict startup env validation enforcing `DATABASE_URL`, `DIRECT_URL`, `AUTH_SECRET`, `CRON_SECRET`, and `SENTINEL_STORAGE_BACKEND=postgres` in production.
   - Constant-time secret comparisons, generic production error masking, disabled demo logins in production, and one-time **First-Admin Bootstrap** (`POST /api/auth/bootstrap`) with mandatory TOTP MFA enrollment.
2. **Serverless Maintenance & Security Hardening (`src/app/api/cron/maintenance/route.ts`, `next.config.mjs`, `src/lib/auth/db-rate-limit.ts`)**:
   - `CRON_SECRET`-protected idempotent maintenance route handling lazy heartbeat/liveness alerts, notification retries, SOAR expiry cleanup, and event retention batches.
   - Strict security headers (CSP with `frame-ancestors 'none'`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`) and PostgreSQL `RateLimitBucket`-backed per-IP & per-key rate limiting.
3. **Batch Ingestion & Enrichment (`POST /api/events/batch`, `src/lib/ingestion/common-event.ts`, `src/lib/enrichment/provider.ts`)**:
   - Up to 100 events/batch with per-event validation and partial accept/reject status (`HTTP 207`), Common Event Schema v1 normalizer, and fail-open GeoIP/ASN/AbuseIPDB enrichment cached in `IpEnrichmentCache`.

### Phase B1: Event Search
- **Structured Query Language (`src/lib/search/query-parser.ts`)**: Supports `field:value`, quotes, `AND`/`OR`/`NOT`, numeric comparisons (`>=`, `<`, etc.), strict allowlist field enforcement, AST complexity caps, and SQLi pattern rejection compiled strictly to parameterized Prisma queries.
- **Tenant-Scoped Search UI & API (`src/app/search/page.tsx`, `/api/search`, `/api/search/saved`, `/api/search/export`)**: Cursor pagination, event detail drawer, per-user saved searches, formula-safe CSV export with `TELEMETRY_EXPORTED` audit logs, and composite Postgres search indexes + RLS (`prisma/migrations/phase_b_week2.sql`).

### Phase B2: Correlation Engine + Rule Builder
- **Stateful Sequence Engine (`src/lib/detections/correlation.ts`)**: Supports `THRESHOLD`, `DISTINCT_COUNT`, and chronological `SEQUENCE` rules with window/step bounds and built-in rules for Account Takeover Chain (`T1078`), Recon-then-Exploit (`T1595 -> T1190`), and Spray-then-Success (`T1110.003`).
- **Admin Rule Builder & Dry Run (`src/app/rules/page.tsx`, `/api/rules`, `/api/rules/dry-run`)**: CSRF + Sudo Admin rule builder, enable/disable, per-entity grouping, false-positive tracking on resolution, and historical Dry Run simulation creating zero alerts.

### Phase B3: Response Actions (SOAR-Lite) & SDK Blocklist Enforcement
- **SOAR Framework (`src/lib/response/actions.ts`, `src/lib/response/webhook.ts`)**: Propose -> Approve -> Execute -> Auto-Expire workflow for `BLOCK_IP`, `REVOKE_SESSIONS`, and `NOTIFY` with global kill switch, dry-run mode, private/loopback/allowlist IP protection, hourly auto-run rate cap, SSRF-validated HTTPS outbound webhooks signed with `HMAC-SHA256` + timestamp, retry queue integration, and hash-chained audit logging.
- **UI & APIs**: [`src/app/responses/page.tsx`](file:///d:/sentineldesk/src/app/responses/page.tsx), `/api/responses`, `/api/responses/settings`, plus quick-propose actions in Incident Alerts.
- **Connector SDK Extensions (`sdk/sentinel-client/`)**: Short-TTL fail-open `isBlocked(ip)` helper reading `GET /api/blocklist`, Next.js blocklist guard (`createNextBlocklistGuard`), and Express middleware (`createExpressMiddleware`).

---

## Adaptive Firewall (Phases 1–6) — Completed & Verified

An additive, purely defensive Adaptive Firewall layer integrated cleanly with the pluggable `StateStore` (`InMemoryStateStore` / `PostgresStateStore`), detector registry, IP intelligence, canaries, response actions, and hash-chained audit history:

- **Phase 1 — Decision Engine & Reputation (`src/lib/firewall/engine.ts`, `policy.ts`, `types.ts`, migration `20261231000001_firewall_phase1`)**: Added RLS-protected `FirewallPolicy`, `FirewallDecision`, and `ClientReputation` tables; time-decayed reputation scoring; configurable escalation ladder (`allow -> log -> challenge -> tarpit -> rate-limit 429 -> escalating temp block -> permanent block recommendation`); Admin + Sudo + CSRF protected controls; default `MONITOR` mode and global kill switch; strict privacy guarantees (never logs passwords, tokens, cookies, or request bodies; detailed reason codes restricted to internal SOC UI).
- **Phase 2 — Challenge Puzzles (`/fw/challenge`, `/api/firewall/challenge`, `/api/firewall/challenge/verify`, `src/lib/firewall/challenges.ts`, migration `20261231000002_firewall_challenges`)**: Added `FirewallChallenge` with single-use rotating puzzles (Web Crypto SHA-256 Proof-of-Work, server-verified arithmetic/sequence logic check, timing/human-behavior check, plus accessible text fallback), HMAC-SHA256 IP+UA binding, constant-time verification, per-IP challenge rate limits, and HttpOnly Secure SameSite pass cookies plus cookie-free URL/header pass tokens.
- **Phase 3 — Tarpit, Drop-Fast & Decoys (`src/lib/firewall/mitigation.ts`, `decoys.ts`, `/api/firewall/tarpit`, `/api/firewall/decoy`, migration `20261231000003_firewall_phase3_tarpit`)**: Added jittered 1–3 s tarpit with global concurrency & per-tenant budget capping and automatic `429` fallback, zero-body `403`/`429` drop-fast responses, non-executable decoy responses with hashed CANARY credentials triggering CRITICAL alerts, and sliding-window flood detection with deduplicated alerting.
- **Phase 4 — Gate SDK Extensions (`sdk/sentinel-client/src/gate-challenge.ts`, `index.ts`, `nextjs-middleware.ts`, `express-middleware.ts`, `scripts/demo/monitored-site.ts`)**: Added `gate(request)` with 1 s fail-open timeout, 30–60 s decision cache, offline pass-token verification (`verifyPassTokenOffline`), redirect and embedded challenge handlers for Next.js and Express, plus `npm run demo:site` local test harness.
- **Phase 5 — Firewall History & Control UI (`/firewall`, `/api/firewall/history`, `/api/firewall/actions`, `/api/firewall/export`, `src/lib/firewall/history.ts`, alert linking, cron retention cleanup)**: Built full SOC history console with filters, per-IP reputation/challenge/tarpit timeline, interactive action/offender/pass-rate charts, Admin Sudo policy/threshold/allowlist/manual block/recommendation controls, formula-safe CSV exports with audit entries, bidirectional alert links, and automated 30-day retention batch cleanup in `/api/cron/maintenance`.
- **Phase 6 — Sentinel Self-Protection, Simulation Lab & Docs (`src/lib/firewall/self-protect.ts`, `docs/FIREWALL.md`)**: Protected Sentinel's own public endpoints (`/api/auth/login`, `/api/auth/mfa/verify`, `/api/auth/recover`, `/api/events`, `/api/events/batch`, `/api/firewall/*`, `/api/firewall/challenge*`) with bounded body reads (`413`), pre-auth IP limits, invalid-Bearer cooldowns before DB `EventSource` lookup, and fast `403` pre-auth drop-fast for blocked IPs (loopback/private bypass preserved). Extended `scripts/simulate/run-all.ts` & `verify-detections.ts` (localhost-only) with bot-flood, scanner, credential-stuffing, and zero-FP legitimate-user scenarios, plus Section 10 in `scripts/test-firewall.ts`.
