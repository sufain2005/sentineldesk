# Sentinel Desk Adaptive Firewall Guide

Sentinel Desk includes an **additive, purely defensive Adaptive Firewall** layer integrated with the pluggable `StateStore` (`InMemoryStateStore` / `PostgresStateStore`), detector registry, IP intelligence, honeytokens/canaries, response actions, and hash-chained audit log.

> [!IMPORTANT]
> **Defensive-Only Guarantee:** Sentinel Desk **never** performs counter-scanning, exploit delivery, or hack-back against source IPs. Allowed mitigations are strictly limited to `allow`, `log`, `challenge`, `tarpit`, `rate-limit (429)`, `block (403)`, `drop-fast`, and `serve decoy content` (with canary tokens).

---

## 1. How It Works

When a monitored site (via `@sentineldesk/client` SDK `gate()` / Next.js / Express middleware) or Sentinel's own public endpoints query `POST /api/firewall/decide`:

1. **Identity & Tenant Scope:** Derived strictly from the verified Bearer ingestion credential (`snt_ingest_...`) or authenticated session—never from client-supplied tenant IDs.
2. **Allowlist & Safety Nets First:**
   - **Loopback / RFC1918 private IPs** (`127.0.0.1`, `::1`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and tenant **Allowlist** entries are **never** blocked, tarpitted, or challenged.
   - **Kill Switch (`killSwitchEnabled`)** or **Monitor Mode (`mode: "MONITOR"`)** forces effective `action: "allow"` while still scoring and logging telemetry for review.
3. **Time-Decayed Reputation Scoring (`ClientReputation`):**
   - Aggregates signals: scanner/recon path hits, injection probing strings, failed auth / credential stuffing ratios, missing or automated headers, high request rates/floods, challenge failures, threat intelligence/enrichment (when enabled), and canary token interactions.
   - Reputation score decays continuously over time so transient mistakes recover naturally.
   - Verified visitor pass tokens (`sentinel_fw_pass` HMAC-bound to IP + User-Agent hash) grant temporary clearance and reduce suspicion score.
4. **Escalation Ladder (Default Thresholds):**
   | Threshold | Score Default | Action | Behavior |
   | --- | --- | --- | --- |
   | `logThreshold` | `15` | `LOG` | Permit request; record detailed decision in `/firewall` history |
   | `challengeThreshold` | `35` | `CHALLENGE` | Redirect/render `/fw/challenge` (Web Crypto SHA-256 PoW, logic sequence, timing check, or accessible text fallback) |
   | `tarpitThreshold` | `55` | `TARPIT` | Jittered delay (`1,000–3,000 ms`, globally capped) for flagged IPs only |
   | `rateLimitThreshold` | `75` | `RATE_LIMIT` | Return HTTP `429` with `Retry-After` |
   | `tempBlockThreshold` | `95` | `BLOCK_TEMP` | Escalating temporary block (`15m -> 1h -> 24h`, capped by `maxBlockDurationHours`) |
   | `permRecommendThreshold` | `140` | `BLOCK_PERM_RECOMMENDED` | Enforces temporary cap and flags recommendation on `/firewall` for **Admin + Sudo** approval |

5. **Decoys & Canary Hashes:**
   - Scanner hits against decoy routes can serve plausible fake configs/login traps containing unique hashed **CANARY** credentials (`snt_canary_...` / `snt_honey_...`). Any subsequent presentation raises a **CRITICAL** alert and drives immediate blocking when enforced.

6. **Privacy & No Secret Leakage:**
   - Raw request bodies, passwords, session cookies, and authorization tokens are **never** logged in `FirewallDecision`, `ClientReputation`, or `AuditRecord`. Usernames/accounts and `User-Agent` strings are stored hashed. History retention defaults to `30` days (`retentionDays: 30`) and is pruned in small idempotent batches via `/api/cron/maintenance`.

---

## 2. Serverless & Cost-Safety Design (Vercel + Neon/Supabase)

- **State Persistence:** Sliding-window flood counters, rate limits, and tarpit concurrency slots use the configured `StateStore` (`PostgresStateStore` in production via `SENTINEL_STORAGE_BACKEND=postgres`) instead of module-level memory.
- **Bounded Tarpit Cost:** Tarpits apply **only** to already-flagged clients, cap delay at **`<= 3,000 ms`**, and check both a **global concurrency cap** and a **per-tenant budget** (`tarpitMaxConcurrency`). When saturated, Sentinel immediately falls back to a zero-wait `429` (`DROP_FAST` / `RATE_LIMIT`), preventing serverless execution-time billing spikes.
- **Self-Protection:** Sentinel's own public endpoints (`/api/auth/login`, `/api/auth/mfa/verify`, `/api/auth/recover`, `/api/events`, `/api/events/batch`, `/api/firewall/*`, `/api/firewall/challenge*`) apply bounded JSON body reads (`413`), invalid-Bearer cooldowns prior to DB `EventSource` queries, pre-auth IP rate caps, and fast `403`/`429` early rejection.

---

## 3. Recommended Rollout Plan

### Phase A — Monitor Mode (Default)
1. Leave the tenant policy in **`MONITOR`** mode (default for all organisations).
2. Wire `@sentineldesk/client` (`createNextFirewallMiddleware` or `createExpressFirewallGate`) on your application.
3. Run your normal application flows and inspect **`/firewall`** in Sentinel Desk to confirm legitimate users receive `ALLOW` decisions (`scoreAfter < 15`) and attackers appear with expected `reasonCodes`.

### Phase B — Challenge-Only Calibration
1. Add your team/office/CI egress IPs to the **Allowlist** (see Section 4 below).
2. Raise `tarpitThreshold`, `rateLimitThreshold`, and `tempBlockThreshold` temporarily (e.g., `200`, `250`, `300`) while keeping `challengeThreshold` around `35–45`, then switch policy mode to **`ENFORCE`**.
3. Verify the **Challenge Pass Rate** widget on `/firewall` shows legitimate users solving puzzles cleanly while bots fail.

### Phase C — Full Enforcement
1. Restore calibrated thresholds (`15 / 35 / 55 / 75 / 95 / 140` or tune per tenant) with **`ENFORCE`** enabled.
2. Periodically review **Pending Permanent Block Recommendations** on `/firewall` and approve/reject with Admin MFA Sudo.

---

## 4. How to Whitelist Yourself

1. Sign in to Sentinel Desk as an **ADMIN** user (MFA required).
2. Open **Firewall** (`/firewall`) in the left sidebar.
3. Complete the **Admin Sudo Re-authentication** prompt when submitting changes.
4. Under **IP Allowlist / Manual Controls**, enter your static public IP (e.g., office/VPN IPv4/IPv6) and a reason, then select **Add to Allowlist**.
   - Allowlisted IPs are immediately immune from firewall challenges, tarpits, rate-limits, and manual or automated blocks.
   - Note: `127.0.0.1`, `::1`, and private RFC1918 ranges are always protected by code and cannot be added to any blocklist.

---

## 5. How to Turn It Off (Emergency & Planned Controls)

- **Instant Emergency Off (Zero-Delay Allow-All):**
  1. Go to **`/firewall`**.
  2. Toggle **Global Kill Switch -> ON** (`killSwitchEnabled: true`) and confirm Sudo MFA.
  3. All `/api/firewall/decide` checks immediately return `allow` (`POLICY_KILL_SWITCH`).
- **Switch Back to Safe Observation:**
  1. On **`/firewall`**, change **Firewall Mode** from `ENFORCE` back to **`MONITOR`** and save.
- **Unblock a Legitimate Visitor:**
  1. In **`/firewall`**, locate the IP in **Top Offenders** or enter it in manual controls and click **Unblock / Clear**, optionally adding it to the **Allowlist**.
- **Monitored App Fail-Open Guarantee:**
  - In `@sentineldesk/client`, `gate()` enforces a strict **`1,000 ms` timeout** and automatically **fails open (`allow`)** if Sentinel Desk is offline or slow—your real customers are never locked out by monitoring downtime.

---

## 6. Local Verification & Simulation Commands (PowerShell)

```powershell
# Run full Adaptive Firewall suite (Phases 1–6) with in-memory store
$env:SENTINEL_STORAGE_BACKEND="memory"; npm run test:firewall

# Run Adaptive Firewall suite against Neon PostgreSQL
$env:SENTINEL_STORAGE_BACKEND="postgres"; npm run test:firewall

# Run the localhost-only simulation lab (with Sentinel running on http://localhost:3000)
npm run simulate:all
npm run simulate:verify

# Run the local monitored-site Gate SDK demo (port 3001 -> Sentinel 3000)
npm run demo:site
```
