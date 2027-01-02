import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import { NextRequest } from "next/server";
import { signingKey } from "../src/lib/auth/secret";
import { assertLocalhostTarget } from "./simulate/localhost-guard";
import {
  SentinelClient,
  gate,
  verifyPassTokenOffline,
} from "../sdk/sentinel-client/src/index";
import { createNextFirewallGate } from "../sdk/sentinel-client/src/nextjs-middleware";
import { createExpressFirewallGate } from "../sdk/sentinel-client/src/express-middleware";
import { memoryStore } from "../src/lib/detection/memory-store";
import { prisma, isDatabaseConnected, runWithTenant } from "../src/lib/prisma";
import { createSessionToken, SESSION_COOKIE_NAME } from "../src/lib/auth/session";
import { hashIngestionKey } from "../src/lib/ingestion/credentials";
import { addIpListEntry, resetIpListsForTesting } from "../src/lib/ip/intelligence";
import { verifyAuditChain } from "../src/lib/audit/tamper-evident";
import {
  decideFirewallRequest,
  flushFirewallPersistence,
  listClientReputations,
  listFirewallDecisions,
  resetFirewallStateForTesting,
  sanitizeFirewallPath,
} from "../src/lib/firewall/engine";
import { getFirewallPolicy, resetFirewallPoliciesForTesting } from "../src/lib/firewall/policy";
import {
  getPublicChallengeForVisitor,
  issueFirewallChallenge,
  resetFirewallChallengesForTesting,
  verifyFirewallChallengeSubmission,
  verifyFirewallPassToken,
} from "../src/lib/firewall/challenges";
import { POST as decidePost } from "../src/app/api/firewall/decide/route";
import { GET as policyGet, PATCH as policyPatch } from "../src/app/api/firewall/policy/route";
import { GET as challengeGet } from "../src/app/api/firewall/challenge/route";
import { POST as challengeVerifyPost } from "../src/app/api/firewall/challenge/verify/route";
import { POST as tarpitPost } from "../src/app/api/firewall/tarpit/route";
import { GET as decoyGet } from "../src/app/api/firewall/decoy/route";
import { GET as historyGet } from "../src/app/api/firewall/history/route";
import { POST as actionsPost } from "../src/app/api/firewall/actions/route";
import { GET as exportGet } from "../src/app/api/firewall/export/route";
import { GET as blocklistGet } from "../src/app/api/blocklist/route";
import { GET as alertGet } from "../src/app/api/alerts/[id]/route";
import { GET as maintenanceGet } from "../src/app/api/cron/maintenance/route";
import { POST as eventsPost } from "../src/app/api/events/route";
import { computeJitteredTarpitDelayMs, executeTarpitWithGuards } from "../src/lib/firewall/mitigation";
import { listHoneytokens } from "../src/lib/detections/honeytokens";
import { upsertDetectorAlert } from "../src/lib/detections/alert-helper";
import { appendMemoryDecisionForAdmin } from "../src/lib/firewall/engine";
import { cleanupFirewallRetentionBatch } from "../src/lib/firewall/history";

let passed = 0;
let failed = 0;

function check(name: string, cond: boolean, detail?: string) {
  if (cond) {
    console.log(`  PASS: ${name}`);
    passed += 1;
  } else {
    console.error(`  FAIL: ${name}${detail ? ` (${detail})` : ""}`);
    failed += 1;
  }
}

async function run() {
  console.log("===============================================================================");
  console.log("SENTINEL DESK — ADAPTIVE FIREWALL PHASE 1 DECISION ENGINE TEST SUITE");
  console.log("===============================================================================");

  memoryStore.resetForTesting();
  resetFirewallPoliciesForTesting();
  resetFirewallStateForTesting();
  resetFirewallChallengesForTesting();
  resetIpListsForTesting();

  const dbConnected = await isDatabaseConnected();
  const orgA = "org_acme_corp";
  const orgB = "org_cybershield";
  const testPrefix = `fw1_${Date.now()}`;
  const testIpBase = "198.51.100.";
  const ipMonitor = `${testIpBase}181`;
  const ipLadder = `${testIpBase}182`;
  const ipAllow = `${testIpBase}183`;
  const ipKill = `${testIpBase}184`;
  const ipPerm = `${testIpBase}185`;
  const ipLat = `${testIpBase}186`;

  // Clean prior test artifacts in Postgres if connected
  const cleanTestIpRows = async () => {
    if (!dbConnected) return;
    for (const orgId of [orgA, orgB]) {
      await runWithTenant(orgId, async () => {
        await prisma.firewallDecision.deleteMany({
          where: { organisationId: orgId, ipAddress: { startsWith: testIpBase } },
        });
        await prisma.firewallChallenge.deleteMany({
          where: { organisationId: orgId, ipAddress: { startsWith: testIpBase } },
        });
        await prisma.clientReputation.deleteMany({
          where: { organisationId: orgId, ipAddress: { startsWith: testIpBase } },
        });
        await prisma.ipEnrichmentCache.deleteMany({
          where: { organisationId: orgId, ipAddress: { startsWith: `${testIpBase}23` } },
        });
        await prisma.securityAlert.deleteMany({
          where: { organisationId: orgId, account: { startsWith: `ip:${testIpBase}23` } },
        });
        await prisma.firewallDecision.deleteMany({
          where: { organisationId: orgId, ipAddress: { in: ["127.0.0.1", "10.0.0.5", "::1"] } },
        });
        await prisma.clientReputation.deleteMany({
          where: { organisationId: orgId, ipAddress: { in: ["127.0.0.1", "10.0.0.5", "::1"] } },
        });
      });
    }
    await prisma.stateCounter.deleteMany({
      where: {
        OR: [
          { bucketKey: { startsWith: "fw:tarpit:" } },
          { bucketKey: { startsWith: "fw:flood:" } },
          { bucketKey: { startsWith: "fw:rate:" } },
        ],
      },
    });
  };
  await cleanTestIpRows();

  // Issue session tokens for Acme Admin (with/without sudo), Acme Analyst, and CyberShield Analyst
  const acmeAdminNoSudo = await createSessionToken({
    userId: "usr_admin_morgan",
    email: "morgan.admin@sentineldesk.internal",
    name: "Morgan Vance",
    organisationId: orgA,
    organisationName: "Acme Corp (FinTech)",
    organisationSlug: "acme-corp",
    role: "ADMIN",
    sessionId: crypto.randomUUID(),
    isMfaVerified: true,
  });
  const acmeAdminSudo = await createSessionToken({
    userId: "usr_admin_morgan",
    email: "morgan.admin@sentineldesk.internal",
    name: "Morgan Vance",
    organisationId: orgA,
    organisationName: "Acme Corp (FinTech)",
    organisationSlug: "acme-corp",
    role: "ADMIN",
    sessionId: crypto.randomUUID(),
    isMfaVerified: true,
    sudoUntil: Math.floor(Date.now() / 1000) + 300,
  });
  const acmeAnalyst = await createSessionToken({
    userId: "usr_analyst_alex",
    email: "alex.chen@sentineldesk.internal",
    name: "Alex Chen",
    organisationId: orgA,
    organisationName: "Acme Corp (FinTech)",
    organisationSlug: "acme-corp",
    role: "ANALYST",
    sessionId: crypto.randomUUID(),
    isMfaVerified: false,
  });
  const orgBAnalyst = await createSessionToken({
    userId: "usr_analyst_taylor",
    email: "taylor.reed@cybershield.logistics",
    name: "Taylor Reed",
    organisationId: orgB,
    organisationName: "CyberShield Logistics",
    organisationSlug: "cybershield",
    role: "ANALYST",
    sessionId: crypto.randomUUID(),
    isMfaVerified: false,
  });

  // Resolve active Acme ingestion key (provision ephemeral in DB mode or use demo key in memory)
  let acmeIngestKey = "snt_ingest_auth_acme_demo_secret_token_2026";
  let ephemeralSourceId: string | null = null;
  if (dbConnected) {
    ephemeralSourceId = `src_${testPrefix}`;
    acmeIngestKey = `snt_ingest_${testPrefix}_${crypto.randomBytes(12).toString("hex")}`;
    await prisma.eventSource.create({
      data: {
        id: ephemeralSourceId,
        organisationId: orgA,
        name: `fw-test-${testPrefix}`,
        type: "TEST_FIREWALL",
        apiKeyHash: hashIngestionKey(acmeIngestKey),
        keyPrefix: acmeIngestKey.slice(0, 18) + "...",
        status: "ACTIVE",
      },
    });
  }

  // ---------------------------------------------------------------------------
  // 1. Default Policy Safety (MONITOR by default, 30d retention)
  // ---------------------------------------------------------------------------
  console.log("\n--- 1. POLICY DEFAULTS & RBAC / SUDO CONTROLS ---");
  if (dbConnected) {
    await runWithTenant(orgA, () => prisma.firewallPolicy.deleteMany({ where: { organisationId: orgA } }));
  }
  const defaultPolicy = await getFirewallPolicy(orgA);
  check("New tenant defaults to MONITOR mode", defaultPolicy.mode === "MONITOR");
  check("Default firewall history retention is 30 days", defaultPolicy.retentionDays === 30);
  check("Default killSwitchEnabled is false", defaultPolicy.killSwitchEnabled === false);
  check("Default tarpit delay capped <= 3000 ms", defaultPolicy.tarpitDelayMs <= 3000);

  // Analyst can view policy, cannot mutate
  const analystPolicyGet = await policyGet(
    new NextRequest("http://localhost/api/firewall/policy", {
      headers: { cookie: `${SESSION_COOKIE_NAME}=${acmeAnalyst}` },
    })
  );
  check("Analyst can GET /api/firewall/policy (200)", analystPolicyGet.status === 200);

  const analystPatch = await policyPatch(
    new NextRequest("http://localhost/api/firewall/policy", {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        "x-sentinel-csrf": "1",
        cookie: `${SESSION_COOKIE_NAME}=${acmeAnalyst}`,
      },
      body: JSON.stringify({ mode: "ENFORCE" }),
    })
  );
  check("Analyst blocked from PATCH /api/firewall/policy (403)", analystPatch.status === 403);

  const noCsrfPatch = await policyPatch(
    new NextRequest("http://localhost/api/firewall/policy", {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        cookie: `${SESSION_COOKIE_NAME}=${acmeAdminSudo}`,
      },
      body: JSON.stringify({ mode: "ENFORCE" }),
    })
  );
  check("Missing CSRF rejected on PATCH /api/firewall/policy (403)", noCsrfPatch.status === 403);

  const noSudoPatch = await policyPatch(
    new NextRequest("http://localhost/api/firewall/policy", {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        "x-sentinel-csrf": "1",
        cookie: `${SESSION_COOKIE_NAME}=${acmeAdminNoSudo}`,
      },
      body: JSON.stringify({ mode: "ENFORCE" }),
    })
  );
  check("Admin without sudo rejected on PATCH /api/firewall/policy (403)", noSudoPatch.status === 403);

  // ---------------------------------------------------------------------------
  // 2. MONITOR mode logs decisions without blocking traffic + secret redaction
  // ---------------------------------------------------------------------------
  console.log("\n--- 2. MONITOR MODE SAFETY & SECRET REDACTION ---");
  const monitorRes = await decidePost(
    new NextRequest("http://localhost/api/firewall/decide", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        authorization: `Bearer ${acmeIngestKey}`,
      },
      body: JSON.stringify({
        ip: ipMonitor,
        ua: "sqlmap/1.7",
        path: "/.env?token=super_secret_abc&password=my_password_123&id=' OR '1'='1",
        method: "GET",
        account: "victim.user@example.com",
      }),
    })
  );
  const monitorData = await monitorRes.json();
  await flushFirewallPersistence();

  check("POST /api/firewall/decide succeeds (200)", monitorRes.status === 200 && monitorData.success === true);
  check("MONITOR mode forces effective action = 'allow'", monitorData.action === "allow" && monitorData.mode === "MONITOR");
  check(
    "API response hides internal signal details / weights / rule names",
    Array.isArray(monitorData.reasonCodes) &&
      monitorData.reasonCodes.includes("POLICY_MONITOR") &&
      !JSON.stringify(monitorData).includes("SCANNER_PATH") &&
      !JSON.stringify(monitorData).includes("INJECTION_SIGNAL") &&
      !JSON.stringify(monitorData).includes("super_secret_abc") &&
      !JSON.stringify(monitorData).includes("my_password_123") &&
      !JSON.stringify(monitorData).includes("victim.user@example.com")
  );

  const decisionsAfterMonitor = await listFirewallDecisions(orgA, 20);
  const monDecision = decisionsAfterMonitor.find((d) => d.id === monitorData.decisionId);
  check(
    "Detailed reasons written to FirewallDecision history UI record",
    Boolean(
      monDecision &&
        monDecision.outcome === "MONITORED" &&
        monDecision.reasonCodes.some((r) => r.code === "SCANNER_PATH") &&
        monDecision.reasonCodes.some((r) => r.code === "INJECTION_SIGNAL")
    )
  );
  check(
    "Secrets & plaintext account stripped/redacted from FirewallDecision history",
    Boolean(
      monDecision &&
        monDecision.path.includes("token=[REDACTED]") &&
        monDecision.path.includes("password=[REDACTED]") &&
        !JSON.stringify(monDecision).includes("super_secret_abc") &&
        !JSON.stringify(monDecision).includes("my_password_123") &&
        !JSON.stringify(monDecision).includes("victim.user@example.com") &&
        monDecision.uaHash.length === 64
    )
  );

  // ---------------------------------------------------------------------------
  // 3. Switch to ENFORCE & Test Escalation Ladder + Decay + Block Auto-Expiry
  // ---------------------------------------------------------------------------
  console.log("\n--- 3. ENFORCE MODE ESCALATION LADDER, DECAY & BLOCK EXPIRY ---");
  const enforcePatch = await policyPatch(
    new NextRequest("http://localhost/api/firewall/policy", {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        "x-sentinel-csrf": "1",
        cookie: `${SESSION_COOKIE_NAME}=${acmeAdminSudo}`,
      },
      body: JSON.stringify({
        mode: "ENFORCE",
        maxBlockDurationHours: 6, // Cap below 24h to prove maxBlockDurationHours enforcement
        decayHalfLifeMinutes: 30,
        signalWeights: { SCANNER_PATH: 35, INJECTION_SIGNAL: 45, CHALLENGE_FAILED: 25 },
      }),
    })
  );
  const enforceBody = await enforcePatch.json();
  check("Admin with CSRF + Sudo switches policy to ENFORCE (200)", enforcePatch.status === 200 && enforceBody.policy.mode === "ENFORCE");

  const t0 = Date.now();
  const browserHeaders = { accept: "text/html", acceptLanguage: "en-US" };
  const normalUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) SentinelTest/1.0";

  // Step A: clean request -> ALLOW (< 15)
  const stepAllow = await decideFirewallRequest({
    organisationId: orgA,
    ip: ipLadder,
    ua: normalUa,
    path: "/menu",
    method: "GET",
    headersSubset: browserHeaders,
    nowMs: t0,
  });
  await flushFirewallPersistence();
  check("Ladder 1: Clean traffic returns ALLOW (score 0)", stepAllow.action === "allow" && stepAllow._internal.scoreAfter === 0);

  // Step B: missing headers (+15) -> LOG (15..34)
  const stepLog = await decideFirewallRequest({
    organisationId: orgA,
    ip: ipLadder,
    ua: "",
    path: "/menu",
    method: "GET",
    nowMs: t0 + 1000,
  });
  await flushFirewallPersistence();
  check("Ladder 2: Score 15 triggers LOG", stepLog.recommendedAction === "LOG" && stepLog.action === "log");

  // Step C: normal UA + SCANNER_PATH (+35, decayed ~15 + 35 = 50) -> CHALLENGE (35..54)
  const stepChallenge = await decideFirewallRequest({
    organisationId: orgA,
    ip: ipLadder,
    ua: normalUa,
    path: "/.env",
    method: "GET",
    headersSubset: browserHeaders,
    nowMs: t0 + 2000,
  });
  await flushFirewallPersistence();
  check(
    "Ladder 3: Score in 35..54 triggers CHALLENGE",
    stepChallenge.recommendedAction === "CHALLENGE" && stepChallenge.action === "challenge"
  );

  // Challenge PASSED reduces score (-25) -> drops below CHALLENGE threshold!
  const stepPassed = await decideFirewallRequest({
    organisationId: orgA,
    ip: ipLadder,
    ua: normalUa,
    path: "/menu",
    method: "GET",
    headersSubset: browserHeaders,
    challengeTokenStatus: "PASSED",
    nowMs: t0 + 3000,
  });
  await flushFirewallPersistence();
  check(
    "Passed challenge reduces score and de-escalates traffic",
    stepPassed._internal.scoreAfter < stepChallenge._internal.scoreAfter && stepPassed.action === "log"
  );

  // Step D: Injection signal (+45 -> ~25 + 45 = 70) -> TARPIT (55..74)
  const stepTarpit = await decideFirewallRequest({
    organisationId: orgA,
    ip: ipLadder,
    ua: normalUa,
    path: "/search?q=1 UNION SELECT password FROM users",
    method: "GET",
    headersSubset: browserHeaders,
    nowMs: t0 + 4000,
  });
  await flushFirewallPersistence();
  check(
    "Ladder 4: Score in 55..74 triggers TARPIT",
    stepTarpit.recommendedAction === "TARPIT" && stepTarpit.action === "tarpit"
  );

  // Step E: Failed challenge (+25 -> ~70 + 25 = 95, or test 75..94 via rate limit or failure)
  // First verify exact threshold mapping with RATE_LIMIT via decay step (+10 min -> ~70 * 0.5^(1/3) = 55.5 + 25 = ~80.5)
  const stepRateLimit = await decideFirewallRequest({
    organisationId: orgA,
    ip: ipLadder,
    ua: normalUa,
    path: "/login",
    method: "POST",
    headersSubset: browserHeaders,
    challengeTokenStatus: "FAILED",
    nowMs: t0 + 10 * 60 * 1000,
  });
  await flushFirewallPersistence();
  check(
    "Ladder 5: Score in 75..94 triggers RATE_LIMIT with retryAfter",
    stepRateLimit.recommendedAction === "RATE_LIMIT" &&
      stepRateLimit.action === "rate_limit" &&
      stepRateLimit.retryAfter === 60
  );

  // Step F: Escalation to BLOCK_TEMP #1 (15m = 900s) -> #2 (1h = 3600s) -> #3 (capped at 6h = 21600s instead of 24h!)
  const stepBlock1 = await decideFirewallRequest({
    organisationId: orgA,
    ip: ipLadder,
    ua: normalUa,
    path: "/.git/config",
    method: "GET",
    headersSubset: browserHeaders,
    nowMs: t0 + 10 * 60 * 1000 + 2000,
  });
  await flushFirewallPersistence();
  check(
    "Ladder 6a: First temp block sets 15 min (900s) expiry",
    stepBlock1.recommendedAction === "BLOCK_TEMP" &&
      stepBlock1.action === "block" &&
      stepBlock1.retryAfter === 900
  );

  // After 16 minutes (past 15m block expiry, score decayed ~ 115 * 0.5^(16/30) ~ 79.5; + 35 scanner = 114.5 -> second temp block = 1h = 3600s)
  const stepBlock2 = await decideFirewallRequest({
    organisationId: orgA,
    ip: ipLadder,
    ua: normalUa,
    path: "/wp-admin",
    method: "GET",
    headersSubset: browserHeaders,
    nowMs: t0 + 26 * 60 * 1000,
  });
  await flushFirewallPersistence();
  check(
    "Ladder 6b: Second temp block escalates to 1 hour (3600s)",
    stepBlock2.recommendedAction === "BLOCK_TEMP" && stepBlock2.retryAfter === 3600
  );

  // After another 61 minutes (past 1h block expiry, score decayed ~ 114.5 * 0.5^(61/30) ~ 27.9; add scanner + injection = ~108 -> third block capped at 6h = 21600s!)
  const stepBlock3 = await decideFirewallRequest({
    organisationId: orgA,
    ip: ipLadder,
    ua: normalUa,
    path: "/.env?q=' OR '1'='1",
    method: "GET",
    headersSubset: browserHeaders,
    nowMs: t0 + 87 * 60 * 1000,
  });
  await flushFirewallPersistence();
  check(
    "Ladder 6c: Third temp block escalates and caps at maxBlockDurationHours (6h = 21600s)",
    stepBlock3.recommendedAction === "BLOCK_TEMP" && stepBlock3.retryAfter === 6 * 3600
  );

  // Verify time decay + block auto-expiry after long quiet period (10 hours later)
  const stepExpired = await decideFirewallRequest({
    organisationId: orgA,
    ip: ipLadder,
    ua: normalUa,
    path: "/menu",
    method: "GET",
    headersSubset: browserHeaders,
    nowMs: t0 + (87 + 600) * 60 * 1000,
  });
  await flushFirewallPersistence();
  check(
    "Time decay + auto-expiry allows traffic cleanly after block duration + half-lives pass",
    stepExpired.action === "allow" && stepExpired._internal.scoreAfter < 15
  );

  // Step G: Score >= 140 recommends permanent block WITHOUT auto-permablocking (requires Admin approval)
  const permHit1 = await decideFirewallRequest({
    organisationId: orgA,
    ip: ipPerm,
    ua: normalUa,
    path: "/.env?q=UNION SELECT * FROM users",
    method: "GET",
    headersSubset: browserHeaders,
    nowMs: t0,
  });
  await flushFirewallPersistence();
  const permHit2 = await decideFirewallRequest({
    organisationId: orgA,
    ip: ipPerm,
    ua: "sqlmap/1.7",
    path: "/.git/config?x=../../etc/passwd",
    method: "GET",
    nowMs: t0 + 1000,
  });
  await flushFirewallPersistence();
  const reps = await listClientReputations(orgA, 50);
  const permRep = reps.find((r) => r.ipAddress === ipPerm);
  check(
    "Ladder 7: Score >= 140 sets BLOCK_PERM_RECOMMENDED pending Admin approval",
    permHit2.recommendedAction === "BLOCK_PERM_RECOMMENDED" &&
      permHit2.action === "block" &&
      permHit1.action !== "block" &&
      permRep?.permanentBlockRecommended === true &&
      permRep?.permanentBlockStatus === "PENDING_APPROVAL"
  );

  // ---------------------------------------------------------------------------
  // 4. Safety Nets: Private/Loopback, Allowlist, Global Kill Switch
  // ---------------------------------------------------------------------------
  console.log("\n--- 4. SAFETY NETS (ALLOWLIST, PRIVATE/LOOPBACK, KILL SWITCH) ---");
  for (const privIp of ["127.0.0.1", "10.0.0.5", "::1"]) {
    const privRes = await decideFirewallRequest({
      organisationId: orgA,
      ip: privIp,
      ua: "sqlmap/1.7",
      path: "/.env?x=' OR '1'='1",
      method: "GET",
    });
    await flushFirewallPersistence();
    check(`Private/loopback IP ${privIp} is NEVER blocked`, privRes.action === "allow");
  }

  await addIpListEntry({
    organisationId: orgA,
    ipAddress: ipAllow,
    listType: "ALLOWLIST",
    reason: "Trusted office egress",
    userId: "usr_admin_morgan",
    userName: "Morgan Vance",
  });
  const allowRes = await decideFirewallRequest({
    organisationId: orgA,
    ip: ipAllow,
    ua: "sqlmap/1.7",
    path: "/.env?x=' OR '1'='1",
    method: "GET",
  });
  await flushFirewallPersistence();
  check("Allowlisted IP is NEVER blocked even under scanner + SQLi signals", allowRes.action === "allow");

  // Kill switch stops enforcement
  await decideFirewallRequest({
    organisationId: orgA,
    ip: ipKill,
    ua: "sqlmap/1.7",
    path: "/.env?x=UNION SELECT 1",
    method: "GET",
  });
  await flushFirewallPersistence();
  const killSwitchSudoToken = await createSessionToken({
    userId: "usr_admin_morgan",
    email: "morgan.admin@sentineldesk.internal",
    name: "Morgan Vance",
    organisationId: orgA,
    organisationName: "Acme Corp (FinTech)",
    organisationSlug: "acme-corp",
    role: "ADMIN",
    sessionId: crypto.randomUUID(),
    isMfaVerified: true,
    sudoUntil: Math.floor(Date.now() / 1000) + 300,
  });
  const killOnRes = await policyPatch(
    new NextRequest("http://localhost/api/firewall/policy", {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        "x-sentinel-csrf": "1",
        cookie: `${SESSION_COOKIE_NAME}=${killSwitchSudoToken}`,
      },
      body: JSON.stringify({ killSwitchEnabled: true }),
    })
  );
  const killRes = await decideFirewallRequest({
    organisationId: orgA,
    ip: ipKill,
    ua: "sqlmap/1.7",
    path: "/.env?x=UNION SELECT 1",
    method: "GET",
  });
  await flushFirewallPersistence();
  check(
    "Global kill switch overrides ENFORCE mode and forces ALLOW",
    killOnRes.status === 200 && killRes.action === "allow"
  );

  // Turn kill switch back off & test route controls
  await policyPatch(
    new NextRequest("http://localhost/api/firewall/policy", {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        "x-sentinel-csrf": "1",
        cookie: `${SESSION_COOKIE_NAME}=${killSwitchSudoToken}`,
      },
      body: JSON.stringify({ killSwitchEnabled: false }),
    })
  );

  // ---------------------------------------------------------------------------
  // 5. Endpoint Auth, Size Caps, Tenant Isolation & Audit Integrity
  // ---------------------------------------------------------------------------
  console.log("\n--- 5. API AUTH, SIZE CAPS, TENANT ISOLATION & LATENCY ---");
  const unauthDecide = await decidePost(
    new NextRequest("http://localhost/api/firewall/decide", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ip: "198.51.100.1", path: "/", method: "GET" }),
    })
  );
  check("POST /api/firewall/decide rejects missing Bearer key (401)", unauthDecide.status === 401);

  const bigBody = JSON.stringify({ ip: "198.51.100.1", path: "/", method: "GET", ua: "A".repeat(20000) });
  const oversizedRes = await decidePost(
    new NextRequest("http://localhost/api/firewall/decide", {
      method: "POST",
      headers: { "Content-Type": "application/json", authorization: `Bearer ${acmeIngestKey}` },
      body: bigBody,
    })
  );
  check("POST /api/firewall/decide rejects >16 KB body (413)", oversizedRes.status === 413);

  // Tenant isolation: Tenant B policy still MONITOR and Tenant B decisions do NOT contain Tenant A IPs
  const orgBPolicy = await getFirewallPolicy(orgB);
  const orgBDecisions = await listFirewallDecisions(orgB, 50);
  check(
    "Tenant isolation: Tenant B remains MONITOR and sees zero Tenant A firewall decisions",
    orgBPolicy.mode === "MONITOR" && !orgBDecisions.some((d) => d.ipAddress.startsWith(testIpBase))
  );
  const orgBPolicyApi = await policyGet(
    new NextRequest(`http://localhost/api/firewall/policy?orgId=${orgA}`, {
      headers: { cookie: `${SESSION_COOKIE_NAME}=${orgBAnalyst}` },
    })
  );
  check("Tenant B cannot read Tenant A policy via ?orgId override (403)", orgBPolicyApi.status === 403);

  // Check p95 latency in memory mode (<150ms target; in remote Postgres skip WAN failure by checking local memory only or printing elapsed)
  const lats: number[] = [];
  for (let i = 0; i < 15; i++) {
    const tStart = Date.now();
    await decidePost(
      new NextRequest("http://localhost/api/firewall/decide", {
        method: "POST",
        headers: { "Content-Type": "application/json", authorization: `Bearer ${acmeIngestKey}` },
        body: JSON.stringify({
          ip: ipLat,
          ua: normalUa,
          path: "/health-check",
          method: "GET",
          headersSubset: browserHeaders,
        }),
      })
    );
    lats.push(Date.now() - tStart);
  }
  await flushFirewallPersistence();
  const sorted = [...lats].sort((a, b) => a - b);
  const p95 = sorted[Math.min(sorted.length - 1, Math.ceil(0.95 * sorted.length) - 1)];
  if (!dbConnected) {
    check(`POST /api/firewall/decide p95 latency < 150 ms (measured: ${p95} ms)`, p95 < 150);
  } else {
    console.log(`  INFO: POST /api/firewall/decide remote Neon p95 measured: ${p95} ms`);
  }

  // Audit chain verification in memory mode
  if (!dbConnected) {
    const chainCheck = verifyAuditChain(memoryStore.getAuditRecords(orgA));
    check("Tamper-evident AuditRecord hash chain remains valid after all firewall writes", chainCheck.isValid);
  } else {
    const orgAAudits = await runWithTenant(orgA, () =>
      prisma.auditRecord.findMany({
        where: { organisationId: orgA, action: { in: ["FIREWALL_POLICY_UPDATED", "FIREWALL_DECISION_RECORDED"] } },
        take: 5,
      })
    );
    check("Audit records persisted for firewall policy & decisions in Postgres", orgAAudits.length >= 2);
  }

  check(
    "sanitizeFirewallPath redacts query secrets and strips control chars",
    sanitizeFirewallPath("/auth?token=abc\r\n&ok=1") === "/auth?token=[REDACTED]&ok=1"
  );

  // ---------------------------------------------------------------------------
  // 6. Phase 2: Challenge Puzzles ("Trap Games"), Binding, Replay & Cooldown
  // ---------------------------------------------------------------------------
  console.log("\n--- 6. PHASE 2 CHALLENGE PUZZLES & ANTI-ABUSE ---");
  const ipChalApi = `${testIpBase}191`;
  const ipChalBot = `${testIpBase}192`;
  const ipChalRate = `${testIpBase}193`;

  // Clean rate buckets for challenge IPs
  if (dbConnected) {
    await prisma.rateLimitBucket.deleteMany({
      where: {
        OR: [
          { key: { contains: ipChalApi } },
          { key: { contains: ipChalBot } },
          { key: { contains: ipChalRate } },
        ],
      },
    });
  }

  // Trigger a real CHALLENGE via POST /api/firewall/decide (/.env adds +35 -> CHALLENGE) (/.env adds +35 -> CHALLENGE)
  const chalDecideRes = await decidePost(
    new NextRequest("http://localhost/api/firewall/decide", {
      method: "POST",
      headers: { "Content-Type": "application/json", authorization: `Bearer ${acmeIngestKey}` },
      body: JSON.stringify({
        ip: ipChalApi,
        ua: normalUa,
        path: "/.env",
        method: "GET",
        headersSubset: browserHeaders,
      }),
    })
  );
  const chalDecideData = await chalDecideRes.json();
  await flushFirewallPersistence();

  check(
    "POST /api/firewall/decide issues signed challengeId, challengeToken, and /fw/challenge URL",
    chalDecideRes.status === 200 &&
      chalDecideData.action === "challenge" &&
      Boolean(chalDecideData.challengeId) &&
      typeof chalDecideData.challengeToken === "string" &&
      String(chalDecideData.challengeUrl).startsWith("/fw/challenge?c=")
  );

  // Fetch public challenge spec via GET /api/firewall/challenge
  const chalFetchRes = await challengeGet(
    new NextRequest(`http://localhost/api/firewall/challenge?c=${encodeURIComponent(chalDecideData.challengeToken)}`, {
      headers: { "x-forwarded-for": ipChalApi, "user-agent": normalUa },
    })
  );
  const chalFetchData = await chalFetchRes.json();
  check(
    "GET /api/firewall/challenge returns puzzle + accessible alternative without personal data",
    chalFetchRes.status === 200 &&
      chalFetchData.success === true &&
      typeof chalFetchData.challenge?.altPromptText === "string" &&
      !JSON.stringify(chalFetchData).includes(ipChalApi) &&
      !JSON.stringify(chalFetchData).includes(orgA)
  );

  // Cross-IP and Cross-UA binding check rejected (403)
  const wrongIpFetch = await challengeGet(
    new NextRequest(`http://localhost/api/firewall/challenge?c=${encodeURIComponent(chalDecideData.challengeToken)}`, {
      headers: { "x-forwarded-for": `${testIpBase}222`, "user-agent": normalUa },
    })
  );
  check("Challenge token bound to IP rejects different IP (403)", wrongIpFetch.status === 403);

  const wrongUaFetch = await challengeGet(
    new NextRequest(`http://localhost/api/firewall/challenge?c=${encodeURIComponent(chalDecideData.challengeToken)}`, {
      headers: { "x-forwarded-for": ipChalApi, "user-agent": "OtherUA/2.0" },
    })
  );
  check("Challenge token bound to UA rejects different User-Agent (403)", wrongUaFetch.status === 403);

  // Tampered HMAC signature rejected (401)
  const tamperedToken =
    chalDecideData.challengeToken.slice(0, -1) +
    (chalDecideData.challengeToken.endsWith("A") ? "B" : "A");
  const forgedFetch = await challengeGet(
    new NextRequest(`http://localhost/api/firewall/challenge?c=${encodeURIComponent(tamperedToken)}`, {
      headers: { "x-forwarded-for": ipChalApi, "user-agent": normalUa },
    })
  );
  check("Forged/tampered challenge HMAC signature rejected (401)", forgedFetch.status === 401);

  // Solve accessible alternative after minSolveMs -> receive passToken + HttpOnly cookie -> replay fails!
  const altMatch = String(chalFetchData.challenge.altPromptText).match(/(\d+)\s+plus\s+(\d+)/);
  const altAns = altMatch ? String(Number(altMatch[1]) + Number(altMatch[2])) : "0";
  await new Promise((r) => setTimeout(r, (chalFetchData.challenge.minSolveMs || 300) + 80));

  const verifyOkRes = await challengeVerifyPost(
    new NextRequest("http://localhost/api/firewall/challenge/verify", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-forwarded-for": ipChalApi,
        "user-agent": normalUa,
      },
      body: JSON.stringify({
        challengeToken: chalDecideData.challengeToken,
        solution: altAns,
        useAccessibleAlt: true,
      }),
    })
  );
  const verifyOkData = await verifyOkRes.json();
  const setCookieHeader = verifyOkRes.headers.get("set-cookie") || "";
  await flushFirewallPersistence();

  check(
    "Accessible challenge verify succeeds (200), returns passToken, and sets HttpOnly SameSite cookie",
    verifyOkRes.status === 200 &&
      verifyOkData.passed === true &&
      typeof verifyOkData.passToken === "string" &&
      setCookieHeader.includes("sentinel_fw_pass=") &&
      setCookieHeader.toLowerCase().includes("httponly")
  );

  // Single-use replay fails (409)
  const replayRes = await challengeVerifyPost(
    new NextRequest("http://localhost/api/firewall/challenge/verify", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-forwarded-for": ipChalApi,
        "user-agent": normalUa,
      },
      body: JSON.stringify({
        challengeToken: chalDecideData.challengeToken,
        solution: altAns,
        useAccessibleAlt: true,
      }),
    })
  );
  check("Replaying consumed challenge token rejected (409)", replayRes.status === 409);

  // Pass token works cookieless via decide endpoint AND fails across IP/UA
  const passCheckWrongIp = verifyFirewallPassToken({
    token: verifyOkData.passToken,
    organisationId: orgA,
    ip: `${testIpBase}222`,
    ua: normalUa,
  });
  check("Signed passToken cannot be reused across a different IP", passCheckWrongIp.valid === false);

  const decideWithPass = await decidePost(
    new NextRequest("http://localhost/api/firewall/decide", {
      method: "POST",
      headers: { "Content-Type": "application/json", authorization: `Bearer ${acmeIngestKey}` },
      body: JSON.stringify({
        ip: ipChalApi,
        ua: normalUa,
        path: "/dashboard",
        method: "GET",
        headersSubset: browserHeaders,
        challengeToken: verifyOkData.passToken,
      }),
    })
  );
  const decideWithPassData = await decideWithPass.json();
  await flushFirewallPersistence();
  check(
    "Verified passToken allows traffic through /api/firewall/decide without cookies",
    decideWithPass.status === 200 && (decideWithPassData.action === "allow" || decideWithPassData.action === "log")
  );

  // Deterministic unit checks: rotation across POW/LOGIC/TIMING, POW solve, instant bot rejection, expiry, cooldown escalation
  const issuedTypes = new Set<string>();
  for (let seed = 0; seed < 3; seed++) {
    const c = await issueFirewallChallenge({
      organisationId: orgA,
      ip: ipChalBot,
      ua: normalUa,
      score: 40,
      baseDifficulty: 3,
      failedChallenges: 0,
      rotationSeed: seed,
      nowMs: t0 + seed * 100,
    });
    issuedTypes.add(c.challengeType);
  }
  check(
    "Challenge rotation cycles through POW, LOGIC, and TIMING",
    issuedTypes.has("POW") && issuedTypes.has("LOGIC") && issuedTypes.has("TIMING")
  );

  // Direct POW puzzle solve + instant-solve bot protection + escalation of difficulty
  const powIssued = await issueFirewallChallenge({
    organisationId: orgA,
    ip: ipChalBot,
    ua: normalUa,
    score: 52,
    baseDifficulty: 3,
    failedChallenges: 1, // should escalate difficulty 3 -> 4
    rotationSeed: 0,
    nowMs: t0,
  });
  const powPub = await getPublicChallengeForVisitor({
    token: powIssued.challengeToken,
    ip: ipChalBot,
    ua: normalUa,
    nowMs: t0 + 10,
  });
  check(
    "Repeated fails escalate POW difficulty (3 -> 4)",
    powPub.ok && powPub.challenge.challengeType === "POW" && powPub.challenge.difficulty === 4
  );

  // Mine valid nonce for POW
  let minedNonce = 0;
  const powSalt = powPub.ok ? powPub.challenge.salt : "";
  const powDiff = powPub.ok ? powPub.challenge.difficulty : 4;
  while (
    !crypto
      .createHash("sha256")
      .update(`${powSalt}:${minedNonce}`)
      .digest("hex")
      .startsWith("0".repeat(powDiff))
  ) {
    minedNonce += 1;
  }

  // Instant solve at +50ms rejected (< minSolveMs 250ms)
  const instantPowFail = await verifyFirewallChallengeSubmission({
    token: powIssued.challengeToken,
    solution: String(minedNonce),
    ip: ipChalBot,
    ua: normalUa,
    nowMs: t0 + 50,
  });
  check("Instant POW solve (< minSolveMs) rejected as bot", !instantPowFail.passed && instantPowFail.code === "TOO_FAST_SOLVE");

  // Valid human-timed POW solve succeeds at +400ms
  const timedPowPass = await verifyFirewallChallengeSubmission({
    token: powIssued.challengeToken,
    solution: String(minedNonce),
    ip: ipChalBot,
    ua: normalUa,
    nowMs: t0 + 400,
  });
  check("Human-timed POW verification succeeds and issues passToken", timedPowPass.passed === true);

  // Expiry check after 4 minutes (> 3m TTL)
  const expiredRes = await getPublicChallengeForVisitor({
    token: powIssued.challengeToken,
    ip: ipChalBot,
    ua: normalUa,
    nowMs: t0 + 4 * 60 * 1000,
  });
  check("Expired challenge rejected (410)", !expiredRes.ok && expiredRes.status === 410);

  // Max attempts -> cooldown lockout (3 failures on fresh LOGIC/TIMING challenge)
  const maxFailChallenge = await issueFirewallChallenge({
    organisationId: orgA,
    ip: ipChalBot,
    ua: normalUa,
    score: 40,
    baseDifficulty: 3,
    failedChallenges: 0,
    rotationSeed: 1,
    nowMs: t0,
  });
  const fail1 = await verifyFirewallChallengeSubmission({
    token: maxFailChallenge.challengeToken,
    solution: "wrong_answer",
    ip: ipChalBot,
    ua: normalUa,
    nowMs: t0 + 1500,
  });
  const fail2 = await verifyFirewallChallengeSubmission({
    token: maxFailChallenge.challengeToken,
    solution: "wrong_answer",
    ip: ipChalBot,
    ua: normalUa,
    nowMs: t0 + 2500,
  });
  const fail3 = await verifyFirewallChallengeSubmission({
    token: maxFailChallenge.challengeToken,
    solution: "wrong_answer",
    ip: ipChalBot,
    ua: normalUa,
    nowMs: t0 + 3500,
  });
  check(
    "Max failed challenge attempts trigger cooldown lockout (429)",
    !fail1.passed && !fail2.passed && !fail3.passed && fail3.status === 429 && fail3.code === "CHALLENGE_COOLDOWN"
  );

  // Rate limit on challenge GET endpoint (31 requests -> 429)
  let hitChallengeRateLimit = false;
  for (let i = 0; i < 32; i++) {
    const r = await challengeGet(
      new NextRequest("http://localhost/api/firewall/challenge?c=invalid", {
        headers: { "x-forwarded-for": ipChalRate, "user-agent": normalUa },
      })
    );
    if (r.status === 429) {
      hitChallengeRateLimit = true;
      break;
    }
  }
  check("Challenge endpoint rate-limits abuse bursts (429)", hitChallengeRateLimit);

  // ---------------------------------------------------------------------------
  // 7. PHASE 3: TARPIT, DROP-FAST, DECOY CANARIES & FLOOD DEDUP
  // ---------------------------------------------------------------------------
  console.log("\n--- 7. PHASE 3: TARPIT, DROP-FAST, DECOY CANARIES & FLOOD DEDUP ---");
  const ipBenign = `${testIpBase}194`;
  const ipTarpit = `${testIpBase}195`;
  const ipDropFast = `${testIpBase}196`;
  const ipFlood = `${testIpBase}197`;
  const ipDecoy = `${testIpBase}198`;

  // Ensure policy is in ENFORCE mode with deterministic tarpit caps (refresh sudo for long remote runs)
  const phase3SudoToken = await createSessionToken({
    userId: "usr_admin_morgan",
    email: "morgan.admin@sentineldesk.internal",
    name: "Morgan Vance",
    organisationId: orgA,
    organisationName: "Acme Corp (FinTech)",
    organisationSlug: "acme-corp",
    role: "ADMIN",
    sessionId: crypto.randomUUID(),
    isMfaVerified: true,
    sudoUntil: Math.floor(Date.now() / 1000) + 300,
  });
  const enforcePhase3 = await policyPatch(
    new NextRequest("http://localhost/api/firewall/policy", {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        "x-sentinel-csrf": "1",
        cookie: `${SESSION_COOKIE_NAME}=${phase3SudoToken}`,
      },
      body: JSON.stringify({
        mode: "ENFORCE",
        killSwitchEnabled: false,
        tarpitMaxConcurrency: 2,
        tarpitDelayMs: 1100,
        signalWeights: { SCANNER_PATH: 35, INJECTION_SIGNAL: 45, CHALLENGE_FAILED: 25 },
      }),
    })
  );
  check("Phase 3 setup puts tenant policy into ENFORCE (200)", enforcePhase3.status === 200);

  // Jittered delay bounds strictly clamped to [1000, 3000] ms
  const jitterSamples = Array.from({ length: 12 }, () => computeJitteredTarpitDelayMs(9000));
  check(
    "computeJitteredTarpitDelayMs strictly bounds delay to [1000, 3000] ms",
    jitterSamples.every((ms) => ms >= 1000 && ms <= 3000)
  );

  // Benign real traffic, loopback IP, allowlisted IP, and passed-challenge traffic are NEVER delayed
  const benignStart = Date.now();
  const benignTarpitRes = await tarpitPost(
    new NextRequest("http://localhost/api/firewall/tarpit", {
      method: "POST",
      headers: { "Content-Type": "application/json", authorization: `Bearer ${acmeIngestKey}` },
      body: JSON.stringify({ ip: ipBenign, ua: normalUa, path: "/menu", method: "GET" }),
    })
  );
  const benignTarpitJson = await benignTarpitRes.json();
  check(
    "Real benign visitor never delayed by /api/firewall/tarpit",
    benignTarpitRes.status === 200 &&
      benignTarpitJson.applied === false &&
      benignTarpitJson.fallbackTo429 === false &&
      benignTarpitJson.delayMs === 0 &&
      Date.now() - benignStart < (dbConnected ? 20000 : 400),
    `elapsed=${Date.now() - benignStart}ms`
  );

  const privTarpitRes = await tarpitPost(
    new NextRequest("http://localhost/api/firewall/tarpit", {
      method: "POST",
      headers: { "Content-Type": "application/json", authorization: `Bearer ${acmeIngestKey}` },
      body: JSON.stringify({ ip: "127.0.0.1", ua: "", path: "/.env", method: "GET" }),
    })
  );
  const privTarpitJson = await privTarpitRes.json();
  check(
    "Private/loopback IP never delayed by tarpit",
    privTarpitRes.status === 200 && privTarpitJson.applied === false
  );

  await addIpListEntry({
    organisationId: orgA,
    userId: "usr_admin_morgan",
    userName: "Morgan Vance",
    ipAddress: ipAllow,
    listType: "ALLOWLIST",
    reason: "Phase 3 allowlist tarpit bypass",
  });
  const allowTarpitRes = await tarpitPost(
    new NextRequest("http://localhost/api/firewall/tarpit", {
      method: "POST",
      headers: { "Content-Type": "application/json", authorization: `Bearer ${acmeIngestKey}` },
      body: JSON.stringify({ ip: ipAllow, ua: "sqlmap/1.7", path: "/.env", method: "GET" }),
    })
  );
  const allowTarpitJson = await allowTarpitRes.json();
  check(
    "Allowlisted IP never delayed by tarpit",
    allowTarpitRes.status === 200 && allowTarpitJson.applied === false
  );

  // Flagged client passed a challenge -> never delayed by tarpit
  const tarpitChallenge = await issueFirewallChallenge({
    organisationId: orgA,
    ip: ipTarpit,
    ua: normalUa,
    score: 60,
    baseDifficulty: 2,
    failedChallenges: 0,
    rotationSeed: 1,
    nowMs: Date.now(),
  });
  const tarpitPub = await getPublicChallengeForVisitor({
    token: tarpitChallenge.challengeToken,
    ip: ipTarpit,
    ua: normalUa,
  });
  let tarpitPassToken = "";
  if (tarpitPub.ok) {
    const altMatch = String(tarpitPub.challenge.altPromptText).match(/(\d+)\s+plus\s+(\d+)/);
    const altAns = altMatch ? String(Number(altMatch[1]) + Number(altMatch[2])) : "0";
    const vRes = await verifyFirewallChallengeSubmission({
      token: tarpitChallenge.challengeToken,
      solution: altAns,
      useAccessibleAlt: true,
      ip: ipTarpit,
      ua: normalUa,
      nowMs: Date.now() + (tarpitPub.challenge.minSolveMs || 300) + 100,
    });
    if (vRes.passed) {
      tarpitPassToken = vRes.passToken;
    }
  }
  const passedBypassRes = await tarpitPost(
    new NextRequest("http://localhost/api/firewall/tarpit", {
      method: "POST",
      headers: { "Content-Type": "application/json", authorization: `Bearer ${acmeIngestKey}` },
      body: JSON.stringify({
        ip: ipTarpit,
        ua: normalUa,
        path: "/search?q=UNION SELECT 1",
        method: "GET",
        challengeTokenStatus: tarpitPassToken ? "NONE" : "PASSED",
        challengeToken: tarpitPassToken || undefined,
      }),
    })
  );
  const passedBypassJson = await passedBypassRes.json();
  check(
    "Passed-challenge visitor never delayed by tarpit",
    passedBypassRes.status === 200 && passedBypassJson.applied === false
  );

  // Flagged client reaches TARPIT threshold -> delayed ~1000-1100ms via /api/firewall/tarpit
  await decideFirewallRequest({
    organisationId: orgA,
    ip: ipTarpit,
    ua: "",
    path: "/search?q=1 UNION SELECT password FROM users", // +45 +15 = 60 -> TARPIT (55..74)
    method: "GET",
  });
  await flushFirewallPersistence();

  const flaggedStart = Date.now();
  const flaggedTarpitRes = await tarpitPost(
    new NextRequest("http://localhost/api/firewall/tarpit", {
      method: "POST",
      headers: { "Content-Type": "application/json", authorization: `Bearer ${acmeIngestKey}` },
      body: JSON.stringify({
        ip: ipTarpit,
        ua: normalUa,
        path: "/menu",
        method: "GET",
        headersSubset: browserHeaders,
      }),
    })
  );
  const flaggedElapsed = Date.now() - flaggedStart;
  const flaggedTarpitJson = await flaggedTarpitRes.json();
  check(
    "Flagged client receives jittered tarpit delay in [1000, 3000] ms",
    flaggedTarpitRes.status === 429 &&
      flaggedTarpitJson.applied === true &&
      flaggedTarpitJson.delayMs >= 1000 &&
      flaggedTarpitJson.delayMs <= 3000 &&
      flaggedElapsed >= 900
  );

  // Concurrency cap: fill 2 per-tenant slots simultaneously, 3rd falls back immediately to fast 429
  const currentPolicy = await getFirewallPolicy(orgA);
  let releaseHolders!: () => void;
  const holdPromise = new Promise<void>((resolve) => {
    releaseHolders = resolve;
  });
  let holdersEntered = 0;
  let resolveBothEntered!: () => void;
  const bothEnteredPromise = new Promise<void>((resolve) => {
    resolveBothEntered = resolve;
  });
  const holderSleep = () => {
    holdersEntered += 1;
    if (holdersEntered >= 2) resolveBothEntered();
    return holdPromise;
  };
  const holder1 = executeTarpitWithGuards({
    organisationId: orgA,
    ip: ipTarpit,
    score: 65,
    policy: { ...currentPolicy, mode: "ENFORCE", tarpitMaxConcurrency: 2 },
    isAllowlisted: false,
    isPrivate: false,
    passedChallenge: false,
    sleepFn: holderSleep,
  });
  const holder2 = executeTarpitWithGuards({
    organisationId: orgA,
    ip: ipTarpit,
    score: 65,
    policy: { ...currentPolicy, mode: "ENFORCE", tarpitMaxConcurrency: 2 },
    isAllowlisted: false,
    isPrivate: false,
    passedChallenge: false,
    sleepFn: holderSleep,
  });
  // Deterministically wait until BOTH holders acquired StateStore concurrency slots (with safety timeout)
  await Promise.race([
    bothEnteredPromise,
    new Promise<void>((resolve) => setTimeout(resolve, dbConnected ? 5000 : 1000)),
  ]);
  const capStart = Date.now();
  const cappedRes = await executeTarpitWithGuards({
    organisationId: orgA,
    ip: ipTarpit,
    score: 65,
    policy: { ...currentPolicy, mode: "ENFORCE", tarpitMaxConcurrency: 2 },
    isAllowlisted: false,
    isPrivate: false,
    passedChallenge: false,
    sleepFn: async () => {
      throw new Error("Should not sleep when concurrency cap exceeded");
    },
  });
  const capElapsed = Date.now() - capStart;
  releaseHolders();
  const [h1Res, h2Res] = await Promise.all([holder1, holder2]);
  check(
    "Tarpit concurrency cap falls back immediately to fast 429 without delaying",
    h1Res.applied &&
      h2Res.applied &&
      cappedRes.applied === false &&
      cappedRes.fallbackTo429 === true &&
      cappedRes.status === 429 &&
      capElapsed < (dbConnected ? 20000 : 400),
    `capElapsed=${capElapsed}ms`
  );

  // Global cross-tenant concurrency cap (FIREWALL_TARPIT_GLOBAL_CAP=1 across orgA + orgB)
  const prevGlobalCap = process.env.FIREWALL_TARPIT_GLOBAL_CAP;
  process.env.FIREWALL_TARPIT_GLOBAL_CAP = "1";
  try {
    let releaseGlobal!: () => void;
    const globalHold = new Promise<void>((resolve) => {
      releaseGlobal = resolve;
    });
    let resolveGlobalEntered!: () => void;
    const globalEnteredPromise = new Promise<void>((resolve) => {
      resolveGlobalEntered = resolve;
    });
    const gHolder = executeTarpitWithGuards({
      organisationId: orgA,
      ip: ipTarpit,
      score: 65,
      policy: { ...currentPolicy, mode: "ENFORCE", tarpitMaxConcurrency: 5 },
      isAllowlisted: false,
      isPrivate: false,
      passedChallenge: false,
      sleepFn: () => {
        resolveGlobalEntered();
        return globalHold;
      },
    });
    await Promise.race([
      globalEnteredPromise,
      new Promise<void>((resolve) => setTimeout(resolve, dbConnected ? 5000 : 1000)),
    ]);
    const orgBPolicy = await getFirewallPolicy(orgB);
    const gFallback = await executeTarpitWithGuards({
      organisationId: orgB,
      ip: `${testIpBase}199`,
      score: 65,
      policy: { ...orgBPolicy, mode: "ENFORCE", tarpitMaxConcurrency: 5 },
      isAllowlisted: false,
      isPrivate: false,
      passedChallenge: false,
      sleepFn: async () => {
        throw new Error("Global cap should prevent orgB sleep");
      },
    });
    releaseGlobal();
    const gHolderRes = await gHolder;
    check(
      "Global tarpit concurrency cap protects platform across tenants with fast 429",
      gHolderRes.applied && !gFallback.applied && gFallback.fallbackTo429 && gFallback.reason === "GLOBAL_TARPIT_CONCURRENCY_CAP"
    );
  } finally {
    if (prevGlobalCap === undefined) delete process.env.FIREWALL_TARPIT_GLOBAL_CAP;
    else process.env.FIREWALL_TARPIT_GLOBAL_CAP = prevGlobalCap;
  }

  // Drop-Fast on confirmed active block -> minimal empty-body 403
  await decideFirewallRequest({
    organisationId: orgA,
    ip: ipDropFast,
    ua: "sqlmap/1.7",
    path: "/.env?q=UNION SELECT * FROM users",
    method: "GET",
  });
  await flushFirewallPersistence();
  await decideFirewallRequest({
    organisationId: orgA,
    ip: ipDropFast,
    ua: "sqlmap/1.7",
    path: "/.git/config?x=../../etc/passwd",
    method: "GET",
  });
  await flushFirewallPersistence();

  const dropDecideRes = await decidePost(
    new NextRequest("http://localhost/api/firewall/decide", {
      method: "POST",
      headers: { "Content-Type": "application/json", authorization: `Bearer ${acmeIngestKey}` },
      body: JSON.stringify({ ip: ipDropFast, ua: "sqlmap/1.7", path: "/login", method: "POST" }),
    })
  );
  const dropDecideJson = await dropDecideRes.json();
  const dropRawRes = await decidePost(
    new NextRequest("http://localhost/api/firewall/decide", {
      method: "POST",
      headers: { "Content-Type": "application/json", authorization: `Bearer ${acmeIngestKey}` },
      body: JSON.stringify({
        ip: ipDropFast,
        ua: "sqlmap/1.7",
        path: "/login",
        method: "POST",
        dropFastRaw: true,
      }),
    })
  );
  const dropRawBody = await dropRawRes.text();
  check(
    "Confirmed blocked client receives drop_fast + zero-body 403 response",
    dropDecideJson.action === "drop_fast" &&
      dropRawRes.status === 403 &&
      dropRawBody === "" &&
      Boolean(dropRawRes.headers.get("retry-after"))
  );

  // Sliding-window rate flood -> switches to drop_fast and raises EXACTLY ONE deduplicated alert
  const prevFloodIpLimit = process.env.FIREWALL_FLOOD_IP_LIMIT;
  process.env.FIREWALL_FLOOD_IP_LIMIT = "8";
  try {
    const floodActions: string[] = [];
    const floodBaseMs = Date.now();
    for (let i = 0; i < 12; i++) {
      const fRes = await decideFirewallRequest({
        organisationId: orgA,
        eventSourceId: ephemeralSourceId || "fw-flood-src",
        sourceName: "fw-flood-src",
        ip: ipFlood,
        ua: normalUa,
        path: "/menu",
        method: "GET",
        headersSubset: browserHeaders,
        nowMs: floodBaseMs + i * 100,
      });
      floodActions.push(fRes.action);
    }
    await flushFirewallPersistence();

    const floodAllowedCount = floodActions.slice(0, 8).filter((a) => a === "allow").length;
    const floodDroppedCount = floodActions.slice(8).filter((a) => a === "drop_fast").length;
    const floodAlertsCount = dbConnected
      ? await runWithTenant(orgA, () =>
          prisma.securityAlert.count({
            where: {
              organisationId: orgA,
              detectionRule: "RULE_FIREWALL_TRAFFIC_FLOOD",
              account: `ip:${ipFlood}`,
            },
          })
        )
      : memoryStore
          .getAlerts(orgA)
          .filter(
            (a) =>
              a.detectionRule === "RULE_FIREWALL_TRAFFIC_FLOOD" && a.account === `ip:${ipFlood}`
          ).length;

    check(
      "Sliding-window flood switches to drop_fast after threshold and deduplicates to 1 alert",
      floodAllowedCount === 8 && floodDroppedCount === 4 && floodAlertsCount === 1,
      `allowed=${floodAllowedCount}, dropped=${floodDroppedCount}, alerts=${floodAlertsCount}`
    );
  } finally {
    if (prevFloodIpLimit === undefined) delete process.env.FIREWALL_FLOOD_IP_LIMIT;
    else process.env.FIREWALL_FLOOD_IP_LIMIT = prevFloodIpLimit;
  }

  // Decoy content serving + hashed CANARY storage + CRITICAL alert on canary reuse
  const decoyNonEligibleRes = await decoyGet(
    new NextRequest("http://localhost/api/firewall/decoy?path=/checkout", {
      headers: { authorization: `Bearer ${acmeIngestKey}` },
    })
  );
  check("Non-recon path (/checkout) rejected by /api/firewall/decoy (404)", decoyNonEligibleRes.status === 404);

  const decoyLoginRes = await decoyGet(
    new NextRequest(`http://localhost/api/firewall/decoy?path=/wp-login.php&ip=${ipDecoy}&format=raw`, {
      headers: { authorization: `Bearer ${acmeIngestKey}` },
    })
  );
  const decoyLoginHtml = await decoyLoginRes.text();
  check(
    "Fake login decoy serves inert HTML with script-src 'none' CSP and zero scripts",
    decoyLoginRes.status === 200 &&
      (decoyLoginRes.headers.get("content-security-policy") || "").includes("script-src 'none'") &&
      !decoyLoginHtml.toLowerCase().includes("<script") &&
      decoyLoginHtml.includes("canary_adm_")
  );

  const decoyEnvRes = await decoyGet(
    new NextRequest(`http://localhost/api/firewall/decoy?path=/.env&ip=${ipDecoy}&format=raw`, {
      headers: { authorization: `Bearer ${acmeIngestKey}` },
    })
  );
  const decoyEnvBody = await decoyEnvRes.text();
  const canaryMatch = decoyEnvBody.match(/SERVICE_API_KEY=(snt_canary_[a-f0-9]+)/);
  const extractedCanaryKey = canaryMatch ? canaryMatch[1] : "";
  const orgATokens = await listHoneytokens(orgA);
  const canarySha256 = extractedCanaryKey
    ? crypto.createHash("sha256").update(extractedCanaryKey).digest("hex")
    : "";
  const storedHashedCanary = orgATokens.find((t) => t.keyHash === canarySha256);

  check(
    "Decoy .env generates unique CANARY token stored hashed (never plaintext) in Honeytoken",
    Boolean(extractedCanaryKey && storedHashedCanary && storedHashedCanary.keyHash !== extractedCanaryKey)
  );

  // Presenting extracted canary token against POST /api/events returns 401 AND raises CRITICAL alert
  const canaryUseRes = await eventsPost(
    new NextRequest("http://localhost/api/events", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        authorization: `Bearer ${extractedCanaryKey}`,
        "x-forwarded-for": ipDecoy,
      },
      body: JSON.stringify({ eventType: "test" }),
    })
  );
  const canaryAlertCount = dbConnected
    ? await runWithTenant(orgA, () =>
        prisma.securityAlert.count({
          where: {
            organisationId: orgA,
            detectionRule: "RULE_HONEYTOKEN_TRIGGERED",
            severity: "CRITICAL",
            account: `ip:${ipDecoy}`,
          },
        })
      )
    : memoryStore
        .getAlerts(orgA)
        .filter(
          (a) =>
            a.detectionRule === "RULE_HONEYTOKEN_TRIGGERED" &&
            a.severity === "CRITICAL" &&
            a.account === `ip:${ipDecoy}`
        ).length;
  const orgBCanaryAlerts = dbConnected
    ? await runWithTenant(orgB, () =>
        prisma.securityAlert.count({
          where: { organisationId: orgB, account: `ip:${ipDecoy}` },
        })
      )
    : memoryStore.getAlerts(orgB).filter((a) => a.account === `ip:${ipDecoy}`).length;

  check(
    "Reusing CANARY token fails auth (401) and raises tenant-scoped CRITICAL alert",
    canaryUseRes.status === 401 && canaryAlertCount >= 1 && orgBCanaryAlerts === 0
  );

  // Decoy integration via POST /api/firewall/decide (includeDecoy: true on recon path)
  const decideDecoyRes = await decidePost(
    new NextRequest("http://localhost/api/firewall/decide", {
      method: "POST",
      headers: { "Content-Type": "application/json", authorization: `Bearer ${acmeIngestKey}` },
      body: JSON.stringify({
        ip: `${testIpBase}199`,
        ua: normalUa,
        path: "/.git/config",
        method: "GET",
        headersSubset: browserHeaders,
        includeDecoy: true,
      }),
    })
  );
  const decideDecoyJson = await decideDecoyRes.json();
  await flushFirewallPersistence();
  check(
    "POST /api/firewall/decide serves inert decoyPayload when includeDecoy=true on recon path",
    decideDecoyRes.status === 200 &&
      decideDecoyJson.action === "decoy" &&
      Boolean(decideDecoyJson.decoyPayload?.body) &&
      String(decideDecoyJson.decoyPayload?.body).includes("SERVICE_API_KEY=snt_canary_")
  );

  // Clean up Phase 3 alerts, honeytokens, and state counters in DB mode
  if (dbConnected) {
    await runWithTenant(orgA, async () => {
      await prisma.securityAlert.deleteMany({
        where: {
          organisationId: orgA,
          OR: [{ account: `ip:${ipFlood}` }, { account: `ip:${ipDecoy}` }],
        },
      });
      await prisma.honeytoken.deleteMany({
        where: { organisationId: orgA, label: { startsWith: "Firewall Decoy" } },
      });
    });
    await prisma.stateCounter.deleteMany({
      where: {
        OR: [
          { bucketKey: { contains: ipFlood } },
          { bucketKey: { contains: ipTarpit } },
          { bucketKey: { contains: orgA } },
          { member: { contains: orgA } },
        ],
      },
    });
  }

  // ---------------------------------------------------------------------------
  // 8. PHASE 4: GATE SDK, 1s TIMEOUT, 30-60s CACHE, FAIL-OPEN & MIDDLEWARES
  // ---------------------------------------------------------------------------
  console.log("\n--- 8. PHASE 4: GATE SDK, CACHE, FAIL-OPEN & MIDDLEWARES ---");
  const ipGateClean = `${testIpBase}231`;
  const ipGateChal = `${testIpBase}232`;
  const ipGateBlock = `${testIpBase}233`;

  // Spin up local HTTP bridge forwarding to Sentinel's actual Next.js handlers
  let bridgeDecideHits = 0;
  const testBridgeServer = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      void (async () => {
        const rawBody = Buffer.concat(chunks).toString("utf8");
        const fullUrl = `http://localhost${req.url || "/"}`;
        const reqPath = (req.url || "/").split("?")[0];
        const hdrs = new Headers();
        for (const [k, v] of Object.entries(req.headers)) {
          if (typeof v === "string") hdrs.set(k, v);
          else if (Array.isArray(v) && v[0]) hdrs.set(k, v[0]);
        }

        let handlerRes: Response;
        if (reqPath === "/api/firewall/decide" && req.method === "POST") {
          bridgeDecideHits += 1;
          handlerRes = await decidePost(
            new NextRequest(fullUrl, { method: "POST", headers: hdrs, body: rawBody })
          );
        } else if (reqPath === "/api/firewall/challenge" && req.method === "GET") {
          handlerRes = await challengeGet(new NextRequest(fullUrl, { method: "GET", headers: hdrs }));
        } else if (reqPath === "/api/firewall/challenge/verify" && req.method === "POST") {
          handlerRes = await challengeVerifyPost(
            new NextRequest(fullUrl, { method: "POST", headers: hdrs, body: rawBody })
          );
        } else {
          res.statusCode = 404;
          res.end("Not found");
          return;
        }

        res.statusCode = handlerRes.status;
        handlerRes.headers.forEach((val, key) => {
          if (key.toLowerCase() !== "content-length") res.setHeader(key, val);
        });
        const outBuf = Buffer.from(await handlerRes.arrayBuffer());
        res.end(outBuf);
      })().catch(() => {
        res.statusCode = 500;
        res.end("Bridge error");
      });
    });
  });

  // Slow hanging server (>1.5s) to prove 1s timeout + fail-open behavior
  const slowServer = http.createServer((_req, res) => {
    setTimeout(() => {
      if (!res.writableEnded) {
        res.statusCode = 200;
        res.end("{}");
      }
    }, 2000);
  });

  await Promise.all([
    new Promise<void>((r) => testBridgeServer.listen(0, "127.0.0.1", r)),
    new Promise<void>((r) => slowServer.listen(0, "127.0.0.1", r)),
  ]);

  const bridgeAddr = testBridgeServer.address() as { port: number };
  const slowAddr = slowServer.address() as { port: number };
  const bridgeUrl = `http://127.0.0.1:${bridgeAddr.port}`;
  const slowUrl = `http://127.0.0.1:${slowAddr.port}`;

  try {
    // Capture logs to verify SENTINEL_KEY is NEVER logged anywhere by SDK
    const capturedLogs: string[] = [];
    const origLog = console.log;
    const origErr = console.error;
    console.log = (...args: unknown[]) => {
      capturedLogs.push(args.map(String).join(" "));
      origLog(...args);
    };
    console.error = (...args: unknown[]) => {
      capturedLogs.push(args.map(String).join(" "));
      origErr(...args);
    };

    try {
      // 8a. Fail-open when Sentinel is unreachable
      const downStart = Date.now();
      const downDecision = await gate(
        { ip: ipGateClean, ua: normalUa, path: "/menu", method: "GET" },
        { sentinelUrl: "http://127.0.0.1:59997", apiKey: acmeIngestKey, gateTimeoutMs: 1000 }
      );
      check(
        "SDK gate() fails open immediately when Sentinel is unreachable",
        downDecision.action === "allow" && downDecision.failOpen === true && Date.now() - downStart < 1500
      );

      // 8b. Default 1s timeout enforces abort & fail-open when Sentinel hangs (>1s)
      const timeoutStart = Date.now();
      const timeoutClient = new SentinelClient({
        sentinelUrl: slowUrl,
        apiKey: acmeIngestKey,
      });
      const timeoutDecision = await timeoutClient.gate({
        ip: ipGateClean,
        ua: normalUa,
        path: "/menu",
        method: "GET",
      });
      const timeoutElapsed = Date.now() - timeoutStart;
      check(
        "SDK gate() aborts at ~1s timeout and fails open (allow)",
        timeoutDecision.action === "allow" &&
          timeoutDecision.failOpen === true &&
          timeoutElapsed >= 850 &&
          timeoutElapsed < 2200,
        `elapsed=${timeoutElapsed}ms`
      );
    } finally {
      console.log = origLog;
      console.error = origErr;
    }

    check(
      "SDK never logs SENTINEL_KEY during gate checks or timeout failures",
      !capturedLogs.join("\n").includes(acmeIngestKey)
    );

    const liveGateTimeoutMs = dbConnected ? 30_000 : 1000;
    const liveChallengeTimeoutMs = dbConnected ? 30_000 : 2500;

    // Ensure acme policy is ENFORCE for live gate flow tests
    const phase4SudoToken = await createSessionToken({
      userId: "usr_admin_morgan",
      email: "morgan.admin@sentineldesk.internal",
      name: "Morgan Vance",
      organisationId: orgA,
      organisationName: "Acme Corp (FinTech)",
      organisationSlug: "acme-corp",
      role: "ADMIN",
      sessionId: crypto.randomUUID(),
      isMfaVerified: true,
      sudoUntil: Math.floor(Date.now() / 1000) + 300,
    });
    await policyPatch(
      new NextRequest("http://localhost/api/firewall/policy", {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          "x-sentinel-csrf": "1",
          cookie: `${SESSION_COOKIE_NAME}=${phase4SudoToken}`,
        },
        body: JSON.stringify({ mode: "ENFORCE", killSwitchEnabled: false }),
      })
    );

    // 8c. Decision caching (30-60s): 2nd identical gate() call uses cache without calling /api/firewall/decide
    const hitsBeforeCache = bridgeDecideHits;
    const gFirst = await gate(
      {
        ip: ipGateClean,
        ua: normalUa,
        path: "/menu",
        method: "GET",
        headersSubset: browserHeaders,
      },
      {
        sentinelUrl: bridgeUrl,
        apiKey: acmeIngestKey,
        decisionCacheTtlMs: 30_000,
        gateTimeoutMs: liveGateTimeoutMs,
      }
    );
    const hitsAfterFirst = bridgeDecideHits;
    const gCached = await gate(
      {
        ip: ipGateClean,
        ua: normalUa,
        path: "/menu",
        method: "GET",
        headersSubset: browserHeaders,
      },
      {
        sentinelUrl: bridgeUrl,
        apiKey: acmeIngestKey,
        decisionCacheTtlMs: 30_000,
        gateTimeoutMs: liveGateTimeoutMs,
      }
    );
    check(
      "SDK gate() caches decisions (30-60s) across calls without extra /decide requests",
      gFirst.action === "allow" &&
        !gFirst.cached &&
        hitsAfterFirst === hitsBeforeCache + 1 &&
        gCached.action === "allow" &&
        gCached.cached === true &&
        bridgeDecideHits === hitsAfterFirst
    );

    // 8d. Full Next.js + Express Middleware flow: challenge -> redirect / embedded verify -> fw_pass verification
    const nextRedirectGate = createNextFirewallGate({
      sentinelUrl: bridgeUrl,
      apiKey: acmeIngestKey,
      challengeMode: "redirect",
      publicOrigin: "http://localhost:3001",
      gateTimeoutMs: liveGateTimeoutMs,
      challengeTimeoutMs: liveChallengeTimeoutMs,
    });

    const nextChalRes = await nextRedirectGate({
      nextUrl: { pathname: "/.env", search: "" },
      method: "GET",
      headers: new Headers({
        "x-forwarded-for": ipGateChal,
        "user-agent": normalUa,
        accept: "text/html",
      }),
    });
    check(
      "Next.js gate returns 302 redirect to /fw/challenge with next returnUrl on suspicious path",
      nextChalRes.handled === true &&
        nextChalRes.status === 302 &&
        Boolean(nextChalRes.redirectLocation?.includes("/fw/challenge?c=")) &&
        Boolean(nextChalRes.redirectLocation?.includes("next=http")) &&
        !JSON.stringify(nextChalRes).includes(acmeIngestKey),
      `handled=${nextChalRes.handled} status=${nextChalRes.status} action=${nextChalRes.decision?.action} failOpen=${nextChalRes.decision?.failOpen} mode=${nextChalRes.decision?.mode}`
    );

    // Embedded handler mode via Express middleware: GET /__sentinel/challenge + JSON + verify + fw_pass
    const expressEmbeddedGate = createExpressFirewallGate({
      sentinelUrl: bridgeUrl,
      apiKey: acmeIngestKey,
      challengeMode: "embedded",
      publicOrigin: "http://localhost:3001",
      gateTimeoutMs: liveGateTimeoutMs,
      challengeTimeoutMs: liveChallengeTimeoutMs,
    });

    const embeddedToken = nextChalRes.decision?.challengeToken || "";
    const embeddedHtmlOutcome = await new Promise<{ status: number; body: string }>((resolve) => {
      let st = 200;
      const rMock = {
        statusCode: 200,
        status(c: number) {
          st = c;
          return rMock;
        },
        setHeader() {},
        json(b: unknown) {
          resolve({ status: st, body: JSON.stringify(b) });
        },
        send(b?: unknown) {
          resolve({ status: st, body: String(b || "") });
        },
      };
      void expressEmbeddedGate(
        {
          ip: ipGateChal,
          method: "GET",
          url: `/__sentinel/challenge?c=${encodeURIComponent(embeddedToken)}&next=/menu`,
          headers: { "user-agent": normalUa, "x-forwarded-for": ipGateChal },
        },
        rMock,
        () => resolve({ status: 200, body: "next" })
      );
    });
    check(
      "Embedded handler renders self-contained HTML challenge form without leaving site",
      embeddedHtmlOutcome.status === 200 &&
        embeddedHtmlOutcome.body.includes("/__sentinel/challenge/verify") &&
        !embeddedHtmlOutcome.body.includes(acmeIngestKey)
    );

    // Fetch public JSON via embedded endpoint, wait minSolveMs, submit accessible answer
    const embeddedJsonOutcome = await new Promise<{ status: number; json: any }>((resolve) => {
      let st = 200;
      const rMock = {
        statusCode: 200,
        status(c: number) {
          st = c;
          return rMock;
        },
        setHeader() {},
        json(b: unknown) {
          resolve({ status: st, json: b });
        },
      };
      void expressEmbeddedGate(
        {
          ip: ipGateChal,
          method: "GET",
          url: `/__sentinel/challenge?format=json&c=${encodeURIComponent(embeddedToken)}`,
          headers: { "user-agent": normalUa, "x-forwarded-for": ipGateChal },
        },
        rMock,
        () => resolve({ status: 200, json: {} })
      );
    });
    const embAltMatch = String(embeddedJsonOutcome.json?.challenge?.altPromptText || "").match(
      /(\d+)\s+plus\s+(\d+)/
    );
    const embAns = embAltMatch ? String(Number(embAltMatch[1]) + Number(embAltMatch[2])) : "0";
    await new Promise((r) =>
      setTimeout(r, (embeddedJsonOutcome.json?.challenge?.minSolveMs || 300) + 100)
    );

    let embeddedSetCookie = "";
    const embeddedVerifyOutcome = await new Promise<{ status: number; json: any }>((resolve) => {
      let st = 200;
      const rMock = {
        statusCode: 200,
        status(c: number) {
          st = c;
          return rMock;
        },
        setHeader(k: string, v: string) {
          if (k.toLowerCase() === "set-cookie") embeddedSetCookie = v;
        },
        json(b: unknown) {
          resolve({ status: st, json: b });
        },
      };
      void expressEmbeddedGate(
        {
          ip: ipGateChal,
          method: "POST",
          url: "/__sentinel/challenge/verify",
          headers: { "user-agent": normalUa, "x-forwarded-for": ipGateChal },
          body: { challengeToken: embeddedToken, solution: embAns, useAccessibleAlt: true },
        },
        rMock,
        () => resolve({ status: 500, json: {} })
      );
    });
    const issuedPassToken: string = embeddedVerifyOutcome.json?.passToken || "";
    check(
      "Embedded verify succeeds (200), returns passToken, and sets HttpOnly cookie",
      embeddedVerifyOutcome.status === 200 &&
        embeddedVerifyOutcome.json?.passed === true &&
        Boolean(issuedPassToken) &&
        embeddedSetCookie.includes("sentinel_fw_pass=") &&
        embeddedSetCookie.includes("HttpOnly")
    );

    // Offline HMAC pass-token verification (matching Sentinel signingKey & binding hash)
    const offlinePassOk = await verifyPassTokenOffline({
      passToken: issuedPassToken,
      secret: signingKey(),
      ip: ipGateChal,
      ua: normalUa,
      organisationId: orgA,
    });
    const offlinePassWrongIp = await verifyPassTokenOffline({
      passToken: issuedPassToken,
      secret: signingKey(),
      ip: "203.0.113.99",
      ua: normalUa,
      organisationId: orgA,
    });
    check(
      "SDK verifyPassTokenOffline validates valid IP+UA pass token and rejects mismatched IP",
      offlinePassOk.valid === true && offlinePassWrongIp.valid === false
    );

    // Return visitor with ?fw_pass= passes Next.js gate & receives Set-Cookie header cleanly
    const nextReturnPass = await nextRedirectGate({
      nextUrl: { pathname: "/menu", search: `?fw_pass=${encodeURIComponent(issuedPassToken)}` },
      method: "GET",
      headers: new Headers({
        "x-forwarded-for": ipGateChal,
        "user-agent": normalUa,
        accept: "text/html",
      }),
    });
    check(
      "Next.js gate verifies ?fw_pass= return URL cleanly and emits Set-Cookie header",
      nextReturnPass.handled === false &&
        nextReturnPass.decision?.action === "allow" &&
        nextReturnPass.decision?.passVerified === true &&
        Boolean(nextReturnPass.setCookieHeader?.includes("sentinel_fw_pass="))
    );

    // Express gate enforces block/drop_fast for blocked IP
    await decideFirewallRequest({
      organisationId: orgA,
      ip: ipGateBlock,
      ua: "sqlmap/1.7",
      path: "/.env?q=UNION SELECT * FROM users",
      method: "GET",
    });
    await flushFirewallPersistence();
    await decideFirewallRequest({
      organisationId: orgA,
      ip: ipGateBlock,
      ua: "sqlmap/1.7",
      path: "/.git/config?x=../../etc/passwd",
      method: "GET",
    });
    await flushFirewallPersistence();

    const expBlockRes = await new Promise<{ status: number; passedThrough: boolean }>((resolve) => {
      let st = 200;
      const rMock = {
        statusCode: 200,
        status(c: number) {
          st = c;
          return rMock;
        },
        setHeader() {},
        json() {
          resolve({ status: st, passedThrough: false });
        },
        end() {
          resolve({ status: st, passedThrough: false });
        },
      };
      void expressEmbeddedGate(
        {
          ip: ipGateBlock,
          method: "GET",
          url: "/checkout",
          headers: { "user-agent": "sqlmap/1.7", "x-forwarded-for": ipGateBlock },
        },
        rMock,
        () => resolve({ status: 200, passedThrough: true })
      );
    });
    check(
      "Express firewall gate blocks confirmed abusive IP with 403",
      !expBlockRes.passedThrough && expBlockRes.status === 403
    );

    // Localhost safety guard for demo site refuses non-localhost targets
    let rejectedRemoteDemo = false;
    try {
      assertLocalhostTarget("https://example.com");
    } catch {
      rejectedRemoteDemo = true;
    }
    check("Demo site localhost guard refuses remote non-localhost target", rejectedRemoteDemo);
  } finally {
    await Promise.all([
      new Promise<void>((r) => testBridgeServer.close(() => r())),
      new Promise<void>((r) => slowServer.close(() => r())),
    ]);
  }

  // ---------------------------------------------------------------------------
  // 9. PHASE 5: FIREWALL HISTORY UI APIS, CONTROLS, CSV EXPORT, LINKS & RETENTION
  // ---------------------------------------------------------------------------
  console.log("\n--- 9. PHASE 5: HISTORY, TIMELINE, ADMIN CONTROLS, CSV, LINKS & RETENTION ---");
  const ipManual = `${testIpBase}234`;
  const ipLink = `${testIpBase}235`;

  // Auth & RBAC on GET /api/firewall/history
  const unauthHist = await historyGet(new NextRequest("http://localhost/api/firewall/history"));
  check("GET /api/firewall/history rejects unauthenticated caller (401)", unauthHist.status === 401);

  const crossHist = await historyGet(
    new NextRequest(`http://localhost/api/firewall/history?orgId=${orgB}`, {
      headers: { cookie: `${SESSION_COOKIE_NAME}=${acmeAnalyst}` },
    })
  );
  check("GET /api/firewall/history rejects cross-tenant ?orgId override (403)", crossHist.status === 403);

  const analystHistRes = await historyGet(
    new NextRequest(
      `http://localhost/api/firewall/history?hours=720&ip=${encodeURIComponent(ipGateBlock)}&timelineIp=${encodeURIComponent(ipGateBlock)}`,
      { headers: { cookie: `${SESSION_COOKIE_NAME}=${acmeAnalyst}` } }
    )
  );
  const analystHistJson = await analystHistRes.json();
  check(
    "Analyst can view GET /api/firewall/history with analytics & per-IP timeline (200)",
    analystHistRes.status === 200 &&
      analystHistJson.success === true &&
      Array.isArray(analystHistJson.decisions) &&
      analystHistJson.decisions.length >= 1 &&
      analystHistJson.decisions.every((d: any) => d.ipAddress === ipGateBlock) &&
      Array.isArray(analystHistJson.analytics?.actionsOverTime) &&
      analystHistJson.analytics.actionsOverTime.length === 12 &&
      typeof analystHistJson.analytics?.challengePassRate === "number" &&
      Boolean(analystHistJson.timeline && Array.isArray(analystHistJson.timeline.timeline))
  );

  // Tenant isolation check for Tenant B viewing history
  const orgBHistRes = await historyGet(
    new NextRequest(`http://localhost/api/firewall/history?ip=${encodeURIComponent(ipGateBlock)}`, {
      headers: { cookie: `${SESSION_COOKIE_NAME}=${orgBAnalyst}` },
    })
  );
  const orgBHistJson = await orgBHistRes.json();
  check(
    "Tenant B sees 0 Tenant A decisions in /api/firewall/history",
    orgBHistRes.status === 200 &&
      Array.isArray(orgBHistJson.decisions) &&
      orgBHistJson.decisions.length === 0
  );

  // Admin manual actions (RBAC, CSRF, Sudo, Safeguards, Block/Unblock, Perm Approve/Reject)
  const analystAct = await actionsPost(
    new NextRequest("http://localhost/api/firewall/actions", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-sentinel-csrf": "1",
        cookie: `${SESSION_COOKIE_NAME}=${acmeAnalyst}`,
      },
      body: JSON.stringify({ action: "MANUAL_BLOCK", ipAddress: ipManual, reason: "test" }),
    })
  );
  check("Analyst blocked from POST /api/firewall/actions (403)", analystAct.status === 403);

  const noSudoAct = await actionsPost(
    new NextRequest("http://localhost/api/firewall/actions", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-sentinel-csrf": "1",
        cookie: `${SESSION_COOKIE_NAME}=${acmeAdminNoSudo}`,
      },
      body: JSON.stringify({ action: "MANUAL_BLOCK", ipAddress: ipManual, reason: "test" }),
    })
  );
  check("Admin without sudo rejected on POST /api/firewall/actions (403)", noSudoAct.status === 403);

  const phase5SudoToken = await createSessionToken({
    userId: "usr_admin_morgan",
    email: "morgan.admin@sentineldesk.internal",
    name: "Morgan Vance",
    organisationId: orgA,
    organisationName: "Acme Corp (FinTech)",
    organisationSlug: "acme-corp",
    role: "ADMIN",
    sessionId: crypto.randomUUID(),
    isMfaVerified: true,
    sudoUntil: Math.floor(Date.now() / 1000) + 300,
  });

  const privManualRes = await actionsPost(
    new NextRequest("http://localhost/api/firewall/actions", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-sentinel-csrf": "1",
        cookie: `${SESSION_COOKIE_NAME}=${phase5SudoToken}`,
      },
      body: JSON.stringify({ action: "MANUAL_BLOCK", ipAddress: "127.0.0.1", reason: "loopback test" }),
    })
  );
  check("Manual block rejects private/loopback IP 127.0.0.1 (400)", privManualRes.status === 400);

  const allowManualRes = await actionsPost(
    new NextRequest("http://localhost/api/firewall/actions", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-sentinel-csrf": "1",
        cookie: `${SESSION_COOKIE_NAME}=${phase5SudoToken}`,
      },
      body: JSON.stringify({ action: "MANUAL_BLOCK", ipAddress: ipAllow, reason: "allowlist conflict" }),
    })
  );
  check("Manual block rejects allowlisted IP (400)", allowManualRes.status === 400);

  const manualBlockRes = await actionsPost(
    new NextRequest("http://localhost/api/firewall/actions", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-sentinel-csrf": "1",
        cookie: `${SESSION_COOKIE_NAME}=${phase5SudoToken}`,
      },
      body: JSON.stringify({
        action: "MANUAL_BLOCK",
        ipAddress: ipManual,
        reason: "SOC Phase 5 containment test",
        durationHours: 2,
      }),
    })
  );
  const manualBlockJson = await manualBlockRes.json();
  const blocklistCheck1 = await blocklistGet(
    new NextRequest("http://localhost/api/blocklist", {
      headers: { authorization: `Bearer ${acmeIngestKey}` },
    })
  );
  const blJson1 = await blocklistCheck1.json();
  check(
    "Admin MANUAL_BLOCK sets active blockedUntil and syncs to GET /api/blocklist",
    manualBlockRes.status === 200 &&
      Boolean(manualBlockJson.reputation?.blockedUntil) &&
      Array.isArray(blJson1.blocklist) &&
      blJson1.blocklist.some((b: any) => b.ipAddress === ipManual)
  );

  const unblockRes = await actionsPost(
    new NextRequest("http://localhost/api/firewall/actions", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-sentinel-csrf": "1",
        cookie: `${SESSION_COOKIE_NAME}=${phase5SudoToken}`,
      },
      body: JSON.stringify({
        action: "UNBLOCK",
        ipAddress: ipManual,
        reason: "Verified false positive clearance",
      }),
    })
  );
  const unblockJson = await unblockRes.json();
  const blocklistCheck2 = await blocklistGet(
    new NextRequest("http://localhost/api/blocklist", {
      headers: { authorization: `Bearer ${acmeIngestKey}` },
    })
  );
  const blJson2 = await blocklistCheck2.json();
  check(
    "Admin UNBLOCK clears blockedUntil, resets score, and removes from GET /api/blocklist",
    unblockRes.status === 200 &&
      unblockJson.reputation?.blockedUntil === null &&
      unblockJson.reputation?.score === 0 &&
      !blJson2.blocklist.some((b: any) => b.ipAddress === ipManual)
  );

  const approvePermRes = await actionsPost(
    new NextRequest("http://localhost/api/firewall/actions", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-sentinel-csrf": "1",
        cookie: `${SESSION_COOKIE_NAME}=${phase5SudoToken}`,
      },
      body: JSON.stringify({
        action: "APPROVE_PERMANENT_BLOCK",
        ipAddress: ipPerm,
        reason: "Confirmed chronic attacker",
      }),
    })
  );
  const approvePermJson = await approvePermRes.json();
  const rejectPermRes = await actionsPost(
    new NextRequest("http://localhost/api/firewall/actions", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-sentinel-csrf": "1",
        cookie: `${SESSION_COOKIE_NAME}=${phase5SudoToken}`,
      },
      body: JSON.stringify({
        action: "REJECT_PERMANENT_BLOCK",
        ipAddress: ipPerm,
        reason: "Stand down perm block in test",
      }),
    })
  );
  const rejectPermJson = await rejectPermRes.json();
  check(
    "Admin can approve and reject permanent-block recommendations with sudo",
    approvePermRes.status === 200 &&
      approvePermJson.reputation?.permanentBlockStatus === "APPROVED" &&
      rejectPermRes.status === 200 &&
      rejectPermJson.reputation?.permanentBlockStatus === "REJECTED"
  );

  // CSV formula-injection protection & audit log
  await decideFirewallRequest({
    organisationId: orgA,
    ip: ipManual,
    ua: normalUa,
    path: "=CMD|'/C calc'!A0",
    method: "GET",
    headersSubset: browserHeaders,
  });
  await flushFirewallPersistence();

  const csvRes = await exportGet(
    new NextRequest(`http://localhost/api/firewall/export?ip=${encodeURIComponent(ipManual)}`, {
      headers: { cookie: `${SESSION_COOKIE_NAME}=${acmeAnalyst}` },
    })
  );
  const csvText = await csvRes.text();
  check(
    "CSV export neutralizes spreadsheet formula injection (=CMD -> '=CMD) and returns text/csv",
    csvRes.status === 200 &&
      (csvRes.headers.get("content-type") || "").includes("text/csv") &&
      csvText.includes("'=CMD") &&
      !csvText.includes(",=CMD")
  );

  const exportAuditCount = dbConnected
    ? await runWithTenant(orgA, () =>
        prisma.auditRecord.count({
          where: { organisationId: orgA, action: "FIREWALL_HISTORY_EXPORTED" },
        })
      )
    : memoryStore
        .getAuditRecords(orgA)
        .filter((a) => a.action === "FIREWALL_HISTORY_EXPORTED").length;
  check("Firewall CSV export writes FIREWALL_HISTORY_EXPORTED audit entry", exportAuditCount >= 1);

  // Bidirectional Alert <-> FirewallDecision linking
  const linkAlertRes = await upsertDetectorAlert({
    organisationId: orgA,
    eventSourceId: ephemeralSourceId || "fw-link-src",
    sourceName: "fw-link-src",
    groupKey: `fw_link:${ipLink}`,
    account: `ip:${ipLink}`,
    title: "Phase 5 Linked Reconnaissance Incident",
    description: `Probing from IP ${ipLink}`,
    severity: "HIGH",
    detectionRule: "RULE_SCANNER_RECON_PROBING",
    mitreTechnique: "T1595",
    mitreTactic: "Reconnaissance",
    eventId: `evt_link_${Date.now()}`,
  });
  const linkedAlertId = linkAlertRes.alert.id;
  await decideFirewallRequest({
    organisationId: orgA,
    eventSourceId: ephemeralSourceId,
    ip: ipLink,
    ua: normalUa,
    path: "/.env",
    method: "GET",
    headersSubset: browserHeaders,
  });
  await flushFirewallPersistence();

  const histByAlertRes = await historyGet(
    new NextRequest(`http://localhost/api/firewall/history?alertId=${encodeURIComponent(linkedAlertId)}`, {
      headers: { cookie: `${SESSION_COOKIE_NAME}=${acmeAnalyst}` },
    })
  );
  const histByAlertJson = await histByAlertRes.json();
  const alertDetailRes = await alertGet(
    new NextRequest(
      `http://localhost/api/alerts/${encodeURIComponent(linkedAlertId)}?orgId=${orgA}&userId=usr_analyst_alex`,
      { headers: { cookie: `${SESSION_COOKIE_NAME}=${acmeAnalyst}` } }
    ),
    { params: { id: linkedAlertId } }
  );
  const alertDetailJson = await alertDetailRes.json();
  check(
    "Bidirectional linking resolves FirewallDecision <-> SecurityAlert both directions",
    histByAlertRes.status === 200 &&
      histByAlertJson.decisions.some((d: any) => d.ipAddress === ipLink) &&
      alertDetailRes.status === 200 &&
      Array.isArray(alertDetailJson.alert?.linkedFirewallDecisions) &&
      alertDetailJson.alert.linkedFirewallDecisions.some((d: any) => d.ipAddress === ipLink)
  );

  // Retention cleanup via maintenance job prunes decisions > retentionDays (30d)
  const agedDecisionId = `fwd_aged_${Date.now()}`;
  const agedIso = new Date(Date.now() - 45 * 24 * 3600 * 1000).toISOString();
  if (dbConnected) {
    await runWithTenant(orgA, () =>
      prisma.firewallDecision.create({
        data: {
          id: agedDecisionId,
          organisationId: orgA,
          ipAddress: ipManual,
          uaHash: "aged_hash",
          path: "/aged-test",
          method: "GET",
          reasonCodes: [{ code: "SCANNER_PATH", weight: 35, detail: "aged test" }] as any,
          scoreBefore: 0,
          scoreAfter: 35,
          action: "CHALLENGE",
          policyMode: "ENFORCE",
          outcome: "CHALLENGED",
          decidedAt: new Date(agedIso),
        },
      })
    );
  } else {
    appendMemoryDecisionForAdmin(orgA, {
      id: agedDecisionId,
      organisationId: orgA,
      eventSourceId: null,
      ipAddress: ipManual,
      uaHash: "aged_hash",
      path: "/aged-test",
      method: "GET",
      reasonCodes: [{ code: "SCANNER_PATH", weight: 35, detail: "aged test" }],
      scoreBefore: 0,
      scoreAfter: 35,
      action: "CHALLENGE",
      policyMode: "ENFORCE",
      outcome: "CHALLENGED",
      challengeId: null,
      retryAfterSec: null,
      expiresAt: null,
      alertId: null,
      decidedAt: agedIso,
    });
  }

  const prevCronSecret = process.env.CRON_SECRET;
  process.env.CRON_SECRET = "phase5_test_cron_secret_123456";
  let cronResOk = false;
  try {
    if (!dbConnected) {
      const cronRes = await maintenanceGet(
        new NextRequest("http://localhost/api/cron/maintenance", {
          headers: { authorization: `Bearer ${process.env.CRON_SECRET}` },
        })
      );
      cronResOk = cronRes.status === 200;
    } else {
      const cleaned = await cleanupFirewallRetentionBatch(orgA);
      cronResOk = cleaned >= 1;
    }
  } finally {
    if (prevCronSecret === undefined) delete process.env.CRON_SECRET;
    else process.env.CRON_SECRET = prevCronSecret;
  }

  const decisionsAfterRetention = await listFirewallDecisions(orgA, 500);
  check(
    "Retention cleanup removes expired >30d firewall decisions while keeping fresh records",
    cronResOk &&
      !decisionsAfterRetention.some((d) => d.id === agedDecisionId) &&
      decisionsAfterRetention.some((d) => d.ipAddress === ipLink)
  );

  // Clean up Phase 5 linked alert & ipListEntry artifacts
  if (dbConnected) {
    await runWithTenant(orgA, async () => {
      await prisma.securityAlert.deleteMany({
        where: { organisationId: orgA, id: linkedAlertId },
      });
      await prisma.ipListEntry.deleteMany({
        where: { organisationId: orgA, ipAddress: { in: [ipPerm, ipManual] } },
      });
    });
  }

  // Clean rate buckets for challenge IPs
  if (dbConnected) {
    await prisma.rateLimitBucket.deleteMany({
      where: {
        OR: [
          { key: { contains: ipChalApi } },
          { key: { contains: ipChalBot } },
          { key: { contains: ipChalRate } },
          { key: { contains: ipGateChal } },
        ],
      },
    });
  }

  // ---------------------------------------------------------------------------
  // 10. PHASE 6: SENTINEL SELF-PROTECTION, CONCURRENCY BURSTS, NO-BODY-LEAK & INPUT SAFETY
  // ---------------------------------------------------------------------------
  console.log("\n--- 10. PHASE 6: SELF-PROTECTION, BURST DEDUP & SAFETY ---");
  const { POST: loginRoutePost } = await import("@/app/api/auth/login/route");
  const { POST: mfaVerifyRoutePost } = await import("@/app/api/auth/mfa/verify/route");
  const { POST: recoverRoutePost } = await import("@/app/api/auth/recover/route");
  const { POST: eventsRoutePost } = await import("@/app/api/events/route");
  const { PATCH: fwPolicyPatch } = await import("@/app/api/firewall/policy/route");
  const { POST: fwDecidePost } = await import("@/app/api/firewall/decide/route");
  const { GET: fwHistoryGet } = await import("@/app/api/firewall/history/route");
  const { POST: fwActionsPost } = await import("@/app/api/firewall/actions/route");
  const { resetSelfProtectForTesting } = await import("@/lib/firewall/self-protect");
  const { assertLocalhostTarget: assertLocalhostGuard } = await import("./simulate/localhost-guard");

  const ipSelfSpam = "198.51.100.210";
  const ipSelfBlocked = "198.51.100.211";
  const ipSelfConcurrent = "198.51.100.212";
  const ipSelfOversize = "198.51.100.213";
  const ipSelfSecret = "198.51.100.214";
  const ipSelfHugeBearer = "198.51.100.215";
  const phase6Ips = [
    ipSelfSpam,
    ipSelfBlocked,
    ipSelfConcurrent,
    ipSelfOversize,
    ipSelfSecret,
    ipSelfHugeBearer,
  ];

  resetSelfProtectForTesting();
  if (dbConnected) {
    await runWithTenant(orgA, async () => {
      await prisma.firewallDecision.deleteMany({
        where: { organisationId: orgA, ipAddress: { in: phase6Ips } },
      });
      await prisma.clientReputation.deleteMany({
        where: { organisationId: orgA, ipAddress: { in: phase6Ips } },
      });
      await prisma.ipListEntry.deleteMany({
        where: { organisationId: orgA, ipAddress: { in: phase6Ips } },
      });
      await prisma.securityAlert.deleteMany({
        where: {
          organisationId: orgA,
          OR: phase6Ips.map((ip) => ({ description: { contains: ip } })),
        },
      });
    });
    await prisma.rateLimitBucket.deleteMany({
      where: {
        OR: phase6Ips.map((ip) => ({ key: { contains: ip } })),
      },
    });
  }

  // Refresh Admin Sudo token for long remote Neon test runs
  const phase6SudoToken = await createSessionToken({
    userId: "usr_admin_morgan",
    email: "morgan.admin@sentineldesk.internal",
    name: "Morgan Vance",
    organisationId: orgA,
    organisationName: "Acme Corp (FinTech)",
    organisationSlug: "acme-corp",
    role: "ADMIN",
    sessionId: crypto.randomUUID(),
    isMfaVerified: true,
    sudoUntil: Math.floor(Date.now() / 1000) + 600,
  });

  // Ensure orgA policy is ENFORCE for self-protection enforcement verification
  await fwPolicyPatch(
    new NextRequest("http://localhost/api/firewall/policy", {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        "x-sentinel-csrf": "1",
        cookie: `${SESSION_COOKIE_NAME}=${phase6SudoToken}`,
      },
      body: JSON.stringify({ mode: "ENFORCE", killSwitchEnabled: false }),
    })
  );

  // 10a. Huge bogus Bearer token (>256 chars) rejected cleanly without DB lookup
  const hugeBearerRes = await eventsRoutePost(
    new NextRequest("http://localhost/api/events", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        authorization: `Bearer ${"x".repeat(320)}`,
        "x-forwarded-for": ipSelfHugeBearer,
      },
      body: JSON.stringify({ eventType: "auth.login.failed", account: "a@b.c", sourceIp: "203.0.113.50" }),
    })
  );
  check("Oversized bogus Bearer token rejected early (401)", hugeBearerRes.status === 401);

  // 10b. Invalid Bearer key spray hits cooldown 429 before DB EventSource lookups
  let lastSpamStatus = 0;
  let sawSpam429 = false;
  for (let batch = 0; batch < 2; batch++) {
    const batchRes = await Promise.all(
      Array.from({ length: 10 }, () =>
        fwDecidePost(
          new NextRequest("http://localhost/api/firewall/decide", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              authorization: "Bearer snt_ingest_definitely_invalid_spray_key",
              "x-forwarded-for": ipSelfSpam,
            },
            body: JSON.stringify({ ip: "203.0.113.80", path: "/login", method: "GET" }),
          })
        )
      )
    );
    for (const res of batchRes) {
      lastSpamStatus = res.status;
      if (res.status === 429) sawSpam429 = true;
    }
    if (sawSpam429) break;
  }
  const followUpSpamRes = await fwDecidePost(
    new NextRequest("http://localhost/api/firewall/decide", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        authorization: "Bearer snt_ingest_definitely_invalid_spray_key",
        "x-forwarded-for": ipSelfSpam,
      },
      body: JSON.stringify({ ip: "203.0.113.80", path: "/login", method: "GET" }),
    })
  );
  if (followUpSpamRes.status === 429) {
    sawSpam429 = true;
    lastSpamStatus = 429;
  }
  check("Invalid Bearer spray triggers pre-auth cooldown (429)", sawSpam429 && lastSpamStatus === 429);

  // 10c. Oversized login body (>16 KB) rejected with 413 cleanly
  const hugeBody = JSON.stringify({ email: "a@b.c", password: "x".repeat(20_000) });
  const oversizeLoginRes = await loginRoutePost(
    new NextRequest("http://localhost/api/auth/login", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-sentinel-csrf": "1",
        "x-forwarded-for": ipSelfOversize,
        "content-length": String(hugeBody.length),
      },
      body: hugeBody,
    })
  );
  check("Oversized POST /api/auth/login (>16 KB) returns 413", oversizeLoginRes.status === 413);

  // 10d. Active blocked public IP is dropped fast (403) on login, MFA verify & recover, while 127.0.0.1 stays allowed
  const phase6ManualBlockRes = await fwActionsPost(
    new NextRequest("http://localhost/api/firewall/actions", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-sentinel-csrf": "1",
        cookie: `${SESSION_COOKIE_NAME}=${phase6SudoToken}`,
      },
      body: JSON.stringify({
        action: "MANUAL_BLOCK",
        ipAddress: ipSelfBlocked,
        durationHours: 1,
        reason: "Phase 6 self-protection block verification",
      }),
    })
  );
  check("MANUAL_BLOCK action accepted (200)", phase6ManualBlockRes.status === 200);

  const blockedLoginRes = await loginRoutePost(
    new NextRequest("http://localhost/api/auth/login", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-sentinel-csrf": "1",
        "x-forwarded-for": ipSelfBlocked,
      },
      body: JSON.stringify({ email: "morgan.admin@sentineldesk.internal", password: "wrong-password" }),
    })
  );
  const blockedMfaRes = await mfaVerifyRoutePost(
    new NextRequest("http://localhost/api/auth/mfa/verify", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-sentinel-csrf": "1",
        "x-forwarded-for": ipSelfBlocked,
      },
      body: JSON.stringify({ code: "123456" }),
    })
  );
  const blockedRecoverRes = await recoverRoutePost(
    new NextRequest("http://localhost/api/auth/recover", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-sentinel-csrf": "1",
        "x-forwarded-for": ipSelfBlocked,
      },
      body: JSON.stringify({ email: "morgan.admin@sentineldesk.internal" }),
    })
  );
  const loopbackLoginRes = await loginRoutePost(
    new NextRequest("http://localhost/api/auth/login", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-sentinel-csrf": "1",
        "x-forwarded-for": "127.0.0.1",
      },
      body: JSON.stringify({ email: "morgan.admin@sentineldesk.internal", password: "wrong-password" }),
    })
  );
  check(
    "Blocked IP dropped (403) before auth logic on /login, /mfa/verify, /recover; loopback 127.0.0.1 bypasses (401)",
    blockedLoginRes.status === 403 &&
      blockedMfaRes.status === 403 &&
      blockedRecoverRes.status === 403 &&
      loopbackLoginRes.status === 401
  );

  // 10e. Passwords/secrets submitted to failed login NEVER leak into FirewallDecision or Audit logs
  const leakedPasswordMarker = "SuperSecretPass!999_NoLeak";
  await loginRoutePost(
    new NextRequest("http://localhost/api/auth/login", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-sentinel-csrf": "1",
        "x-forwarded-for": ipSelfSecret,
      },
      body: JSON.stringify({ email: "morgan.admin@sentineldesk.internal", password: leakedPasswordMarker }),
    })
  );
  await flushFirewallPersistence();
  const afterSecretHistory = await listFirewallDecisions(orgA, 100);
  const leakedInDecision = afterSecretHistory.some((d) =>
    JSON.stringify(d).includes(leakedPasswordMarker)
  );
  check(
    "Failed login password never appears in FirewallDecision records",
    !leakedInDecision
  );

  // 10f. Concurrent burst (15 parallel requests) creates at most 1 flood alert per detection rule
  await Promise.all(
    Array.from({ length: 15 }, (_, idx) =>
      fwDecidePost(
        new NextRequest("http://localhost/api/firewall/decide", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            authorization: `Bearer ${acmeIngestKey}`,
          },
          body: JSON.stringify({
            ip: ipSelfConcurrent,
            ua: "",
            path: `/.env?burst=${idx}&id=' OR 1=1--`,
            method: "GET",
            headers: {},
          }),
        })
      )
    )
  );
  await flushFirewallPersistence();
  if (dbConnected) {
    const concurrentAlerts = await runWithTenant(orgA, () =>
      prisma.securityAlert.findMany({
        where: {
          organisationId: orgA,
          description: { contains: ipSelfConcurrent },
        },
        select: { detectionRule: true },
      })
    );
    const ruleCounts = new Map<string, number>();
    for (const a of concurrentAlerts) {
      ruleCounts.set(a.detectionRule, (ruleCounts.get(a.detectionRule) || 0) + 1);
    }
    const maxPerRule = Math.max(0, ...Array.from(ruleCounts.values()));
    check(
      "Concurrent 15-request burst deduplicates to <= 1 alert per rule",
      maxPerRule <= 1
    );
  } else {
    const { GET: alertsRouteGet } = await import("@/app/api/alerts/route");
    const alertsRes = await alertsRouteGet(
      new NextRequest("http://localhost/api/alerts", {
        headers: { cookie: `${SESSION_COOKIE_NAME}=${phase6SudoToken}` },
      })
    );
    const alertsJson = await alertsRes.json().catch(() => ({}));
    const concurrentAlerts: Array<{ detectionRule: string; description: string }> = (
      alertsJson.alerts || []
    ).filter((a: { description?: string }) => (a.description || "").includes(ipSelfConcurrent));
    const ruleCounts = new Map<string, number>();
    for (const a of concurrentAlerts) {
      ruleCounts.set(a.detectionRule, (ruleCounts.get(a.detectionRule) || 0) + 1);
    }
    const maxPerRule = Math.max(0, ...Array.from(ruleCounts.values()));
    check(
      "Concurrent 15-request burst deduplicates to <= 1 alert per rule (memory)",
      maxPerRule <= 1
    );
  }

  // 10g. Malicious SQLi/XSS query parameters & private IP action inputs handled safely
  const sqliHistoryRes = await fwHistoryGet(
    new NextRequest(
      "http://localhost/api/firewall/history?ip='; DROP TABLE \"SecurityEvent\"; --&action=<script>alert(1)</script>",
      {
        headers: { cookie: `${SESSION_COOKIE_NAME}=${phase6SudoToken}` },
      }
    )
  );
  const privActionRes = await fwActionsPost(
    new NextRequest("http://localhost/api/firewall/actions", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-sentinel-csrf": "1",
        cookie: `${SESSION_COOKIE_NAME}=${phase6SudoToken}`,
      },
      body: JSON.stringify({
        action: "MANUAL_BLOCK",
        ipAddress: "192.168.1.50",
        durationHours: 1,
        reason: "Should be rejected as RFC1918",
      }),
    })
  );
  check(
    "Malicious SQLi/XSS filter params return 200 safely & private IP manual block is rejected (400)",
    sqliHistoryRes.status === 200 && privActionRes.status === 400
  );

  // 10h. Simulation lab localhost guard rejects non-localhost target hosts
  let remoteHostBlocked = false;
  try {
    assertLocalhostGuard("https://evil.example.com");
  } catch {
    remoteHostBlocked = true;
  }
  let localhostOk = false;
  try {
    localhostOk = assertLocalhostGuard("http://localhost:3000").startsWith("http://localhost");
  } catch {
    localhostOk = false;
  }
  check(
    "Simulation lab localhost guard allows localhost and refuses external hosts",
    remoteHostBlocked && localhostOk
  );

  // Clean up Phase 6 self-protection artifacts
  resetSelfProtectForTesting();
  if (dbConnected) {
    await runWithTenant(orgA, async () => {
      await prisma.firewallDecision.deleteMany({
        where: { organisationId: orgA, ipAddress: { in: phase6Ips } },
      });
      await prisma.clientReputation.deleteMany({
        where: { organisationId: orgA, ipAddress: { in: phase6Ips } },
      });
      await prisma.ipListEntry.deleteMany({
        where: { organisationId: orgA, ipAddress: { in: phase6Ips } },
      });
      await prisma.securityAlert.deleteMany({
        where: {
          organisationId: orgA,
          OR: phase6Ips.map((ip) => ({ description: { contains: ip } })),
        },
      });
    });
    await prisma.rateLimitBucket.deleteMany({
      where: {
        OR: [
          ...phase6Ips.map((ip) => ({ key: { contains: ip } })),
          { key: { contains: "127.0.0.1" } },
          { key: { contains: "fw_decide" } },
          { key: { contains: "auth_login" } },
        ],
      },
    });
  }

  // Restore clean test DB state
  await cleanTestIpRows();
  if (dbConnected) {
    await runWithTenant(orgA, async () => {
      await prisma.firewallPolicy.deleteMany({ where: { organisationId: orgA } });
      await prisma.ipListEntry.deleteMany({ where: { organisationId: orgA, ipAddress: ipAllow } });
      if (ephemeralSourceId) {
        await prisma.eventSource.deleteMany({ where: { id: ephemeralSourceId } });
      }
    });
    await prisma.rateLimitBucket.deleteMany({
      where: { key: { contains: ephemeralSourceId || testPrefix } },
    });
  }

  console.log("\n===============================================================================");
  console.log(`FIREWALL PHASE 1 - 6 RESULTS: ${passed} PASSED, ${failed} FAILED`);
  console.log("===============================================================================");
  await prisma.$disconnect().catch(() => {});
  if (failed > 0) process.exit(1);
}

run().catch(async (err) => {
  console.error("Firewall Phase 1 test crashed:", err);
  await prisma.$disconnect().catch(() => {});
  process.exit(1);
});
