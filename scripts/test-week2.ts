import { NextRequest } from "next/server";
import { memoryStore } from "../src/lib/detection/memory-store";
import { inMemoryStateStore, postgresStateStore } from "../src/lib/storage/state-store";
import { prisma, isDatabaseConnected, runWithTenant } from "../src/lib/prisma";
import { hashIngestionKey } from "../src/lib/ingestion/credentials";
import { getTenantAlerts } from "../src/lib/tenant/scoped-queries";
import { createSessionToken, SESSION_COOKIE_NAME } from "../src/lib/auth/session";
import {
  parseSearchQuery,
  compileAstToPrismaWhere,
  QueryParseError,
} from "../src/lib/search/query-parser";
import { searchTenantEvents, resetSavedSearchesForTesting } from "../src/lib/search/service";
import { GET as searchGet } from "../src/app/api/search/route";
import { GET as searchExportGet } from "../src/app/api/search/export/route";
import {
  evaluateRuleOnEntityEvents,
  dryRunCorrelationRule,
  resetCorrelationRulesForTesting,
  CorrelationRuleRecord,
} from "../src/lib/detections/correlation";
import { POST as dryRunPost } from "../src/app/api/rules/dry-run/route";
import { GET as rulesGet, POST as rulesPost } from "../src/app/api/rules/route";
import { POST as ingestPost } from "../src/app/api/events/route";
import { POST as batchPost } from "../src/app/api/events/batch/route";
import { GET as maintenanceGet } from "../src/app/api/cron/maintenance/route";
import {
  updateResponseSettings,
  proposeResponseAction,
  approveOrRejectResponseAction,
  listResponseActions,
  expireResponseActionsBatch,
  resetResponseActionsForTesting,
} from "../src/lib/response/actions";
import { verifyWebhookSignature, signWebhookPayload } from "../src/lib/response/webhook";
import { addIpListEntry, listIpEntries, resetIpListsForTesting } from "../src/lib/ip/intelligence";
import { GET as responsesGet, PATCH as responsesPatch } from "../src/app/api/responses/route";
import { SentinelClient } from "../sdk/sentinel-client/src/index";
import { createExpressMiddleware } from "../sdk/sentinel-client/src/express-middleware";

let passed = 0;
let failed = 0;

function check(label: string, cond: boolean) {
  if (cond) {
    console.log(`  PASS: ${label}`);
    passed++;
  } else {
    console.error(`  FAIL: ${label}`);
    failed++;
  }
}

async function makeAuthCookie(params: {
  userId: string;
  email: string;
  name: string;
  organisationId: string;
  organisationName: string;
  organisationSlug: string;
  role: "ADMIN" | "ANALYST";
}) {
  const token = await createSessionToken({
    ...params,
    sessionId: `sess_${params.userId}_${Date.now()}`,
    isMfaVerified: true,
    sudoUntil: Math.floor(Date.now() / 1000) + 300,
  });
  return `${SESSION_COOKIE_NAME}=${token}`;
}

async function run() {
  console.log("===============================================================================");
  console.log("SENTINEL DESK — WEEK 2 (PHASE B) SEARCH, CORRELATION & SOAR TEST SUITE");
  console.log("===============================================================================\n");

  process.env.AUTH_SECRET = "week2-test-auth-secret-32-characters-long!";
  process.env.CRON_SECRET = "week2-cron-secret-16chars";
  process.env.RESPONSE_WEBHOOK_SECRET = "week2-webhook-hmac-secret-32bytes!";
  process.env.SENTINEL_WEBHOOK_DRY_TRANSPORT = "true";

  memoryStore.resetForTesting();
  inMemoryStateStore.resetForTesting();
  resetSavedSearchesForTesting();
  resetCorrelationRulesForTesting();
  resetIpListsForTesting();
  resetResponseActionsForTesting();

  const dbActive = await isDatabaseConnected();
  let dbSourceId = "src_acme_auth";
  if (dbActive) {
    await runWithTenant("org_acme_corp", async () => {
      const demoSrc = await prisma.eventSource.upsert({
        where: { organisationId_name: { organisationId: "org_acme_corp", name: "auth-service-demo-sdk" } },
        update: { apiKeyHash: hashIngestionKey("snt_ingest_auth_acme_demo_secret_token_2026"), status: "ACTIVE" },
        create: {
          organisationId: "org_acme_corp",
          name: "auth-service-demo-sdk",
          type: "IDP_AUTHENTICATION",
          apiKeyHash: hashIngestionKey("snt_ingest_auth_acme_demo_secret_token_2026"),
          keyPrefix: "snt_ingest_auth_ac...",
          status: "ACTIVE",
        },
      });
      dbSourceId = demoSrc.id;

      await prisma.ipListEntry.deleteMany({
        where: {
          organisationId: "org_acme_corp",
          ipAddress: { in: ["203.0.113.200", "198.51.100.211", "198.51.100.91"] },
        },
      });
      await prisma.securityAlert.deleteMany({
        where: {
          organisationId: "org_acme_corp",
          OR: [
            { account: { contains: "198.51.100.188" } },
            { description: { contains: "198.51.100.188" } },
          ],
        },
      });
      await prisma.responseAction.deleteMany({
        where: {
          organisationId: "org_acme_corp",
          target: { in: ["198.51.100.91", "198.51.100.211"] },
        },
      });
      await prisma.responseSettings.deleteMany({
        where: { organisationId: "org_acme_corp" },
      });
    });
  }

  const acmeAdminCookie = await makeAuthCookie({
    userId: "usr_admin_morgan",
    email: "morgan.admin@sentineldesk.internal",
    name: "Morgan Vance",
    organisationId: "org_acme_corp",
    organisationName: "Acme Corp (FinTech)",
    organisationSlug: "acme-corp",
    role: "ADMIN",
  });

  const tenantBCookie = await makeAuthCookie({
    userId: "usr_analyst_taylor",
    email: "taylor.reed@cybershield.logistics",
    name: "Taylor Reed",
    organisationId: "org_cybershield",
    organisationName: "CyberShield Logistics",
    organisationSlug: "cybershield",
    role: "ANALYST",
  });

  // ---------------------------------------------------------------------------
  // 1. Query language rejects injection and unknown fields
  // ---------------------------------------------------------------------------
  console.log("--- 1. QUERY LANGUAGE SAFETY & PARAMETERIZATION (B1) ---");
  let sqliRejected = false;
  try {
    parseSearchQuery("ip:1.2.3.4; DROP TABLE SecurityEvent--");
  } catch (e) {
    sqliRejected = e instanceof QueryParseError;
  }
  check("Query parser rejects SQL injection payload (; DROP TABLE / --)", sqliRejected);

  let unionRejected = false;
  try {
    parseSearchQuery('account:"admin" UNION SELECT passwordHash FROM User');
  } catch (e) {
    unionRejected = e instanceof QueryParseError;
  }
  check("Query parser rejects UNION SELECT SQL injection", unionRejected);

  let unknownFieldRejected = false;
  try {
    parseSearchQuery("passwordHash:secret OR unknownColumn:foo");
  } catch (e) {
    unknownFieldRejected = e instanceof QueryParseError;
  }
  check("Query parser rejects non-allowlisted fields", unknownFieldRejected);

  const validAst = parseSearchQuery(
    'ip:198.51.100.42 AND (severity:CRITICAL OR status>=400) AND NOT outcome:"ALLOWED"'
  );
  const prismaWhere = compileAstToPrismaWhere(validAst);
  check(
    "Valid query compiles strictly to parameterized Prisma AND/OR/NOT object",
    Array.isArray(prismaWhere.AND)
  );

  // Formula-injection CSV export check
  const csvNow = new Date();
  if (dbActive) {
    await runWithTenant("org_acme_corp", () =>
      prisma.securityEvent.upsert({
        where: { id: "evt_csv_formula" },
        update: { occurredAt: csvNow, timestamp: csvNow, account: "=CMD('calc')@evil.test", sourceIp: "198.51.100.77" },
        create: {
          id: "evt_csv_formula",
          organisationId: "org_acme_corp",
          eventSourceId: dbSourceId,
          eventType: "auth.login.failed",
          severity: "HIGH",
          account: "=CMD('calc')@evil.test",
          sourceIp: "198.51.100.77",
          action: "BLOCKED",
          timestamp: csvNow,
          occurredAt: csvNow,
          receivedAt: csvNow,
        },
      })
    );
  } else {
    memoryStore.addEvent({
      id: "evt_csv_formula",
      organisationId: "org_acme_corp",
      eventSourceId: "src_acme_auth",
      eventSource: "auth-service",
      eventType: "auth.login.failed",
      severity: "HIGH",
      account: "=CMD('calc')@evil.test",
      sourceIp: "198.51.100.77",
      action: "BLOCKED",
      timestamp: csvNow.toISOString(),
      occurredAt: csvNow,
      receivedAt: csvNow,
    });
  }
  const exportRes = await searchExportGet(
    new NextRequest("http://localhost/api/search/export?q=ip:198.51.100.77", {
      headers: { cookie: acmeAdminCookie },
    })
  );
  const csvBody = await exportRes.text();
  check(
    "CSV export neutralizes spreadsheet formula injection (=CMD -> '=CMD)",
    exportRes.status === 200 && csvBody.includes("'=CMD")
  );

  // ---------------------------------------------------------------------------
  // 2. Tenant isolation on search, rules, and response actions
  // ---------------------------------------------------------------------------
  console.log("\n--- 2. TENANT ISOLATION ACROSS SEARCH / RULES / RESPONSES ---");
  const acmeOnlySearch = await searchGet(
    new NextRequest("http://localhost/api/search?q=ip:198.51.100.77", {
      headers: { cookie: acmeAdminCookie },
    })
  );
  const acmeSearchData = await acmeOnlySearch.json();

  const tenantBSearch = await searchGet(
    new NextRequest(
      "http://localhost/api/search?q=ip:198.51.100.77&orgId=org_acme_corp",
      { headers: { cookie: tenantBCookie } }
    )
  );
  const tenantBSearchData = await tenantBSearch.json();
  check(
    "Search ignores client orgId override: Tenant A sees hit while Tenant B gets 200 with 0 results",
    acmeOnlySearch.status === 200 &&
      (acmeSearchData.events?.length || 0) > 0 &&
      tenantBSearch.status === 200 &&
      (tenantBSearchData.events?.length || 0) === 0
  );

  const createAcmeRuleRes = await rulesPost(
    new NextRequest("http://localhost/api/rules", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        cookie: acmeAdminCookie,
        "x-sentinel-csrf": "1",
      },
      body: JSON.stringify({
        name: "Acme Custom Rule",
        ruleType: "THRESHOLD",
        severity: "HIGH",
        definition: {
          groupBy: "sourceIp",
          windowSec: 300,
          threshold: 4,
          steps: [{ eventTypes: ["auth.login.failed"] }],
        },
      }),
    })
  );
  const createdAcmeRule = (await createAcmeRuleRes.json()).rule;
  const tenantBRulesRes = await rulesGet(
    new NextRequest("http://localhost/api/rules", { headers: { cookie: tenantBCookie } })
  );
  const tenantBRulesData = await tenantBRulesRes.json();
  check(
    "Custom correlation rule created in Tenant A is invisible to Tenant B",
    createAcmeRuleRes.status === 201 &&
      tenantBRulesRes.status === 200 &&
      !tenantBRulesData.rules.some((r: { id: string }) => r.id === createdAcmeRule.id)
  );
  if (createdAcmeRule?.id && (await isDatabaseConnected())) {
    await runWithTenant("org_acme_corp", async () => {
      await prisma.correlationRule.deleteMany({ where: { id: createdAcmeRule.id } });
    });
  }

  const acmeProposal = await proposeResponseAction({
    organisationId: "org_acme_corp",
    actionType: "BLOCK_IP",
    target: "198.51.100.91",
    reason: "Tenant A malicious actor",
    actorUserId: "usr_admin_morgan",
    actorUserName: "Morgan Vance",
  });
  const tenantBListRes = await responsesGet(
    new NextRequest("http://localhost/api/responses", { headers: { cookie: tenantBCookie } })
  );
  const tenantBListData = await tenantBListRes.json();
  const tenantBApproveAcmeRes = await responsesPatch(
    new NextRequest("http://localhost/api/responses", {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        cookie: tenantBCookie,
        "x-sentinel-csrf": "1",
      },
      body: JSON.stringify({ actionId: acmeProposal.id, decision: "APPROVE" }),
    })
  );
  check(
    "Tenant B cannot list or approve Tenant A response actions",
    tenantBListRes.status === 200 &&
      !tenantBListData.actions.some((a: { id: string }) => a.id === acmeProposal.id) &&
      (tenantBApproveAcmeRes.status === 400 || tenantBApproveAcmeRes.status === 403)
  );

  // ---------------------------------------------------------------------------
  // 3. Sequence rules fire strictly in order and NOT out of order
  // ---------------------------------------------------------------------------
  console.log("\n--- 3. SEQUENCE CORRELATION ORDERING & DRY RUN (B2) ---");
  const reconExploitRule: CorrelationRuleRecord = {
    id: "test_seq_recon_exploit",
    organisationId: "org_acme_corp",
    name: "Recon then Exploit",
    description: "Ordered recon -> injection",
    ruleType: "SEQUENCE",
    severity: "CRITICAL",
    mitreTechnique: "T1595 -> T1190",
    mitreTactic: "Reconnaissance -> Initial Access",
    enabled: true,
    isBuiltin: false,
    autoProposeAction: null,
    autoRun: false,
    falsePositiveCount: 0,
    triggeredCount: 0,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    definition: {
      groupBy: "sourceIp",
      windowSec: 600,
      steps: [{ eventTypes: ["http.scan.probe"] }, { eventTypes: ["INJECTION_SIGNAL"] }],
    },
  };

  const t0 = Date.now();
  const outOfOrderRes = evaluateRuleOnEntityEvents(reconExploitRule, [
    {
      id: "e1",
      eventType: "http.error.response",
      action: "ALLOWED",
      account: "anon",
      sourceIp: "198.51.100.123",
      occurredAt: new Date(t0),
      httpPath: "/items?id=1 UNION SELECT * FROM users",
    },
    {
      id: "e2",
      eventType: "http.scan.probe",
      action: "BLOCKED",
      account: "anon",
      sourceIp: "198.51.100.123",
      occurredAt: new Date(t0 + 5000),
      httpPath: "/.env",
    },
  ]);

  const inOrderRes = evaluateRuleOnEntityEvents(reconExploitRule, [
    {
      id: "e3",
      eventType: "http.scan.probe",
      action: "BLOCKED",
      account: "anon",
      sourceIp: "198.51.100.124",
      occurredAt: new Date(t0),
      httpPath: "/.env",
    },
    {
      id: "e4",
      eventType: "http.error.response",
      action: "ALLOWED",
      account: "anon",
      sourceIp: "198.51.100.124",
      occurredAt: new Date(t0 + 5000),
      httpPath: "/items?id=1 UNION SELECT * FROM users",
    },
  ]);
  check("Out-of-order events do NOT trigger SEQUENCE rule", !outOfOrderRes.matched);
  check("Strictly ordered events DO trigger SEQUENCE rule", inOrderRes.matched);

  // Dry run creates ZERO alerts (historical timestamps in [now-24h, now])
  if (dbActive) {
    await runWithTenant("org_acme_corp", async () => {
      await prisma.securityEvent.upsert({
        where: { id: "evt_dr_1" },
        update: { occurredAt: new Date(t0 - 10_000), timestamp: new Date(t0 - 10_000) },
        create: {
          id: "evt_dr_1",
          organisationId: "org_acme_corp",
          eventSourceId: dbSourceId,
          eventType: "http.scan.probe",
          severity: "MEDIUM",
          account: "anon",
          sourceIp: "198.51.100.155",
          httpPath: "/.env",
          action: "BLOCKED",
          timestamp: new Date(t0 - 10_000),
          occurredAt: new Date(t0 - 10_000),
          receivedAt: new Date(t0 - 10_000),
        },
      });
      await prisma.securityEvent.upsert({
        where: { id: "evt_dr_2" },
        update: { occurredAt: new Date(t0 - 5_000), timestamp: new Date(t0 - 5_000) },
        create: {
          id: "evt_dr_2",
          organisationId: "org_acme_corp",
          eventSourceId: dbSourceId,
          eventType: "http.error.response",
          severity: "HIGH",
          account: "anon",
          sourceIp: "198.51.100.155",
          httpPath: "/search?q=' UNION SELECT username FROM users--",
          action: "ALLOWED",
          timestamp: new Date(t0 - 5_000),
          occurredAt: new Date(t0 - 5_000),
          receivedAt: new Date(t0 - 5_000),
        },
      });
    });
  } else {
    memoryStore.addEvent({
      id: "evt_dr_1",
      organisationId: "org_acme_corp",
      eventSourceId: "src_acme_auth",
      eventSource: "auth-service",
      eventType: "http.scan.probe" as never,
      severity: "MEDIUM",
      account: "anon",
      sourceIp: "198.51.100.155",
      httpPath: "/.env",
      action: "BLOCKED",
      timestamp: new Date(t0 - 10_000).toISOString(),
      occurredAt: new Date(t0 - 10_000),
      receivedAt: new Date(t0 - 10_000),
    });
    memoryStore.addEvent({
      id: "evt_dr_2",
      organisationId: "org_acme_corp",
      eventSourceId: "src_acme_auth",
      eventSource: "auth-service",
      eventType: "http.error.response" as never,
      severity: "HIGH",
      account: "anon",
      sourceIp: "198.51.100.155",
      httpPath: "/search?q=' UNION SELECT username FROM users--",
      action: "ALLOWED",
      timestamp: new Date(t0 - 5_000).toISOString(),
      occurredAt: new Date(t0 - 5_000),
      receivedAt: new Date(t0 - 5_000),
    });
  }

  const alertsBeforeDryRun = (await getTenantAlerts("org_acme_corp")).alerts.length;
  const dryRunRes = await dryRunPost(
    new NextRequest("http://localhost/api/rules/dry-run", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        cookie: acmeAdminCookie,
        "x-sentinel-csrf": "1",
      },
      body: JSON.stringify({
        ruleType: "SEQUENCE",
        definition: reconExploitRule.definition,
        lookbackHours: 24,
      }),
    })
  );
  const dryRunData = await dryRunRes.json();
  const alertsAfterDryRun = (await getTenantAlerts("org_acme_corp")).alerts.length;
  check(
    "Dry Run detects historical sequence match while creating 0 alerts",
    dryRunRes.status === 200 &&
      dryRunData.wouldAlertCount >= 1 &&
      alertsBeforeDryRun === alertsAfterDryRun
  );

  // Also test dryRunCorrelationRule helper directly for coverage parity
  const directDry = await dryRunCorrelationRule({
    organisationId: "org_acme_corp",
    rule: reconExploitRule,
    from: new Date(Date.now() - 24 * 3600 * 1000),
    to: new Date(),
  });
  check("Direct dryRunCorrelationRule matches entity 198.51.100.155", directDry.matches.some((m) => m.entity === "198.51.100.155"));

  // ---------------------------------------------------------------------------
  // 4. Duplicate alerts prevented under concurrent ingest + batch partial failures
  // ---------------------------------------------------------------------------
  console.log("\n--- 4. CONCURRENT INGEST DEDUP & BATCH PARTIAL FAILURES ---");
  const concurrentBurstIp = "198.51.100.188";
  const concurrentPayloads = Array.from({ length: 6 }, (_, i) =>
    ingestPost(
      new NextRequest("http://localhost/api/events", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          authorization: "Bearer snt_ingest_auth_acme_demo_secret_token_2026",
        },
        body: JSON.stringify({
          eventId: `conc_${Date.now()}_${i}`,
          eventType: "http.scan.probe",
          account: "conc-scanner",
          sourceIp: concurrentBurstIp,
          severity: "MEDIUM",
          action: "BLOCKED",
          metadata: { path: i % 2 === 0 ? "/.env" : "/wp-admin", statusCode: 404 },
        }),
      })
    )
  );
  await Promise.all(concurrentPayloads);
  const scannerAlerts = (await getTenantAlerts("org_acme_corp")).alerts.filter(
    (a) =>
      a.detectionRule === "RULE_SCANNER_RECON_PROBING" &&
      a.description.includes(concurrentBurstIp) &&
      (a.status === "OPEN" || a.status === "INVESTIGATING")
  );
  check(
    "Concurrent ingestion burst creates exactly 1 grouped scanner alert (no duplicates)",
    scannerAlerts.length === 1
  );

  const partialBatchRes = await batchPost(
    new NextRequest("http://localhost/api/events/batch", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        authorization: "Bearer snt_ingest_auth_acme_demo_secret_token_2026",
      },
      body: JSON.stringify({
        events: [
          {
            schemaVersion: "1.0",
            event: { id: `b_w2_ok_${Date.now()}`, type: "auth.login.failed" },
            outcome: "BLOCKED",
            source: { ip: "203.0.113.55" },
            user: { id: "usr_a" },
          },
          {
            // Invalid event missing eventType
            eventId: `b_w2_bad_${Date.now()}`,
            sourceIp: "203.0.113.55",
          },
        ],
      }),
    })
  );
  const partialBatchData = await partialBatchRes.json();
  check(
    "Batch ingestion reports partial accept/reject counts cleanly",
    partialBatchRes.status === 201 &&
      partialBatchData.acceptedCount === 1 &&
      partialBatchData.rejectedCount === 1 &&
      Array.isArray(partialBatchData.rejected) &&
      partialBatchData.rejected.length === 1
  );

  // ---------------------------------------------------------------------------
  // 5. Blocklist private/allowlist guards + Kill switch + SSRF webhook guard (B3)
  // ---------------------------------------------------------------------------
  console.log("\n--- 5. SOAR SAFETY GUARDS: BLOCKLIST, KILL SWITCH, SSRF, EXPIRY (B3) ---");
  let blockedPrivateIp = false;
  try {
    await proposeResponseAction({
      organisationId: "org_acme_corp",
      actionType: "BLOCK_IP",
      target: "127.0.0.1",
      actorUserId: "usr_admin_morgan",
      actorUserName: "Morgan Vance",
    });
  } catch {
    blockedPrivateIp = true;
  }
  check("BLOCK_IP rejects loopback 127.0.0.1", blockedPrivateIp);

  await addIpListEntry({
    organisationId: "org_acme_corp",
    ipAddress: "203.0.113.200",
    listType: "ALLOWLIST",
    reason: "Corporate NAT gateway",
    userId: "usr_admin_morgan",
    userName: "Morgan Vance",
  });
  let blockedAllowlistedIp = false;
  try {
    await proposeResponseAction({
      organisationId: "org_acme_corp",
      actionType: "BLOCK_IP",
      target: "203.0.113.200",
      actorUserId: "usr_admin_morgan",
      actorUserName: "Morgan Vance",
    });
  } catch {
    blockedAllowlistedIp = true;
  }
  check("BLOCK_IP rejects allowlisted IP 203.0.113.200", blockedAllowlistedIp);

  // SSRF validator blocks internal / http webhooks
  let ssrfBlocked = false;
  try {
    await updateResponseSettings({
      organisationId: "org_acme_corp",
      userId: "usr_admin_morgan",
      userName: "Morgan Vance",
      webhookUrl: "http://169.254.169.254/latest/meta-data",
    });
  } catch {
    ssrfBlocked = true;
  }
  check("ResponseSettings & NOTIFY reject cloud metadata / SSRF URLs", ssrfBlocked);

  // Outbound webhook HMAC signing verification
  const sampleBody = JSON.stringify({ event: "test", ts: 123 });
  const { signatureHeader, timestampHeader } = signWebhookPayload(sampleBody);
  check(
    "Signed outbound webhook passes constant-time HMAC verification",
    verifyWebhookSignature(sampleBody, timestampHeader, signatureHeader)
  );

  // Global kill switch halts execution
  await updateResponseSettings({
    organisationId: "org_acme_corp",
    userId: "usr_admin_morgan",
    userName: "Morgan Vance",
    killSwitchEnabled: true,
    webhookUrl: "https://hooks.slack.com/services/T00/B00/XXX",
  });
  const haltedAction = await proposeResponseAction({
    organisationId: "org_acme_corp",
    actionType: "BLOCK_IP",
    target: "198.51.100.211",
    autoRun: true,
    actorUserId: "usr_admin_morgan",
    actorUserName: "Morgan Vance",
  });
  const blocklistDuringKill = await listIpEntries("org_acme_corp", "BLOCKLIST");
  check(
    "Global kill switch prevents BLOCK_IP autoRun execution and keeps IP off blocklist",
    haltedAction.status !== "EXECUTED" &&
      !blocklistDuringKill.some((e) => e.ipAddress === "198.51.100.211")
  );

  // Disable kill switch -> execute & auto-expire
  await updateResponseSettings({
    organisationId: "org_acme_corp",
    userId: "usr_admin_morgan",
    userName: "Morgan Vance",
    killSwitchEnabled: false,
  });
  const approvedAndRun = await approveOrRejectResponseAction({
    organisationId: "org_acme_corp",
    actionId: haltedAction.id,
    decision: "APPROVE",
    userId: "usr_admin_morgan",
    userName: "Morgan Vance",
  });
  const blocklistAfterRun = await listIpEntries("org_acme_corp", "BLOCKLIST");
  check(
    "Approving BLOCK_IP after disabling kill switch executes and adds IP to blocklist",
    approvedAndRun.status === "EXECUTED" &&
      blocklistAfterRun.some((e) => e.ipAddress === "198.51.100.211")
  );

  // Force expiration timestamp in past and verify cleanup + idempotency
  const pastExpiry = new Date(Date.now() - 60_000);
  if (dbActive) {
    await runWithTenant("org_acme_corp", () =>
      prisma.responseAction.update({
        where: { id: approvedAndRun.id },
        data: { expiresAt: pastExpiry },
      })
    );
  } else {
    const allActions = await listResponseActions("org_acme_corp", { skipExpiry: true });
    const targetRef = allActions.find((a) => a.id === approvedAndRun.id);
    if (targetRef) {
      targetRef.expiresAt = pastExpiry.toISOString();
    }
  }
  const expFirst = await expireResponseActionsBatch("org_acme_corp");
  const expSecond = await expireResponseActionsBatch("org_acme_corp");
  const blocklistAfterExp = await listIpEntries("org_acme_corp", "BLOCKLIST");
  check(
    "Overdue BLOCK_IP expires cleanly and removes blocklist entry idempotently",
    expFirst === 1 &&
      expSecond === 0 &&
      !blocklistAfterExp.some((e) => e.ipAddress === "198.51.100.211")
  );

  // ---------------------------------------------------------------------------
  // 6. Rate limits hold across simulated multiple instances (Postgres store)
  // ---------------------------------------------------------------------------
  console.log("\n--- 6. MULTI-INSTANCE RATE LIMIT PARITY & MAINTENANCE CRON ---");
  const liveDb = await isDatabaseConnected();
  let multiInstanceOk = false;

  if (liveDb) {
    const key = `w2_rl_${Date.now()}`;
    const r1 = await postgresStateStore.recordWindowHit(key, 60_000);
    inMemoryStateStore.resetForTesting(); // Simulate cold second instance
    const r2 = await postgresStateStore.recordWindowHit(key, 60_000);
    multiInstanceOk = r1.count === 1 && r2.count === 2;
  } else {
    // Simulate Postgres shared `stateCounter` table across two independent serverless instances
    const sharedRows: Array<{ bucketKey: string; member: string; occurredAt: Date; expiresAt: Date }> = [];
    const origStateCounter = prisma.stateCounter;
    (prisma as unknown as Record<string, unknown>).stateCounter = {
      create: async ({ data }: { data: { bucketKey: string; member: string; occurredAt: Date; expiresAt: Date } }) => {
        sharedRows.push(data);
        return data;
      },
      count: async ({ where }: { where: { bucketKey: string; occurredAt: { gt: Date } } }) =>
        sharedRows.filter((r) => r.bucketKey === where.bucketKey && r.occurredAt > where.occurredAt.gt).length,
    };
    try {
      const bucketKey = `w2_sim_pg_${Date.now()}`;
      const hitA = await postgresStateStore.recordWindowHit(bucketKey, 60_000);
      inMemoryStateStore.resetForTesting(); // Simulate Instance B cold start with empty local RAM
      const hitB = await postgresStateStore.recordWindowHit(bucketKey, 60_000);
      multiInstanceOk = hitA.count === 1 && hitB.count === 2;
    } finally {
      (prisma as unknown as Record<string, unknown>).stateCounter = origStateCounter;
    }
  }
  check("PostgresStateStore preserves cumulative rate-limit counts across simulated instances", multiInstanceOk);

  // Maintenance route CRON_SECRET auth + idempotency
  const badCron = await maintenanceGet(
    new NextRequest("http://localhost/api/cron/maintenance", {
      headers: { authorization: "Bearer wrong-secret" },
    })
  );
  const okCron1 = await maintenanceGet(
    new NextRequest("http://localhost/api/cron/maintenance", {
      headers: { authorization: `Bearer ${process.env.CRON_SECRET}` },
    })
  );
  const okCron2 = await maintenanceGet(
    new NextRequest("http://localhost/api/cron/maintenance", {
      headers: { authorization: `Bearer ${process.env.CRON_SECRET}` },
    })
  );
  check(
    "Cron maintenance rejects wrong CRON_SECRET (401) and runs idempotently",
    badCron.status === 401 && okCron1.status === 200 && okCron2.status === 200
  );

  // ---------------------------------------------------------------------------
  // 7. SDK isBlocked() cached & fail-open + Express middleware
  // ---------------------------------------------------------------------------
  console.log("\n--- 7. CONNECTOR SDK BLOCKLIST HELPER & EXPRESS MIDDLEWARE ---");
  const sdkOfflineClient = new SentinelClient({
    sentinelUrl: "http://127.0.0.1:59997",
    apiKey: "snt_ingest_dummy_offline_test",
    timeoutMs: 200,
    maxRetries: 0,
  });
  const blockedWhenDown = await sdkOfflineClient.isBlocked("198.51.100.42");
  check("SDK isBlocked() fails open (returns false) when Sentinel is unreachable", blockedWhenDown === false);

  let expressNextCalled = false;
  const expressMw = createExpressMiddleware({
    sentinelUrl: "http://127.0.0.1:59997",
    apiKey: "snt_ingest_dummy_offline_test",
    timeoutMs: 150,
  });
  await expressMw(
    { ip: "198.51.100.42", method: "GET", url: "/menu", headers: {} },
    {
      statusCode: 200,
      status() {
        return this;
      },
      json() {},
    },
    () => {
      expressNextCalled = true;
    }
  );
  check("Express middleware calls next() fail-open when Sentinel is unreachable", expressNextCalled);

  // Keep searchTenantEvents exercised directly too
  const directSearch = await searchTenantEvents({
    organisationId: "org_acme_corp",
    query: "ip:198.51.100.77",
    limit: 10,
  });
  check("searchTenantEvents direct helper returns matched rows", directSearch.events.length >= 1);

  console.log("\n===============================================================================");
  console.log(`WEEK 2 SUITE SUMMARY: ${passed}/${passed + failed} assertions passed.`);
  console.log("===============================================================================");
  await prisma.$disconnect().catch(() => {});
  if (failed > 0) process.exit(1);
}

run().catch(async (err) => {
  console.error("Week 2 suite crashed:", err);
  await prisma.$disconnect().catch(() => {});
  process.exit(1);
});
