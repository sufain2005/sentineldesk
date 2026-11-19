/**
 * Stage 5 Automated Verification Suite:
 * Brute-Force Alert Detection Engine
 *
 * Verifies:
 * 1. 4 failed logins do NOT trigger an alert (below threshold)
 * 2. 5th failed login triggers a CRITICAL, OPEN alert with RULE_FAILED_LOGINS_THRESHOLD_5_IN_5MIN
 * 3. 6th failed login updates the existing alert count to 6 without creating a duplicate alert
 * 4. Events older than 5 minutes are ignored by the sliding window
 * 5. Different accounts / sources are strictly separated and do not cross-pollinate
 * 6. Multi-tenant isolation: Acme Corp alerts are invisible to CyberShield
 * 7. Concurrent requests (10 simultaneous bursts) yield exactly ONE open alert
 */

import { evaluateBruteForceDetection } from "../src/lib/detection/engine";
import { memoryStore } from "../src/lib/detection/memory-store";

let passedCount = 0;
let failedCount = 0;

function assert(condition: boolean, message: string) {
  if (condition) {
    console.log(`  ✅ PASS: ${message}`);
    passedCount++;
  } else {
    console.error(`  ❌ FAIL: ${message}`);
    failedCount++;
  }
}

async function runTests() {
  console.log("🛡️ ===========================================================");
  console.log("🛡️ STAGE 5 VERIFICATION: BRUTE-FORCE ALERT DETECTION ENGINE");
  console.log("🛡️ ===========================================================\n");

  // Reset store before starting
  memoryStore.resetForTesting();

  const testOrg = "org_acme_corp";
  const testSource = "src_acme_auth";
  const sourceName = "auth-service";

  // -------------------------------------------------------------
  // TEST 1: Under-threshold behavior (1 to 4 failed logins)
  // -------------------------------------------------------------
  console.log("▶ TEST 1: Evaluating Failed Logins Below Threshold (1 - 4 attempts)...");
  const target1 = "alice.smith@acme.corp";
  const baseTime = Date.now();

  for (let i = 1; i <= 4; i++) {
    const occurredAt = new Date(baseTime + i * 1000);
    const eventId = `evt_t1_${i}`;

    memoryStore.addEvent({
      id: eventId,
      timestamp: occurredAt.toISOString(),
      eventType: "auth.login.failed",
      eventSource: sourceName,
      eventSourceId: testSource,
      sourceEventId: `src_t1_${i}`,
      organisationId: testOrg,
      account: target1,
      sourceIp: "198.51.100.10",
      severity: "HIGH",
      action: "BLOCKED",
      occurredAt,
      receivedAt: occurredAt,
    });

    const result = await evaluateBruteForceDetection({
      organisationId: testOrg,
      eventSourceId: testSource,
      sourceName,
      account: target1,
      sourceIp: "198.51.100.10",
      occurredAt,
      eventId,
    });

    assert(result.action === "NONE", `Attempt ${i}: action is NONE`);
    assert(result.thresholdCrossed === false, `Attempt ${i}: thresholdCrossed is false`);
    assert(result.matchedEventsCount === i, `Attempt ${i}: matchedEventsCount is ${i}`);
  }

  // -------------------------------------------------------------
  // TEST 2: Threshold Trigger (5th failed login within 5 minutes)
  // -------------------------------------------------------------
  console.log("\n▶ TEST 2: Ingesting 5th Failed Login (Crossing Threshold)...");
  const fifthOccurredAt = new Date(baseTime + 5000);
  const fifthEventId = "evt_t1_5";

  memoryStore.addEvent({
    id: fifthEventId,
    timestamp: fifthOccurredAt.toISOString(),
    eventType: "auth.login.failed",
    eventSource: sourceName,
    eventSourceId: testSource,
    sourceEventId: "src_t1_5",
    organisationId: testOrg,
    account: target1,
    sourceIp: "198.51.100.10",
    severity: "CRITICAL",
    action: "BLOCKED",
    occurredAt: fifthOccurredAt,
    receivedAt: fifthOccurredAt,
  });

  const fifthResult = await evaluateBruteForceDetection({
    organisationId: testOrg,
    eventSourceId: testSource,
    sourceName,
    account: target1,
    sourceIp: "198.51.100.10",
    occurredAt: fifthOccurredAt,
    eventId: fifthEventId,
  });

  assert(fifthResult.action === "CREATED", "5th attempt creates a new alert");
  assert(fifthResult.thresholdCrossed === true, "5th attempt sets thresholdCrossed to true");
  assert(fifthResult.matchedEventsCount === 5, "5th attempt matchedEventsCount is 5");
  assert(fifthResult.alert?.severity === "CRITICAL", "Alert severity is CRITICAL");
  assert(fifthResult.alert?.status === "OPEN", "Alert status is OPEN");
  assert(
    fifthResult.alert?.detectionRule === "RULE_FAILED_LOGINS_THRESHOLD_5_IN_5MIN",
    "Detection rule is RULE_FAILED_LOGINS_THRESHOLD_5_IN_5MIN"
  );
  const createdAlertId = fifthResult.alertId;
  assert(Boolean(createdAlertId), `Created alert ID is populated (${createdAlertId})`);

  // -------------------------------------------------------------
  // TEST 3: De-duplication (6th and 7th failed logins)
  // -------------------------------------------------------------
  console.log("\n▶ TEST 3: Ingesting 6th and 7th Failed Logins (Single Open Alert Verification)...");

  for (let i = 6; i <= 7; i++) {
    const occurredAt = new Date(baseTime + i * 1000);
    const eventId = `evt_t1_${i}`;

    memoryStore.addEvent({
      id: eventId,
      timestamp: occurredAt.toISOString(),
      eventType: "auth.login.failed",
      eventSource: sourceName,
      eventSourceId: testSource,
      sourceEventId: `src_t1_${i}`,
      organisationId: testOrg,
      account: target1,
      sourceIp: "198.51.100.10",
      severity: "HIGH",
      action: "BLOCKED",
      occurredAt,
      receivedAt: occurredAt,
    });

    const result = await evaluateBruteForceDetection({
      organisationId: testOrg,
      eventSourceId: testSource,
      sourceName,
      account: target1,
      sourceIp: "198.51.100.10",
      occurredAt,
      eventId,
    });

    assert(result.action === "UPDATED", `Attempt ${i}: action is UPDATED (de-duplicated)`);
    assert(result.alertId === createdAlertId, `Attempt ${i}: reused existing alert ID (${result.alertId})`);
    assert(result.matchedEventsCount === i, `Attempt ${i}: matchedEventsCount is ${i}`);
  }

  // Ensure total open alerts for this group in memory is still exactly 1
  const allMatchingAlerts = memoryStore
    .getAlerts(testOrg)
    .filter((a) => a.account.toLowerCase() === target1.toLowerCase());
  assert(
    allMatchingAlerts.length === 1,
    `Exactly 1 alert exists for ${target1} despite 7 failed logins (count: ${allMatchingAlerts.length})`
  );

  // -------------------------------------------------------------
  // TEST 4: Sliding-Window Time Boundary Expiration (>5 minutes)
  // -------------------------------------------------------------
  console.log("\n▶ TEST 4: Sliding-Window Time Boundary (Old events excluded)...");
  const target2 = "bob.expired@acme.corp";
  const tenMinutesAgo = new Date(Date.now() - 10 * 60 * 1000);

  // Ingest 4 failed logins timestamped 10 minutes ago
  for (let i = 1; i <= 4; i++) {
    const oldTime = new Date(tenMinutesAgo.getTime() + i * 1000);
    memoryStore.addEvent({
      id: `evt_old_${i}`,
      timestamp: oldTime.toISOString(),
      eventType: "auth.login.failed",
      eventSource: sourceName,
      eventSourceId: testSource,
      organisationId: testOrg,
      account: target2,
      sourceIp: "198.51.100.20",
      severity: "HIGH",
      action: "BLOCKED",
      occurredAt: oldTime,
      receivedAt: oldTime,
    });
  }

  // Now ingest 1 failed login timestamped NOW
  const currentTime = new Date();
  memoryStore.addEvent({
    id: "evt_fresh_1",
    timestamp: currentTime.toISOString(),
    eventType: "auth.login.failed",
    eventSource: sourceName,
    eventSourceId: testSource,
    organisationId: testOrg,
    account: target2,
    sourceIp: "198.51.100.20",
    severity: "HIGH",
    action: "BLOCKED",
    occurredAt: currentTime,
    receivedAt: currentTime,
  });

  const boundaryResult = await evaluateBruteForceDetection({
    organisationId: testOrg,
    eventSourceId: testSource,
    sourceName,
    account: target2,
    sourceIp: "198.51.100.20",
    occurredAt: currentTime,
    eventId: "evt_fresh_1",
  });

  assert(
    boundaryResult.action === "NONE",
    "Events > 5 minutes ago are excluded from sliding window (action: NONE)"
  );
  assert(
    boundaryResult.matchedEventsCount === 1,
    `Sliding window only counts events within 5 mins (found ${boundaryResult.matchedEventsCount}, expected 1)`
  );

  // -------------------------------------------------------------
  // TEST 5: Account & Event Source Boundary Separation
  // -------------------------------------------------------------
  console.log("\n▶ TEST 5: Account and Source Separation...");
  const targetA = "user.alpha@acme.corp";
  const targetB = "user.beta@acme.corp";

  // Ingest 4 failed logins for User A and 4 for User B
  for (let i = 1; i <= 4; i++) {
    const time = new Date(Date.now() + i * 500);

    memoryStore.addEvent({
      id: `evt_alpha_${i}`,
      timestamp: time.toISOString(),
      eventType: "auth.login.failed",
      eventSource: sourceName,
      eventSourceId: testSource,
      organisationId: testOrg,
      account: targetA,
      sourceIp: "198.51.100.30",
      severity: "HIGH",
      action: "BLOCKED",
      occurredAt: time,
      receivedAt: time,
    });

    memoryStore.addEvent({
      id: `evt_beta_${i}`,
      timestamp: time.toISOString(),
      eventType: "auth.login.failed",
      eventSource: sourceName,
      eventSourceId: testSource,
      organisationId: testOrg,
      account: targetB,
      sourceIp: "198.51.100.31",
      severity: "HIGH",
      action: "BLOCKED",
      occurredAt: time,
      receivedAt: time,
    });
  }

  // 5th attempt for User A only
  const timeA5 = new Date(Date.now() + 3000);
  memoryStore.addEvent({
    id: "evt_alpha_5",
    timestamp: timeA5.toISOString(),
    eventType: "auth.login.failed",
    eventSource: sourceName,
    eventSourceId: testSource,
    organisationId: testOrg,
    account: targetA,
    sourceIp: "198.51.100.30",
    severity: "CRITICAL",
    action: "BLOCKED",
    occurredAt: timeA5,
    receivedAt: timeA5,
  });

  const resA = await evaluateBruteForceDetection({
    organisationId: testOrg,
    eventSourceId: testSource,
    sourceName,
    account: targetA,
    sourceIp: "198.51.100.30",
    occurredAt: timeA5,
    eventId: "evt_alpha_5",
  });

  assert(resA.action === "CREATED", "User A hits 5 failed logins -> Alert CREATED");

  const betaAlerts = memoryStore.getAlerts(testOrg).filter((a) => a.account === targetB);
  assert(betaAlerts.length === 0, "User B has only 4 failed logins -> NO alert created for User B");

  // -------------------------------------------------------------
  // TEST 6: Multi-Tenant Boundary Isolation
  // -------------------------------------------------------------
  console.log("\n▶ TEST 6: Multi-Tenant Isolation Enforcement...");
  const cyberShieldAlerts = memoryStore
    .getAlerts("org_cybershield")
    .filter((a) => a.account === targetA || a.account === target1);
  assert(
    cyberShieldAlerts.length === 0,
    "CyberShield cannot see Acme Corp's alerts (0 cross-tenant leaks)"
  );

  // -------------------------------------------------------------
  // TEST 7: Concurrency Safety & Race Condition Prevention
  // -------------------------------------------------------------
  console.log("\n▶ TEST 7: Concurrency Safety (10 Simultaneous Ingestions)...");
  const concurrentTarget = "finance.controller@acme.corp";
  const now = Date.now();

  // Create 10 concurrent requests that start at the exact same millisecond
  const concurrentPromises = Array.from({ length: 10 }).map(async (_, idx) => {
    const occurredAt = new Date(now + idx * 100);
    const eventId = `evt_conc_${idx + 1}`;

    memoryStore.addEvent({
      id: eventId,
      timestamp: occurredAt.toISOString(),
      eventType: "auth.login.failed",
      eventSource: sourceName,
      eventSourceId: testSource,
      organisationId: testOrg,
      account: concurrentTarget,
      sourceIp: "198.51.100.99",
      severity: "HIGH",
      action: "BLOCKED",
      occurredAt,
      receivedAt: occurredAt,
    });

    return evaluateBruteForceDetection({
      organisationId: testOrg,
      eventSourceId: testSource,
      sourceName,
      account: concurrentTarget,
      sourceIp: "198.51.100.99",
      occurredAt,
      eventId,
    });
  });

  const results = await Promise.all(concurrentPromises);

  // Analyze results
  const createdAlertResults = results.filter((r) => r.action === "CREATED");
  const updatedAlertResults = results.filter((r) => r.action === "UPDATED");
  const noneResults = results.filter((r) => r.action === "NONE");

  assert(
    createdAlertResults.length === 1,
    `Exactly ONE alert created across 10 concurrent requests (found: ${createdAlertResults.length})`
  );
  assert(
    noneResults.length === 4,
    `First 4 requests return NONE (below threshold of 5, found: ${noneResults.length})`
  );
  assert(
    updatedAlertResults.length === 5,
    `Remaining 5 requests return UPDATED with duplicate prevented (found: ${updatedAlertResults.length})`
  );

  const concurrentAlertsInStore = memoryStore
    .getAlerts(testOrg)
    .filter((a) => a.account.toLowerCase() === concurrentTarget.toLowerCase());
  assert(
    concurrentAlertsInStore.length === 1,
    `Store contains strictly 1 open alert for ${concurrentTarget} (found: ${concurrentAlertsInStore.length})`
  );
  assert(
    concurrentAlertsInStore[0].matchedEventsCount === 10,
    `Final matchedEventsCount is 10 (found: ${concurrentAlertsInStore[0].matchedEventsCount})`
  );

  // -------------------------------------------------------------
  // Summary
  // -------------------------------------------------------------
  console.log("\n===========================================================");
  console.log(`🏁 VERIFICATION SUMMARY: ${passedCount} PASSED, ${failedCount} FAILED`);
  console.log("===========================================================\n");

  if (failedCount > 0) {
    process.exit(1);
  }
}

runTests().catch((err) => {
  console.error("Fatal test error:", err);
  process.exit(1);
});
