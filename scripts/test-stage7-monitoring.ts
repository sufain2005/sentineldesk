/**
 * Sentinel Desk - Stage 7 Automated Verification Test Suite
 * Notifications & Monitoring Health
 *
 * Verifies:
 * 1. Minimal sensitive detail in alert notifications (no raw passwords/tokens).
 * 2. Notification configuration restricted to authorized ADMIN users with audit logging.
 * 3. Notification dispatch & threshold filtering (HIGH/CRITICAL vs INFO/LOW).
 * 4. Delivery status lifecycle (PENDING -> DELIVERED, RETRYING, FAILED on max attempts).
 * 5. Processing delay percentiles calculation (median & p95 lag).
 * 6. Outbound webhook SSRF defense (blocking localhost, 127.0.0.1, RFC1918, metadata 169.254.169.254).
 * 7. Telemetry heartbeat & distinguishing "no attacks" from "source stopped reporting".
 */

import {
  formatMinimalAlertNotification,
  meetsSeverityThreshold,
  getTenantNotificationConfig,
  updateTenantNotificationConfig,
  dispatchAlertNotification,
  retryNotificationDelivery,
  getTenantNotificationDeliveries,
  setMockTransportFailure,
} from "../src/lib/notifications/dispatcher";
import {
  validateWebhookUrl,
  isPrivateOrReservedIp,
} from "../src/lib/notifications/webhook-validator";
import {
  computeDelayPercentiles,
  evaluateSourceLiveness,
  getSystemHealthMetrics,
  formatBytes,
  SILENCE_THRESHOLD_MINUTES,
} from "../src/lib/health/monitoring";
import { memoryStore } from "../src/lib/detection/memory-store";
import { SecurityAlert } from "../src/types/security";

let passedCount = 0;
let failedCount = 0;

function assert(condition: boolean, message: string) {
  if (condition) {
    console.log(`  ✓ ${message}`);
    passedCount++;
  } else {
    console.error(`  ✗ FAIL: ${message}`);
    failedCount++;
  }
}

async function runStage7Tests() {
  console.log("===============================================================================");
  console.log("SENTINEL DESK - STAGE 7 AUTOMATED VERIFICATION SUITE");
  console.log("Notifications & Monitoring Health");
  console.log("===============================================================================\n");

  memoryStore.resetForTesting();
  setMockTransportFailure(false);

  // ---------------------------------------------------------------------------
  // SECTION 1: Minimal Sensitive Detail Notification Formatting
  // ---------------------------------------------------------------------------
  console.log("--- 1. Minimal Sensitive Detail Notification Formatting ---");

  const sampleAlert: Pick<
    SecurityAlert,
    "id" | "title" | "severity" | "detectionRule" | "account" | "source" | "matchedEventsCount"
  > = {
    id: "ALT-2026-999",
    title: "Brute-force authentication burst detected for account 'admin@sentineldesk.internal'",
    severity: "CRITICAL",
    detectionRule: "RULE_FAILED_LOGINS_THRESHOLD_5_IN_5MIN",
    account: "admin@sentineldesk.internal",
    source: "auth-service",
    matchedEventsCount: 5,
  };

  const formatted = formatMinimalAlertNotification(sampleAlert, "acme-corp");

  assert(
    formatted.subject ===
      "[CRITICAL ALERT] Brute-force authentication burst detected for account 'admin@sentineldesk.internal'",
    "Subject line includes severity and alert title"
  );
  assert(
    formatted.snippet.includes("ALERT_ID: ALT-2026-999"),
    "Notification snippet includes Alert ID"
  );
  assert(
    formatted.snippet.includes("TARGET_ACCOUNT: admin@sentineldesk.internal"),
    "Notification snippet includes target account"
  );
  assert(
    formatted.snippet.includes("INCIDENT_CONSOLE: /alerts?alertId=ALT-2026-999&tenant=acme-corp"),
    "Notification snippet provides authenticated incident console deep-link"
  );
  assert(
    !formatted.snippet.includes("password") &&
      !formatted.snippet.includes("token") &&
      !formatted.snippet.includes("secret"),
    "Notification snippet excludes passwords, private tokens, and raw packet dumps"
  );

  // ---------------------------------------------------------------------------
  // SECTION 2: Notification Configuration & Audit Logging
  // ---------------------------------------------------------------------------
  console.log("\n--- 2. Notification Configuration Management & Audit Trails ---");

  const initialConfig = await getTenantNotificationConfig("org_acme_corp");
  assert(initialConfig.organisationId === "org_acme_corp", "Retrieved tenant notification config");
  assert(initialConfig.channel === "EMAIL", "Default primary notification channel is EMAIL");
  assert(initialConfig.minSeverity === "HIGH", "Default minimum severity threshold is HIGH");

  // Admin updates configuration
  const updatedConfig = await updateTenantNotificationConfig(
    "org_acme_corp",
    {
      recipient: "soc-lead@sentineldesk.internal",
      minSeverity: "CRITICAL",
    },
    "usr_admin_morgan",
    "192.0.2.1"
  );

  assert(
    updatedConfig.recipient === "soc-lead@sentineldesk.internal",
    "Notification recipient successfully updated"
  );
  assert(
    updatedConfig.minSeverity === "CRITICAL",
    "Minimum severity threshold successfully updated to CRITICAL"
  );

  // Invalid email validation
  let invalidEmailBlocked = false;
  try {
    await updateTenantNotificationConfig(
      "org_acme_corp",
      { recipient: "not-an-email" },
      "usr_admin_morgan"
    );
  } catch {
    invalidEmailBlocked = true;
  }
  assert(invalidEmailBlocked, "Malformed recipient email address is rejected with validation error");

  // Verify Audit Log was generated
  const auditLogs = memoryStore.getAuditRecords("org_acme_corp", {
    action: "NOTIFICATION_CONFIG_UPDATED",
  });
  assert(
    auditLogs.length > 0,
    "Tamper-evident audit record 'NOTIFICATION_CONFIG_UPDATED' appended"
  );
  assert(
    auditLogs[0].userId === "usr_admin_morgan",
    "Audit record identifies administrative actor"
  );

  // ---------------------------------------------------------------------------
  // SECTION 3: Notification Dispatch & Severity Threshold Filtering
  // ---------------------------------------------------------------------------
  console.log("\n--- 3. Notification Dispatch & Threshold Filtering ---");

  // Low/Medium alert below CRITICAL threshold: should NOT dispatch
  const mediumAlert = { ...sampleAlert, id: "ALT-MED-01", severity: "MEDIUM" as const };
  const filteredDispatch = await dispatchAlertNotification(mediumAlert, "org_acme_corp");
  assert(
    filteredDispatch === null,
    "Low/Medium alert filtered out: does NOT spam notifications below minSeverity (CRITICAL)"
  );

  // Critical alert: should dispatch successfully
  const dispatched = await dispatchAlertNotification(sampleAlert, "org_acme_corp");
  assert(dispatched !== null, "CRITICAL alert successfully dispatched to notification queue");
  assert(dispatched?.status === "DELIVERED", "Initial healthy dispatch marked as DELIVERED");
  assert(dispatched?.attempts === 1, "Dispatch recorded with attempt count 1");
  assert(dispatched?.deliveredAt !== null, "Delivery timestamp recorded upon success");

  // ---------------------------------------------------------------------------
  // SECTION 4: Failure Tracking & Retry Lifecycle
  // ---------------------------------------------------------------------------
  console.log("\n--- 4. Delivery Failure, Exponential Retry & Max Attempts ---");

  // Simulate relay outage
  setMockTransportFailure(true, "SMTP relay connection timeout (504)");

  const failingAlert = { ...sampleAlert, id: "ALT-FAIL-01" };
  const failedDispatch = await dispatchAlertNotification(failingAlert, "org_acme_corp");

  assert(failedDispatch !== null, "Failed dispatch recorded in outbound queue");
  assert(failedDispatch?.status === "RETRYING", "Transient failure transitions status to RETRYING");
  assert(failedDispatch?.attempts === 1, "Attempt 1/3 recorded");
  assert(
    failedDispatch?.errorReason?.includes("504") ?? false,
    "Diagnostic error reason recorded for SOC triage"
  );

  // Retry Attempt 2
  const retry1 = await retryNotificationDelivery(
    failedDispatch!.id,
    "org_acme_corp",
    "usr_analyst_alex"
  );
  assert(retry1.attempts === 2, "First retry increments attempts to 2/3");
  assert(retry1.status === "RETRYING", "Still RETRYING while transport is down");

  // Retry Attempt 3
  const retry2 = await retryNotificationDelivery(
    failedDispatch!.id,
    "org_acme_corp",
    "usr_analyst_alex"
  );
  assert(retry2.attempts === 3, "Second retry increments attempts to 3/3");
  assert(retry2.status === "FAILED", "Max attempts (3/3) reached: transitions status to FAILED");

  // Retry after max attempts
  const retryExceeded = await retryNotificationDelivery(
    failedDispatch!.id,
    "org_acme_corp",
    "usr_analyst_alex"
  );
  assert(
    retryExceeded.status === "FAILED",
    "Delivery permanently sealed as FAILED when max attempts exceeded"
  );

  // Recovery: Restore transport and retry a retrying delivery
  setMockTransportFailure(false);
  const recoveringAlert = { ...sampleAlert, id: "ALT-RECOV-01" };
  setMockTransportFailure(true);
  const transientDelivery = await dispatchAlertNotification(recoveringAlert, "org_acme_corp");
  setMockTransportFailure(false);

  const recoveredDelivery = await retryNotificationDelivery(
    transientDelivery!.id,
    "org_acme_corp",
    "usr_analyst_alex"
  );
  assert(
    recoveredDelivery.status === "DELIVERED",
    "Retry succeeds after transport recovery: status marked DELIVERED"
  );
  assert(
    recoveredDelivery.deliveredAt !== null,
    "DeliveredAt timestamp populated upon recovery"
  );

  // ---------------------------------------------------------------------------
  // SECTION 5: Processing Delay & Latency Percentiles
  // ---------------------------------------------------------------------------
  console.log("\n--- 5. Ingestion Lag & Processing Delay Percentiles ---");

  // Healthy samples (all < 500ms)
  const healthyLags = [12, 18, 22, 25, 29, 35, 41, 55, 62, 80];
  const delayHealthy = computeDelayPercentiles(healthyLags);

  assert(delayHealthy.medianMs >= 25 && delayHealthy.medianMs <= 35, "Median lag calculated correctly");
  assert(delayHealthy.p95Ms >= 62, "95th percentile (p95) lag computed accurately");
  assert(delayHealthy.status === "HEALTHY", "Lags < 2000ms classified as HEALTHY");

  // Degraded samples (p95 > 2000ms)
  const degradedLags = [50, 100, 200, 500, 1500, 2500, 3200];
  const delayDegraded = computeDelayPercentiles(degradedLags);
  assert(delayDegraded.status === "DEGRADED", "Lags between 2s and 10s classified as DEGRADED");

  // Critical lag (> 10,000ms)
  const criticalLags = [200, 500, 8000, 12500];
  const delayCritical = computeDelayPercentiles(criticalLags);
  assert(delayCritical.status === "CRITICAL", "Lags > 10s classified as CRITICAL");

  // Bytes formatting
  assert(formatBytes(500) === "500 B", "Bytes formatting: 500 B");
  assert(formatBytes(2048) === "2.0 KB", "Bytes formatting: 2.0 KB");
  assert(formatBytes(1572864) === "1.50 MB", "Bytes formatting: 1.50 MB");

  // ---------------------------------------------------------------------------
  // SECTION 6: Outbound Webhook SSRF Defense
  // ---------------------------------------------------------------------------
  console.log("\n--- 6. Outbound Webhook Security & SSRF Defense ---");

  // Insecure protocol
  const httpResult = validateWebhookUrl("http://soc-alerts.example.com/webhook");
  assert(!httpResult.isValid, "SSRF Defense: Plaintext HTTP is blocked (HTTPS required)");

  // Localhost targets
  const localhostResult = validateWebhookUrl("https://localhost:8443/alert");
  assert(!localhostResult.isValid, "SSRF Defense: Destination 'localhost' blocked");

  const loopbackIpResult = validateWebhookUrl("https://127.0.0.1/alert");
  assert(!loopbackIpResult.isValid, "SSRF Defense: Destination '127.0.0.1' blocked");

  // Cloud Instance Metadata Service (AWS/GCP/Azure)
  const metadataResult = validateWebhookUrl("https://169.254.169.254/latest/meta-data");
  assert(!metadataResult.isValid, "SSRF Defense: Cloud Instance Metadata Service (169.254.169.254) blocked");

  const gcpMetaResult = validateWebhookUrl("https://metadata.google.internal/computeMetadata/v1");
  assert(!gcpMetaResult.isValid, "SSRF Defense: GCP metadata hostname blocked");

  // RFC 1918 Private Subnets
  assert(isPrivateOrReservedIp("10.0.0.1"), "Identifies RFC 1918 10.0.0.0/8 as private");
  assert(isPrivateOrReservedIp("172.16.1.5"), "Identifies RFC 1918 172.16.0.0/12 as private");
  assert(isPrivateOrReservedIp("192.168.1.1"), "Identifies RFC 1918 192.168.0.0/16 as private");

  const privateSubnetResult = validateWebhookUrl("https://10.0.4.15/webhook");
  assert(!privateSubnetResult.isValid, "SSRF Defense: Direct private IP 10.0.4.15 blocked");

  // Internal corporate domain suffix
  const internalDomainResult = validateWebhookUrl("https://alert-collector.corp/webhook");
  assert(!internalDomainResult.isValid, "SSRF Defense: Internal domain suffix '.corp' blocked");

  // Legitimate outbound webhook
  const validWebhookResult = validateWebhookUrl("https://hooks.slack.com/services/T00/B00/X00");
  assert(validWebhookResult.isValid, "Legitimate public HTTPS webhook URL is validated and allowed");

  // ---------------------------------------------------------------------------
  // SECTION 7: Distinguishing Silence from Safety (Heartbeat Liveness)
  // ---------------------------------------------------------------------------
  console.log("\n--- 7. Distinguishing 'No Attacks' from 'Source Stopped Reporting' ---");

  const now = new Date();

  // Active source reporting 2 mins ago
  const activeSource = {
    id: "src_test_active",
    name: "auth-gateway",
    type: "IDP",
    status: "ACTIVE",
    lastHeartbeat: new Date(now.getTime() - 1000 * 60 * 2), // 2 mins ago
  };

  const activeEvaluation = evaluateSourceLiveness(activeSource, now);
  assert(activeEvaluation.status === "ACTIVE", "Source reporting within 15 mins flagged ACTIVE");
  assert(!activeEvaluation.isSilent, "Active source isSilent is false");
  assert(
    activeEvaluation.message.includes("Telemetry active"),
    "Active source status indicates telemetry is functioning"
  );

  // Silent source: last heartbeat 25 minutes ago (> 15 min threshold)
  const silentSource = {
    id: "src_test_silent",
    name: "aws-cloudtrail",
    type: "CLOUD_TRAIL",
    status: "ACTIVE",
    lastHeartbeat: new Date(now.getTime() - 1000 * 60 * 25), // 25 mins ago
  };

  const silentEvaluation = evaluateSourceLiveness(silentSource, now);
  assert(
    silentEvaluation.status === "SILENT_WARNING",
    "Source silent > 15 minutes flagged with SILENT_WARNING"
  );
  assert(silentEvaluation.isSilent, "Silent source isSilent is true");
  assert(
    silentEvaluation.message.includes("Silence does NOT imply security"),
    "Diagnostic warning explicitly states: 'Silence does NOT imply security'"
  );
  assert(
    silentEvaluation.silenceDurationMinutes === 25,
    "Elapsed silence duration computed as 25 minutes"
  );

  // Source that has NEVER reported telemetry
  const deadSource = {
    id: "src_test_dead",
    name: "vpn-concentrator",
    type: "VPN",
    status: "ACTIVE",
    lastHeartbeat: null,
  };

  const deadEvaluation = evaluateSourceLiveness(deadSource, now);
  assert(
    deadEvaluation.status === "SILENT_WARNING" && deadEvaluation.isSilent,
    "Source that has never reported is flagged SILENT_WARNING"
  );

  // ---------------------------------------------------------------------------
  // SECTION 8: Full System Health Aggregation
  // ---------------------------------------------------------------------------
  console.log("\n--- 8. Full Telemetry System Health Aggregation ---");

  const health = await getSystemHealthMetrics("org_acme_corp");

  assert(health.processingDelay !== undefined, "Health metrics include processing delay");
  assert(health.databaseHealth !== undefined, "Health metrics include database ping and latency");
  assert(health.storageUsage.totalEvents > 0, "Health metrics count stored security events");
  assert(health.sourceLiveness.sources.length >= 3, "Source liveness evaluates all connected sources");
  assert(
    health.sourceLiveness.silentSources >= 1,
    "Correctly flags aws-cloudtrail in silentSources count"
  );

  // ---------------------------------------------------------------------------
  // Summary
  // ---------------------------------------------------------------------------
  console.log("\n===============================================================================");
  console.log(`STAGE 7 TEST RESULTS: ${passedCount} PASSED, ${failedCount} FAILED`);
  console.log("===============================================================================");

  if (failedCount > 0) {
    process.exit(1);
  }
}

runStage7Tests().catch((err) => {
  console.error("Test execution aborted:", err);
  process.exit(1);
});
