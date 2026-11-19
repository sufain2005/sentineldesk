/**
 * Stage 6 Automated Verification Test Suite:
 * Incident Management, Triage Lifecycles & Protected Audit History
 *
 * Verifies:
 * 1. Alert assignment to organisation analysts (and cross-tenant assignment rejection)
 * 2. Investigation notes addition and retrieval
 * 3. Priority and severity adjustments
 * 4. Status transitions: OPEN -> INVESTIGATING -> RESOLVED
 * 5. Mandatory resolution reasons (CONFIRMED_INCIDENT, FALSE_POSITIVE, EXPECTED_ACTIVITY)
 * 6. Controlled reopening requiring mandatory justification
 * 7. Append-only, tamper-evident cryptographic SHA-256 hash chains
 * 8. Tamper detection: modifying any record breaks verification
 * 9. Comprehensive audit record coverage (roles, credentials, exports, rules, investigations)
 * 10. OWASP compliance: zero plaintext secrets written to audit logs
 */

import {
  transitionIncidentStatus,
  assignIncidentAlert,
  updateIncidentPriority,
  addIncidentNote,
  InvalidStatusTransitionError,
  IncidentAccessDeniedError,
} from "../src/lib/incidents/lifecycle";
import {
  computeAuditRecordHash,
  verifyAuditChain,
  recordAuditEvent,
} from "../src/lib/audit/tamper-evident";
import { memoryStore } from "../src/lib/detection/memory-store";

let passed = 0;
let failed = 0;

function assert(condition: boolean, msg: string) {
  if (condition) {
    console.log(`  ✅ PASS: ${msg}`);
    passed++;
  } else {
    console.error(`  ❌ FAIL: ${msg}`);
    failed++;
  }
}

async function run() {
  console.log("🛡️ ===========================================================================");
  console.log("🛡️ STAGE 6 VERIFICATION: INCIDENT MANAGEMENT & PROTECTED AUDIT HISTORY");
  console.log("🛡️ ===========================================================================\n");

  // Reset store for a fresh, deterministic test run
  memoryStore.resetForTesting();

  const orgId = "org_acme_corp";
  const alertId = "ALT-2026-001";
  const analystId = "usr_analyst_alex";
  const analystName = "Alex Chen";

  // -------------------------------------------------------------
  // TEST 1: Alert Assignment & Scoping
  // -------------------------------------------------------------
  console.log("▶ TEST 1: Incident Assignment & Cross-Tenant Access Protection...");
  const assignedAlert = await assignIncidentAlert({
    alertId,
    organisationId: orgId,
    assigneeId: analystId,
    assigneeName: analystName,
    userId: analystId,
    userName: analystName,
  });

  assert(assignedAlert.assignedTo === analystName, `Alert assigned to ${analystName}`);

  // Cross-tenant access check: CyberShield attempting to assign Acme Corp's alert
  let crossTenantBlocked = false;
  try {
    await assignIncidentAlert({
      alertId,
      organisationId: "org_cybershield", // Wrong tenant!
      assigneeId: "usr_analyst_taylor",
      userId: "usr_analyst_taylor",
    });
  } catch (err) {
    if (err instanceof IncidentAccessDeniedError) {
      crossTenantBlocked = true;
    }
  }
  assert(crossTenantBlocked, "Cross-tenant alert assignment is strictly rejected (IncidentAccessDeniedError)");

  // -------------------------------------------------------------
  // TEST 2: Investigation Notes
  // -------------------------------------------------------------
  console.log("\n▶ TEST 2: Investigation Notes Creation & Author Attribution...");
  const noteContent = "Investigated source IP 198.51.100.42. Tor exit node confirmed. Subnet egress firewall rule deployed.";
  const createdNote = await addIncidentNote({
    alertId,
    organisationId: orgId,
    content: noteContent,
    userId: analystId,
    userName: analystName,
  });

  assert(createdNote.content === noteContent, "Note content matches submission");
  assert(createdNote.authorName === analystName, "Note author is authoritatively bound to authenticated analyst");
  assert(Boolean(createdNote.createdAt), "Note timestamp is generated");

  // Empty note validation
  let emptyNoteBlocked = false;
  try {
    await addIncidentNote({
      alertId,
      organisationId: orgId,
      content: "   ",
      userId: analystId,
    });
  } catch {
    emptyNoteBlocked = true;
  }
  assert(emptyNoteBlocked, "Empty investigation notes are rejected");

  // -------------------------------------------------------------
  // TEST 3: Priority & Severity Updates
  // -------------------------------------------------------------
  console.log("\n▶ TEST 3: Incident Priority / Severity Updates...");
  const reprioritized = await updateIncidentPriority({
    alertId,
    organisationId: orgId,
    newSeverity: "HIGH",
    userId: analystId,
    userName: analystName,
    reason: "Mitigation deployed, downgrading from Critical to High",
  });

  assert(reprioritized.severity === "HIGH", "Severity successfully updated to HIGH");

  // -------------------------------------------------------------
  // TEST 4: Status Lifecycle (OPEN -> INVESTIGATING)
  // -------------------------------------------------------------
  console.log("\n▶ TEST 4: Lifecycle Transition: OPEN -> INVESTIGATING...");
  const investigatingAlert = await transitionIncidentStatus({
    alertId,
    organisationId: orgId,
    newStatus: "INVESTIGATING",
    userId: analystId,
    userName: analystName,
  });

  assert(investigatingAlert.status === "INVESTIGATING", "Alert status transitioned to INVESTIGATING");

  // -------------------------------------------------------------
  // TEST 5: Resolution with Mandatory Reason & Rejection Without
  // -------------------------------------------------------------
  console.log("\n▶ TEST 5: Case Resolution & Reason Enforcement...");

  // Attempt to resolve without reason -> must fail
  let resolveWithoutReasonBlocked = false;
  try {
    await transitionIncidentStatus({
      alertId,
      organisationId: orgId,
      newStatus: "RESOLVED",
      userId: analystId,
      // Missing resolutionReason
    });
  } catch (err) {
    if (err instanceof InvalidStatusTransitionError) {
      resolveWithoutReasonBlocked = true;
    }
  }
  assert(resolveWithoutReasonBlocked, "Resolving an alert without a resolution reason is strictly rejected");

  // Resolve with valid reason: CONFIRMED_INCIDENT
  const resolvedAlert = await transitionIncidentStatus({
    alertId,
    organisationId: orgId,
    newStatus: "RESOLVED",
    userId: analystId,
    userName: analystName,
    resolutionReason: "CONFIRMED_INCIDENT",
    resolutionNotes: "Attacker IP blocked on perimeter gateway. Passwords reset for affected user.",
  });

  assert(resolvedAlert.status === "RESOLVED", "Alert status transitioned to RESOLVED");
  assert(resolvedAlert.resolutionReason === "CONFIRMED_INCIDENT", "Resolution reason recorded as CONFIRMED_INCIDENT");
  assert(Boolean(resolvedAlert.resolvedAt), "Resolved timestamp is recorded");
  assert(Boolean(resolvedAlert.resolvedBy), "Resolved author is recorded");

  // -------------------------------------------------------------
  // TEST 6: Controlled Reopening Justification Enforcement
  // -------------------------------------------------------------
  console.log("\n▶ TEST 6: Controlled Reopening Policy Enforcement...");

  // Attempt to reopen without explanation -> must fail
  let reopenWithoutReasonBlocked = false;
  try {
    await transitionIncidentStatus({
      alertId,
      organisationId: orgId,
      newStatus: "INVESTIGATING",
      userId: analystId,
      // Missing reopenReason
    });
  } catch (err) {
    if (err instanceof InvalidStatusTransitionError) {
      reopenWithoutReasonBlocked = true;
    }
  }
  assert(reopenWithoutReasonBlocked, "Reopening a resolved alert without justification is strictly rejected");

  // Reopen with valid justification
  const reopenedAlert = await transitionIncidentStatus({
    alertId,
    organisationId: orgId,
    newStatus: "INVESTIGATING",
    userId: analystId,
    userName: analystName,
    reopenReason: "New anomalous login attempts observed from alternate proxy endpoint.",
  });

  assert(reopenedAlert.status === "INVESTIGATING", "Alert successfully reopened to INVESTIGATING");
  assert(Boolean(reopenedAlert.reopenReason), "Reopening rationale is preserved in alert record");
  assert(Boolean(reopenedAlert.reopenedAt), "Reopened timestamp is recorded");

  // Re-resolve with FALSE_POSITIVE to verify multiple reasons
  const falsePositiveAlert = await transitionIncidentStatus({
    alertId,
    organisationId: orgId,
    newStatus: "RESOLVED",
    userId: analystId,
    userName: analystName,
    resolutionReason: "FALSE_POSITIVE",
    resolutionNotes: "User confirmed automated test script triggered alarms.",
  });
  assert(falsePositiveAlert.resolutionReason === "FALSE_POSITIVE", "Supports FALSE_POSITIVE resolution reason");

  // -------------------------------------------------------------
  // TEST 7: Append-Only, Tamper-Evident Hash Chain Verification
  // -------------------------------------------------------------
  console.log("\n▶ TEST 7: Cryptographic Tamper-Evident Hash Chain Verification...");
  const tenantAuditRecords = memoryStore.getAuditRecords(orgId);
  assert(tenantAuditRecords.length >= 6, `Audit history contains ${tenantAuditRecords.length} sequential records`);

  const chainVerification = verifyAuditChain(tenantAuditRecords);
  if (!chainVerification.isValid) {
    console.log("  [DEBUG verification reason]:", chainVerification.reason);
  }
  assert(chainVerification.isValid === true, "Cryptographic hash chain is valid and verified intact");
  assert(chainVerification.verifiedCount === tenantAuditRecords.length, `All ${chainVerification.verifiedCount} records verified`);

  // -------------------------------------------------------------
  // TEST 8: Tamper Detection (Malicious modification simulation)
  // -------------------------------------------------------------
  console.log("\n▶ TEST 8: Malicious Tampering Detection Simulation...");
  const tamperedCopy = JSON.parse(JSON.stringify(tenantAuditRecords));
  // Sort ascending to target specific sequence record
  tamperedCopy.sort(
    (a: any, b: any) => new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime()
  );
  // Simulate an attacker or rogue DBA modifying an audit record's action
  tamperedCopy[2].action = "MODIFIED_ACTION_ATTEMPT";

  const tamperedVerification = verifyAuditChain(tamperedCopy);
  assert(tamperedVerification.isValid === false, "Hash chain verification successfully detects tampered record");
  assert(tamperedVerification.compromisedRecordId === tamperedCopy[2].id, `Correctly identifies compromised record ID (${tamperedVerification.compromisedRecordId})`);

  // -------------------------------------------------------------
  // TEST 9: Comprehensive Audit Category Coverage
  // -------------------------------------------------------------
  console.log("\n▶ TEST 9: Audit Category Coverage (Roles, Credentials, Exports, Rules)...");

  // 1. Role Change
  const roleAudit = await recordAuditEvent({
    organisationId: orgId,
    userId: "usr_admin_morgan",
    userName: "Morgan Vance",
    action: "USER_ROLE_CHANGED",
    targetType: "USER",
    targetId: "usr_analyst_alex",
    details: { previousRole: "ANALYST", newRole: "ADMIN" },
  });
  assert(roleAudit.action === "USER_ROLE_CHANGED", "Audit record created for role change");

  // 2. Credential Rotation
  const credAudit = await recordAuditEvent({
    organisationId: orgId,
    userId: "usr_admin_morgan",
    userName: "Morgan Vance",
    action: "CREDENTIAL_ROTATED",
    targetType: "EVENT_SOURCE",
    targetId: "src_acme_auth",
    details: { keyPrefix: "snt_ingest_auth_4f2a..." },
  });
  assert(credAudit.action === "CREDENTIAL_ROTATED", "Audit record created for credential change");

  // 3. Export
  const exportAudit = await recordAuditEvent({
    organisationId: orgId,
    userId: analystId,
    userName: analystName,
    action: "AUDIT_LOGS_EXPORTED",
    targetType: "EXPORT",
    targetId: "exp_csv_001",
    details: { format: "csv", exportedRecordsCount: 25 },
  });
  assert(exportAudit.action === "AUDIT_LOGS_EXPORTED", "Audit record created for data export");

  // 4. Detection Rule
  const ruleAudit = await recordAuditEvent({
    organisationId: orgId,
    userId: "usr_admin_morgan",
    userName: "Morgan Vance",
    action: "DETECTION_RULE_UPDATED",
    targetType: "DETECTION_RULE",
    targetId: "RULE_FAILED_LOGINS_THRESHOLD_5_IN_5MIN",
    details: { threshold: 5, windowMinutes: 5, action: "ACTIVE" },
  });
  assert(ruleAudit.action === "DETECTION_RULE_UPDATED", "Audit record created for detection rule change");

  // Verify chain remains 100% valid with all new events
  const fullAuditList = memoryStore.getAuditRecords(orgId);
  const fullChainVerification = verifyAuditChain(fullAuditList);
  assert(fullChainVerification.isValid === true, "Full audit chain remains cryptographically intact after all category additions");

  // -------------------------------------------------------------
  // TEST 10: OWASP Secret Exclusion in Audit Details
  // -------------------------------------------------------------
  console.log("\n▶ TEST 10: OWASP Secret Exclusion from Audit Logs...");
  const secretPollutedAudit = await recordAuditEvent({
    organisationId: orgId,
    userId: analystId,
    action: "ALERT_STATUS_CHANGED",
    targetType: "ALERT",
    targetId: alertId,
    details: {
      userPassword: "PlaintextPassword123!",
      bearerToken: "snt_ingest_secret_key_9999",
      safeSummary: "Containment deployed",
    },
  });

  const details = secretPollutedAudit.details as Record<string, string>;
  assert(details.userPassword === "[REDACTED_SECRET]", "Passwords are automatically redacted to '[REDACTED_SECRET]'");
  assert(details.bearerToken === "[REDACTED_SECRET]", "Tokens are automatically redacted to '[REDACTED_SECRET]'");
  assert(details.safeSummary === "Containment deployed", "Non-sensitive operational details remain unredacted");

  // -------------------------------------------------------------
  // SUMMARY
  // -------------------------------------------------------------
  console.log("\n===========================================================================");
  console.log(`🏁 STAGE 6 VERIFICATION: ${passed} PASSED, ${failed} FAILED`);
  console.log("===========================================================================\n");

  if (failed > 0) process.exit(1);
}

run().catch((e) => {
  console.error("Test error:", e);
  process.exit(1);
});
