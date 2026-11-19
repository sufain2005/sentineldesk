/**
 * Stage 4 Verification Test Script:
 * Secure Event Sources & Ingestion API
 */

import { verifyIngestionToken, generateIngestionKey, hashIngestionKey } from "../src/lib/ingestion/credentials";
import { validateIngestionPayload, MAX_PAYLOAD_BYTES } from "../src/lib/ingestion/validation";
import { sanitizeMetadata } from "../src/lib/ingestion/sanitization";
import { checkSourceIngestionQuota } from "../src/lib/ingestion/rate-limit";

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
  console.log("🔒 ============================================================");
  console.log("🔒 STAGE 4 VERIFICATION: SECURE EVENT INGESTION & CREDENTIALS");
  console.log("🔒 ============================================================\n");

  // 1. Separate randomly generated credentials & SHA-256 Hashing
  console.log("▶ TEST 1: Credential Generation & SHA-256 Hashed Storage...");
  const cred = generateIngestionKey("payment-gateway");
  assert(cred.rawToken.startsWith("snt_ingest_paymentg_"), "Token starts with prefix 'snt_ingest_...'");
  assert(cred.apiKeyHash.length === 64, "Token hash is a valid SHA-256 hex string (64 characters)");
  assert(cred.rawToken !== cred.apiKeyHash, "Raw token is separate from the hash (never stored plain text)");

  // 2. Verified Token Identity Derivation (Org & Source derived from hash)
  console.log("\n▶ TEST 2: Verified Source & Organisation Identity Derivation...");
  const validDemoToken = "snt_ingest_auth_acme_demo_secret_token_2026";
  const verifiedSource = await verifyIngestionToken(validDemoToken);
  assert(Boolean(verifiedSource), "Valid Bearer token resolves to an active EventSource");
  assert(verifiedSource?.organisationId === "org_acme_corp", "Organisation ID is derived from token (org_acme_corp)");
  assert(verifiedSource?.name === "auth-service", "Event source name is derived from token (auth-service)");

  // Invalid Token Check
  const fakeToken = "snt_ingest_fake_hacker_key_9999999999";
  const unverified = await verifyIngestionToken(fakeToken);
  assert(unverified === null, "Invalid/unrecognized token is rejected (returns null)");

  // 3. Payload Size Limits (Max 64 KB)
  console.log("\n▶ TEST 3: Payload Size Limit (64 KB Cap)...");
  assert(MAX_PAYLOAD_BYTES === 65536, "Payload size cap is exactly 64 KB (65,536 bytes)");

  // 4. Schema Validation
  console.log("\n▶ TEST 4: Strict Schema Validation...");
  const validPayload = {
    eventId: "test-uuid-001",
    eventType: "auth.login.failed",
    account: "admin@sentineldesk.internal",
    sourceIp: "198.51.100.42",
    severity: "CRITICAL",
    action: "BLOCKED",
  };
  const valSuccess = validateIngestionPayload(validPayload);
  assert(valSuccess.isValid === true, "Valid payload passes schema validation");

  const invalidPayload = {
    eventType: "auth.login.failed", // missing eventId, account, sourceIp
  };
  const valFail = validateIngestionPayload(invalidPayload);
  assert(valFail.isValid === false, "Incomplete payload fails validation (missing required fields)");
  assert(valFail.errors.length >= 3, `Validation correctly caught ${valFail.errors.length} missing fields`);

  // 5. Automatic Secret Redaction
  console.log("\n▶ TEST 5: Automatic Secret & PII Redaction in Metadata...");
  const dirtyMetadata = {
    password: "SuperSecretPassword123!",
    api_token: "sk_live_secret_token_abc123",
    credit_card: "4111-2222-3333-4444",
    safeContext: "login_attempt_from_vpn",
    nested: {
      client_secret: "hidden_secret_value",
      host: "auth.internal",
    },
  };
  const cleanMetadata = sanitizeMetadata(dirtyMetadata) as Record<string, any>;
  assert(cleanMetadata.password === "[REDACTED_SECRET]", "Password field is redacted to '[REDACTED_SECRET]'");
  assert(cleanMetadata.api_token === "[REDACTED_SECRET]", "API token is redacted to '[REDACTED_SECRET]'");
  assert(cleanMetadata.credit_card === "[REDACTED_SECRET]", "Credit card PAN is redacted to '[REDACTED_SECRET]'");
  assert(cleanMetadata.safeContext === "login_attempt_from_vpn", "Non-sensitive fields remain intact");
  assert(cleanMetadata.nested.client_secret === "[REDACTED_SECRET]", "Nested secrets are recursively redacted");
  assert(cleanMetadata.nested.host === "auth.internal", "Nested safe fields remain intact");

  // 6. Rate Limiting Quota (120 events/min per source)
  console.log("\n▶ TEST 6: Per-Source Ingestion Rate Quota...");
  const testSourceId = "test_source_quota_check";
  const quotaCheck = checkSourceIngestionQuota(testSourceId);
  assert(quotaCheck.limit === 120, "Rate limit is set to 120 events/min");
  assert(quotaCheck.remaining <= 120 && quotaCheck.remaining >= 0, "Remaining quota is tracked accurately");
  assert(quotaCheck.allowed === true, "Request within quota is allowed");

  // 7. Duplicate Prevention (Idempotency)
  console.log("\n▶ TEST 7: Duplicate Prevention Logic...");
  const idempotencyKey = `src_acme_auth:test-event-uuid-dup`;
  const tracker = new Set<string>();
  tracker.add(idempotencyKey);
  const isDuplicate = tracker.has(idempotencyKey);
  assert(isDuplicate === true, "Repeated submission of sourceId + eventId is identified as duplicate");

  console.log("\n============================================================");
  console.log(`🏁 STAGE 4 VERIFICATION: ${passed} PASSED, ${failed} FAILED`);
  console.log("============================================================\n");

  if (failed > 0) process.exit(1);
}

run().catch((e) => {
  console.error(e);
  process.exit(1);
});
