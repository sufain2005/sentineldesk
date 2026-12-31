import { NextRequest } from "next/server";
import { prisma, isDatabaseConnected, runWithTenant } from "../src/lib/prisma";
import { hashIngestionKey } from "../src/lib/ingestion/credentials";
import { memoryStore } from "../src/lib/detection/memory-store";
import { inMemoryStateStore } from "../src/lib/storage/state-store";
import {
  validateEnvironment,
  constantTimeEqualStrings,
  verifyCronSecretHeader,
  safePublicError,
} from "../src/lib/env";
import { evaluateSourceLiveness } from "../src/lib/health/monitoring";
import { generateTotpCode } from "../src/lib/auth/mfa";
import { normalizeToCommonEvent } from "../src/lib/ingestion/common-event";
import { SentinelClient } from "../sdk/sentinel-client/src/index";
import {
  enrichIpWithCache,
  resetEnrichmentCacheForTesting,
  EnrichmentProvider,
} from "../src/lib/enrichment/provider";
import { getTopSuspiciousIps, resetIpListsForTesting } from "../src/lib/ip/intelligence";
import { GET as maintenanceGet } from "../src/app/api/cron/maintenance/route";
import { POST as batchPost } from "../src/app/api/events/batch/route";
import {
  POST as bootstrapPost,
  GET as bootstrapGet,
} from "../src/app/api/auth/bootstrap/route";
import { resetBootstrapForTesting } from "../src/lib/auth/bootstrap";
import { POST as loginPost } from "../src/app/api/auth/login/route";
import nextConfig from "../next.config.mjs";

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

async function run() {
  console.log("===============================================================================");
  console.log("SENTINEL DESK — PHASE A PRODUCTION FOUNDATION TEST SUITE");
  console.log("===============================================================================\n");

  memoryStore.resetForTesting();
  inMemoryStateStore.resetForTesting();
  resetEnrichmentCacheForTesting();
  resetIpListsForTesting();
  resetBootstrapForTesting();

  // Ensure local env vars for testing
  process.env.AUTH_SECRET = "test-auth-secret-at-least-32-bytes-long-1234";
  process.env.CRON_SECRET = "test-cron-secret-min-16-chars";
  process.env.FIRST_ADMIN_BOOTSTRAP_TOKEN = "test-bootstrap-token-16-chars";

  // 1. A4 Environment Validation
  console.log("--- 1. ENVIRONMENT VALIDATION (A4) ---");
  const badProdEnv = validateEnvironment({
    NODE_ENV: "production",
    SENTINEL_STORAGE_BACKEND: "memory",
  } as unknown as NodeJS.ProcessEnv);
  check("Production env check rejects missing DATABASE_URL/AUTH_SECRET/CRON_SECRET/postgres", !badProdEnv.valid && badProdEnv.errors.length >= 4);

  const validProdEnv = validateEnvironment({
    NODE_ENV: "production",
    DATABASE_URL: "postgresql://user:pass@localhost:5432/db",
    AUTH_SECRET: "a-very-strong-production-secret-32-bytes!!",
    CRON_SECRET: "strong-cron-secret-16+",
    SENTINEL_STORAGE_BACKEND: "postgres",
  } as unknown as NodeJS.ProcessEnv);
  check("Production env check passes when all required vars set", validProdEnv.valid);

  // 2. A3 Security Headers & Constant-Time & Generic Errors
  console.log("\n--- 2. SECURITY HEADERS, TIMING CHECK & ERROR MASKING (A3) ---");
  const headerRoutes = await nextConfig.headers();
  const hdrs = (headerRoutes[0]?.headers || []) as Array<{ key: string; value: string }>;
  const hasCsp = hdrs.some((h) => h.key === "Content-Security-Policy" && h.value.includes("frame-ancestors 'none'"));
  const hasNosniff = hdrs.some((h) => h.key === "X-Content-Type-Options" && h.value === "nosniff");
  const hasReferrer = hdrs.some((h) => h.key === "Referrer-Policy");
  const hasPerms = hdrs.some((h) => h.key === "Permissions-Policy");
  check("next.config.mjs defines CSP (frame-ancestors), nosniff, Referrer-Policy, Permissions-Policy", hasCsp && hasNosniff && hasReferrer && hasPerms);
  check("constantTimeEqualStrings returns true for identical and false for differing", constantTimeEqualStrings("abc123", "abc123") && !constantTimeEqualStrings("abc123", "abc124"));

  const origNodeEnv = process.env.NODE_ENV;
  (process.env as Record<string, string>).NODE_ENV = "production";
  const maskedErr = safePublicError(new Error("Prisma column foo leaked"), "Generic failure");
  check("safePublicError hides internal details in production", maskedErr === "Generic failure");

  // Demo login disabled in production
  const prodLoginRes = await loginPost(
    new NextRequest("http://localhost/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-sentinel-csrf": "1" },
      body: JSON.stringify({
        email: "alex.chen@sentineldesk.internal",
        password: "SentinelAnalyst2026!",
      }),
    })
  );
  const prodLoginData = await prodLoginRes.json();
  check(
    "Demo account fallback refuses login in NODE_ENV=production",
    prodLoginRes.status >= 400 &&
      !prodLoginData.session &&
      (prodLoginData.error === "INVALID_CREDENTIALS" || prodLoginData.error === "Internal Server Error")
  );
  (process.env as Record<string, string>).NODE_ENV = origNodeEnv || "test";

  // 3. A3 First-Admin Bootstrap with Forced MFA Enrollment
  console.log("\n--- 3. FIRST-ADMIN BOOTSTRAP & FORCED MFA (A3) ---");
  const bootStatusBefore = await (await bootstrapGet()).json();
  const dbActive = await isDatabaseConnected();

  if (dbActive && bootStatusBefore.adminExists) {
    // Seeded DB already has an Admin: verify bootstrap endpoint strictly locks out new admin creation
    check("Bootstrap reports needsBootstrap=false when Admin already exists in Postgres", bootStatusBefore.needsBootstrap === false);
    const conflictRes = await bootstrapPost(
      new NextRequest("http://localhost/api/auth/bootstrap", {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-sentinel-csrf": "1" },
        body: JSON.stringify({
          action: "start",
          bootstrapToken: "test-bootstrap-token-16-chars",
          email: "founder@rameezkitchen.com",
          name: "Founder",
          organisationName: "Rameez Kitchen",
          password: "StrongPassword123!",
        }),
      })
    );
    check("Bootstrap blocks second Admin with 409 Conflict in seeded DB", conflictRes.status === 409);

    // Also verify demo ingest source exists in DB for batch test below
    await runWithTenant("org_acme_corp", async () => {
      await prisma.eventSource.upsert({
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
    });
  } else {
    check("Bootstrap reports needsBootstrap=true before first admin exists", bootStatusBefore.needsBootstrap === true);

    const badBootRes = await bootstrapPost(
      new NextRequest("http://localhost/api/auth/bootstrap", {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-sentinel-csrf": "1" },
        body: JSON.stringify({
          action: "start",
          bootstrapToken: "wrong-token",
          email: "founder@acme.com",
          name: "Founder",
          organisationName: "Acme",
          password: "StrongPassword123!",
        }),
      })
    );
    check("Bootstrap rejects invalid token with 401", badBootRes.status === 401);

    const startBootRes = await bootstrapPost(
      new NextRequest("http://localhost/api/auth/bootstrap", {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-sentinel-csrf": "1" },
        body: JSON.stringify({
          action: "start",
          bootstrapToken: "test-bootstrap-token-16-chars",
          email: "founder@rameezkitchen.com",
          name: "Rameez Founder",
          organisationName: "Rameez Kitchen",
          password: "StrongPassword123!",
        }),
      })
    );
    const startBootData = await startBootRes.json();
    check("Bootstrap step 1 issues forced MFA enrollment challenge", startBootRes.status === 200 && Boolean(startBootData.enrollmentToken) && Boolean(startBootData.mfaSecret));

    const badMfaBootRes = await bootstrapPost(
      new NextRequest("http://localhost/api/auth/bootstrap", {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-sentinel-csrf": "1" },
        body: JSON.stringify({
          action: "confirm_mfa",
          enrollmentToken: startBootData.enrollmentToken,
          code: "000000",
        }),
      })
    );
    check("Bootstrap refuses activation until valid TOTP proves MFA enrollment", badMfaBootRes.status === 401);

    const validOtp = generateTotpCode(startBootData.mfaSecret);
    const confirmBootRes = await bootstrapPost(
      new NextRequest("http://localhost/api/auth/bootstrap", {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-sentinel-csrf": "1" },
        body: JSON.stringify({
          action: "confirm_mfa",
          enrollmentToken: startBootData.enrollmentToken,
          code: validOtp,
        }),
      })
    );
    const confirmBootData = await confirmBootRes.json();
    check("Bootstrap confirms MFA and issues ADMIN session", confirmBootRes.status === 200 && confirmBootData.session?.role === "ADMIN" && confirmBootData.session?.isMfaVerified === true);

    const secondBootRes = await bootstrapPost(
      new NextRequest("http://localhost/api/auth/bootstrap", {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-sentinel-csrf": "1" },
        body: JSON.stringify({ action: "start", bootstrapToken: "test-bootstrap-token-16-chars" }),
      })
    );
    check("Second bootstrap attempt blocked with 409 Conflict", secondBootRes.status === 409);
  }

  // 4. A2 Lazy Heartbeat & Cron Maintenance Auth
  console.log("\n--- 4. LAZY LIVENESS & CRON MAINTENANCE (A2) ---");
  const now = new Date();
  const silentEval = evaluateSourceLiveness(
    {
      id: "src_1",
      name: "rameez-web",
      type: "WEB",
      status: "ACTIVE",
      lastHeartbeat: new Date(now.getTime() - 20 * 60 * 1000),
    },
    now
  );
  const activeEval = evaluateSourceLiveness(
    {
      id: "src_2",
      name: "rameez-api",
      type: "API",
      status: "ACTIVE",
      lastHeartbeat: new Date(now.getTime() - 2 * 60 * 1000),
    },
    now
  );
  check("Lazy liveness flags >15m silence as SILENT_WARNING and <=15m as ACTIVE", silentEval.isSilent && !activeEval.isSilent);

  const unauthCron = await maintenanceGet(new NextRequest("http://localhost/api/cron/maintenance"));
  check("Cron maintenance rejects missing CRON_SECRET with 401", unauthCron.status === 401);
  check("verifyCronSecretHeader verifies valid Bearer secret", verifyCronSecretHeader("Bearer test-cron-secret-min-16-chars"));
  const authCron = await maintenanceGet(
    new NextRequest("http://localhost/api/cron/maintenance", {
      headers: { authorization: "Bearer test-cron-secret-min-16-chars" },
    })
  );
  check("Cron maintenance succeeds with valid CRON_SECRET", authCron.status === 200);

  // 5. A5 Common Event Normalizer, Batch API & SDK Batching
  console.log("\n--- 5. COMMON EVENT NORMALIZER, BATCH API & SDK (A5) ---");
  const normSdk = normalizeToCommonEvent({
    type: "auth.login.failed",
    outcome: "BLOCKED",
    ip: "198.51.100.44",
    userId: "customer@rameezkitchen.com",
    path: "/login",
    method: "POST",
    statusCode: 401,
    userAgent: "Mozilla/5.0",
  });
  check(
    "Normalizer converts SDK format into Common Event Schema v1 with hashed user.id",
    normSdk.isValid &&
      normSdk.common?.schemaVersion === "1.0" &&
      normSdk.common?.user.id.startsWith("usr_") &&
      normSdk.common?.http?.path === "/login"
  );

  const batchRes = await batchPost(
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
            event: { id: `b_ok_${Date.now()}`, type: "http.scan.probe" },
            outcome: "BLOCKED",
            source: { ip: "198.51.100.50" },
            user: { id: "anonymous" },
            http: { method: "GET", path: "/.env", status: 404 },
          },
          {
            // Missing eventType -> per-event rejection while first event is accepted
            eventId: "bad_evt",
            sourceIp: "198.51.100.50",
          },
        ],
      }),
    })
  );
  const batchJson = await batchRes.json();
  check("POST /api/events/batch returns partial accept/reject counts", batchRes.status === 201 && batchJson.acceptedCount === 1 && batchJson.rejectedCount === 1);

  const tooManyEvents = Array.from({ length: 101 }, (_, i) => ({
    eventId: `too_many_${i}`,
    eventType: "auth.login.success",
    account: "a",
    sourceIp: "198.51.100.50",
  }));
  const overMaxRes = await batchPost(
    new NextRequest("http://localhost/api/events/batch", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        authorization: "Bearer snt_ingest_auth_acme_demo_secret_token_2026",
      },
      body: JSON.stringify({ events: tooManyEvents }),
    })
  );
  check("POST /api/events/batch enforces max 100 events cap", overMaxRes.status === 400);

  const sdk = new SentinelClient({
    sentinelUrl: "http://127.0.0.1:59999",
    apiKey: "snt_ingest_test_key",
    timeoutMs: 200,
    maxRetries: 0,
  });
  const sdkBatchRes = await sdk.sendBatch([
    { type: "http.error.response", outcome: "ALLOWED", ip: "203.0.113.5", statusCode: 500 },
  ]);
  check("SDK sendBatch fails open when server is unreachable", sdkBatchRes.ok === false);

  // 6. A6 IP Enrichment & Private IP Leak Prevention
  console.log("\n--- 6. IP ENRICHMENT & PRIVATE IP GUARD (A6) ---");
  let externalCalledWithIp: string | null = null;
  const spyProvider: EnrichmentProvider = {
    name: "spy-provider",
    async lookupIp(ip) {
      externalCalledWithIp = ip;
      return {
        ipAddress: ip,
        country: "SG",
        asn: "AS64555",
        asOrg: "Test ISP",
        reputationScore: 77,
        provider: "spy-provider",
        fetchedAt: new Date().toISOString(),
      };
    },
  };

  await enrichIpWithCache("org_acme_corp", "127.0.0.1", spyProvider);
  await enrichIpWithCache("org_acme_corp", "10.0.0.8", spyProvider);
  check("Enrichment NEVER calls external provider for private/loopback IPs", externalCalledWithIp === null);

  const firstLookup = await enrichIpWithCache("org_acme_corp", "203.0.113.99", spyProvider);
  externalCalledWithIp = null;
  const secondLookup = await enrichIpWithCache("org_acme_corp", "203.0.113.99", spyProvider);
  check("Enrichment caches public IP with TTL (second lookup hits cache)", firstLookup?.country === "SG" && secondLookup?.asn === "AS64555" && externalCalledWithIp === null);

  const suspiciousIps = await getTopSuspiciousIps("org_acme_corp");
  check("IP intelligence attaches country and ASN enrichment fields", suspiciousIps.some((x) => Boolean(x.geoCountry) && Boolean(x.asn)));

  console.log("\n===============================================================================");
  console.log(`PHASE A VERIFICATION RESULTS: ${passed} PASSED, ${failed} FAILED`);
  console.log("===============================================================================");
  await prisma.$disconnect().catch(() => {});
  if (failed > 0) process.exit(1);
}

run().catch(async (err) => {
  console.error("Phase A test suite failed:", err);
  await prisma.$disconnect().catch(() => {});
  process.exit(1);
});
