import { NextRequest } from "next/server";
import { POST } from "../src/app/api/events/route";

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
  console.log("🚀 Testing POST /api/events Endpoint Directly...\n");

  const validToken = "Bearer snt_ingest_auth_acme_demo_secret_token_2026";

  // 1. Missing Bearer Token
  const reqNoAuth = new NextRequest("http://localhost:3000/api/events", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({}),
  });
  const resNoAuth = await POST(reqNoAuth);
  const dataNoAuth = await resNoAuth.json();
  assert(resNoAuth.status === 401, "Missing Authorization header returns 401 Unauthorized");
  assert(dataNoAuth.error === "MISSING_BEARER_TOKEN", "Error code is MISSING_BEARER_TOKEN");

  // 2. Invalid Token
  const reqBadAuth = new NextRequest("http://localhost:3000/api/events", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: "Bearer snt_ingest_invalid_key_12345",
    },
    body: JSON.stringify({}),
  });
  const resBadAuth = await POST(reqBadAuth);
  assert(resBadAuth.status === 401, "Invalid Bearer token returns 401 Unauthorized");

  // 3. Schema validation failure (missing required fields)
  const reqBadSchema = new NextRequest("http://localhost:3000/api/events", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: validToken,
    },
    body: JSON.stringify({ eventType: "auth.login.failed" }),
  });
  const resBadSchema = await POST(reqBadSchema);
  assert(resBadSchema.status === 400, "Missing required schema fields returns 400 Bad Request");

  // 4. Valid Ingestion (returns 201 INGESTED)
  const eventId = `test-evt-stage4-${Date.now()}`;
  const reqValid = new NextRequest("http://localhost:3000/api/events", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: validToken,
    },
    body: JSON.stringify({
      eventId,
      eventType: "auth.login.success",
      account: "eng.dev@acme.corp",
      sourceIp: "192.0.2.1",
      severity: "INFO",
      action: "ALLOWED",
      metadata: {
        rawPassword: "secretPassword!",
      },
    }),
  });
  const resValid = await POST(reqValid);
  const dataValid = await resValid.json();
  assert(resValid.status === 201, "Valid payload returns 201 Created");
  assert(dataValid.status === "INGESTED", "Response status is INGESTED");
  assert(dataValid.organisationId === "org_acme_corp", "Organisation ID is derived correctly");
  assert(Boolean(dataValid.occurredAt), "Contains occurredAt timestamp");
  assert(Boolean(dataValid.receivedAt), "Contains server-generated receivedAt timestamp");

  // 5. Duplicate Ingestion Prevention (Same eventId from same source)
  const reqDup = new NextRequest("http://localhost:3000/api/events", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: validToken,
    },
    body: JSON.stringify({
      eventId, // IDENTICAL ID
      eventType: "auth.login.success",
      account: "eng.dev@acme.corp",
      sourceIp: "192.0.2.1",
      severity: "INFO",
      action: "ALLOWED",
    }),
  });
  const resDup = await POST(reqDup);
  const dataDup = await resDup.json();
  assert(resDup.status === 200, "Duplicate event returns 200 OK (idempotent)");
  assert(dataDup.status === "DUPLICATE_IGNORED", "Response status is DUPLICATE_IGNORED");
  assert(dataDup.duplicate === true, "Response flag duplicate is true");

  console.log("\n============================================================");
  console.log(`🏁 API ROUTE VERIFICATION: ${passed} PASSED, ${failed} FAILED`);
  console.log("============================================================\n");
}

run().catch((e) => {
  console.error(e);
  process.exit(1);
});
