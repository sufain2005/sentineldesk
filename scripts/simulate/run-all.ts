import crypto from "crypto";
import { assertLocalhostTarget } from "./localhost-guard";

const BASE_URL = assertLocalhostTarget(process.env.SENTINEL_URL || "http://localhost:3000");
const INGEST_KEY = process.env.SENTINEL_KEY || "snt_ingest_auth_acme_demo_secret_token_2026";

async function postEvent(payload: Record<string, unknown>) {
  const res = await fetch(`${BASE_URL}/api/events`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${INGEST_KEY}`,
    },
    body: JSON.stringify({
      eventId: `sim_${Date.now()}_${crypto.randomBytes(4).toString("hex")}`,
      occurredAt: new Date().toISOString(),
      ...payload,
    }),
  });
  return res.json();
}

async function main() {
  console.log("=================================================================");
  console.log(`SENTINEL DESK — LOCAL SIMULATION LAB (${BASE_URL})`);
  console.log("=================================================================\n");

  // 1. Normal Traffic Baseline (Should trigger ZERO alerts)
  console.log("1. Sending normal traffic baseline (IP 203.0.113.10)...");
  for (let i = 0; i < 4; i++) {
    await postEvent({
      eventType: "auth.login.success",
      account: `normal.user${i}@acme.test`,
      sourceIp: "203.0.113.10",
      severity: "INFO",
      action: "ALLOWED",
      metadata: { path: "/dashboard", method: "GET", statusCode: 200 },
    });
  }

  // 2. Brute Force (5 failed logins for same user)
  console.log("2. Sending Brute Force burst (5 failed logins for sim.bruteforce@acme.test)...");
  for (let i = 0; i < 5; i++) {
    await postEvent({
      eventType: "auth.login.failed",
      account: "sim.bruteforce@acme.test",
      sourceIp: "198.51.100.66",
      severity: "HIGH",
      action: "BLOCKED",
    });
  }

  // 3. Credential Stuffing (10 distinct users from one IP)
  console.log("3. Sending Credential Stuffing spray (10 distinct users from 198.51.100.77)...");
  for (let i = 1; i <= 10; i++) {
    await postEvent({
      eventType: "auth.login.failed",
      account: `stuffed.user${i}@acme.test`,
      sourceIp: "198.51.100.77",
      severity: "MEDIUM",
      action: "BLOCKED",
    });
  }

  // 4. Scanner / Recon Paths
  console.log("4. Sending Scanner sensitive-path probes (/.env, /wp-admin from 198.51.100.88)...");
  await postEvent({
    eventType: "http.scan.probe",
    account: "anonymous",
    sourceIp: "198.51.100.88",
    severity: "MEDIUM",
    action: "BLOCKED",
    metadata: { path: "/.env", method: "GET", statusCode: 404 },
  });
  await postEvent({
    eventType: "http.scan.probe",
    account: "anonymous",
    sourceIp: "198.51.100.88",
    severity: "MEDIUM",
    action: "BLOCKED",
    metadata: { path: "/wp-admin", method: "GET", statusCode: 404 },
  });

  // 5. Injection Probing (SQLi + XSS signal)
  console.log("5. Sending Injection probing signals (SQLi/XSS from 198.51.100.99)...");
  await postEvent({
    eventType: "http.error.response",
    account: "anonymous",
    sourceIp: "198.51.100.99",
    severity: "HIGH",
    action: "ALLOWED",
    metadata: { path: "/products?id=1 UNION SELECT * FROM users", method: "GET", statusCode: 400 },
  });

  console.log("\nExpected Alerts on http://localhost:3000/alerts:");
  console.log("  - [CRITICAL / T1110.001] Brute Force Authentication Burst (sim.bruteforce@acme.test)");
  console.log("  - [HIGH / T1110.003/T1110.004] Credential Stuffing / Password Spraying (198.51.100.77)");
  console.log("  - [HIGH / T1595] Sensitive Path Reconnaissance Detected (198.51.100.88)");
  console.log("  - [HIGH / T1190] Injection Probing Signal (SQLi) (198.51.100.99)");
  console.log("  - [BASELINE] IP 203.0.113.10 should have 0 alerts.");
  console.log("\nNext: run `npm run simulate:verify` to check detected vs missed alerts.");
}

main().catch((err) => {
  console.error("Simulation failed:", err.message || err);
  process.exit(1);
});
