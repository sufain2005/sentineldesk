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

async function postFirewallDecide(payload: Record<string, unknown>) {
  const res = await fetch(`${BASE_URL}/api/firewall/decide`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${INGEST_KEY}`,
    },
    body: JSON.stringify(payload),
  });
  return { status: res.status, data: await res.json().catch(() => ({})) };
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

  // 6. Week 2 Correlation Scenarios: Recon-then-Exploit & Account Takeover Chain
  console.log("6. Sending Correlation scenario: Recon -> Injection (198.51.100.120)...");
  await postEvent({
    eventType: "http.scan.probe",
    account: "anonymous",
    sourceIp: "198.51.100.120",
    severity: "MEDIUM",
    action: "BLOCKED",
    metadata: { path: "/.env", method: "GET", statusCode: 404 },
  });
  await new Promise((r) => setTimeout(r, 25));
  await postEvent({
    eventType: "http.error.response",
    account: "anonymous",
    sourceIp: "198.51.100.120",
    severity: "HIGH",
    action: "ALLOWED",
    metadata: { path: "/orders?id=1 UNION SELECT passwordHash FROM users", method: "GET", statusCode: 400 },
  });

  console.log("7. Sending Correlation scenario: Account Takeover Chain (sim.ato@acme.test)...");
  await postEvent({
    eventType: "auth.login.failed",
    account: "sim.ato@acme.test",
    sourceIp: "198.51.100.121",
    severity: "MEDIUM",
    action: "BLOCKED",
  });
  await new Promise((r) => setTimeout(r, 25));
  await postEvent({
    eventType: "auth.login.success",
    account: "sim.ato@acme.test",
    sourceIp: "198.51.100.121",
    severity: "INFO",
    action: "ALLOWED",
  });
  await new Promise((r) => setTimeout(r, 25));
  await postEvent({
    eventType: "auth.mfa.changed",
    account: "sim.ato@acme.test",
    sourceIp: "198.51.100.121",
    severity: "HIGH",
    action: "ALLOWED",
  });
  await new Promise((r) => setTimeout(r, 25));
  await postEvent({
    eventType: "data.export",
    account: "sim.ato@acme.test",
    sourceIp: "198.51.100.121",
    severity: "HIGH",
    action: "ALLOWED",
  });

  console.log("8. Running Adaptive Firewall Lab scenarios (/api/firewall/decide, localhost-only)...");
  let legBlockedCount = 0;
  for (const path of ["/", "/menu", "/orders", "/about"]) {
    const res = await postFirewallDecide({
      ip: "203.0.113.10",
      ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36",
      path,
      method: "GET",
      account: "normal.visitor@acme.test",
      headers: {
        accept: "text/html,application/xhtml+xml",
        "accept-language": "en-US,en;q=0.9",
      },
      outcomeHint: "SUCCESS",
    });
    const act = String(res.data?.action || "allow");
    if (res.status >= 400 || act !== "allow") legBlockedCount++;
  }
  console.log(`   - Legitimate user (203.0.113.10): 4 requests sent, blocked/challenged=${legBlockedCount}`);

  // 8b. Firewall Scanner / Recon scenario (198.51.100.88)
  for (const scanPath of ["/.env", "/.git/config", "/wp-admin", "/phpmyadmin"]) {
    await postFirewallDecide({
      ip: "198.51.100.88",
      ua: "sqlmap/1.7",
      path: scanPath,
      method: "GET",
      headers: {},
    });
  }

  // 8c. Firewall Credential Stuffing scenario (198.51.100.77)
  for (let i = 0; i < 6; i++) {
    await postFirewallDecide({
      ip: "198.51.100.77",
      ua: "python-requests/2.31.0",
      path: "/api/auth/login",
      method: "POST",
      account: `fw.stuff${i}@acme.test`,
      outcomeHint: "FAILED",
      headers: {},
    });
  }

  // 8d. Firewall Bot-Flood scenario (198.51.100.130) - 42 rapid hits cross rate (>=30) & flood (>40)
  let floodActions = 0;
  for (let i = 0; i < 42; i++) {
    const res = await postFirewallDecide({
      ip: "198.51.100.130",
      ua: "",
      path: `/api/orders?page=${i}`,
      method: "GET",
      headers: {},
    });
    if (res.status === 429 || res.status === 403 || res.data?.action !== "allow") {
      floodActions++;
    }
  }
  console.log(`   - Bot-flood burst (198.51.100.130): 42 requests sent, non-allow/429 responses=${floodActions}`);

  console.log("\nExpected Alerts on http://localhost:3000/alerts & Decisions on /firewall:");
  console.log("  - [CRITICAL / T1110.001] Brute Force Authentication Burst (sim.bruteforce@acme.test)");
  console.log("  - [HIGH / T1110.003/T1110.004] Credential Stuffing / Password Spraying (198.51.100.77)");
  console.log("  - [HIGH / T1595] Sensitive Path Reconnaissance Detected (198.51.100.88)");
  console.log("  - [HIGH / T1190] Injection Probing Signal (SQLi) (198.51.100.99)");
  console.log("  - [HIGH / T1595 -> T1190] Recon-then-Exploit Chain (198.51.100.120)");
  console.log("  - [CRITICAL / T1078] Account Takeover Chain (sim.ato@acme.test)");
  console.log("  - [FIREWALL] Scanner (198.51.100.88), Credential Stuffing (198.51.100.77), Bot-Flood (198.51.100.130) escalated");
  console.log("  - [BASELINE] Legitimate IP 203.0.113.10 must have 0 alerts & 0 blocks/challenges.");
  console.log("\nNext: run `npm run simulate:verify` to check detected / missed / false-positive counts.");
}

main().catch((err) => {
  console.error("Simulation failed:", err.message || err);
  process.exit(1);
});
