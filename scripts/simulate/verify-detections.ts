import { assertLocalhostTarget } from "./localhost-guard";

const BASE_URL = assertLocalhostTarget(process.env.SENTINEL_URL || "http://localhost:3000");

async function main() {
  // Authenticate as Acme Analyst to query /api/alerts
  const loginRes = await fetch(`${BASE_URL}/api/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "x-sentinel-csrf": "1" },
    body: JSON.stringify({
      email: "alex.chen@sentineldesk.internal",
      password: process.env.DEMO_ANALYST_PASSWORD || "SentinelAnalyst2026!",
    }),
  });

  if (!loginRes.ok) {
    throw new Error(`Login failed (${loginRes.status}). Is Sentinel running on ${BASE_URL}?`);
  }

  const cookie = loginRes.headers.get("set-cookie")?.split(";")[0] || "";
  const alertsRes = await fetch(`${BASE_URL}/api/alerts`, {
    headers: { cookie },
  });
  const data = await alertsRes.json();
  const alerts: Array<{ detectionRule: string; account: string; description: string }> = data.alerts || [];

  const checks = [
    {
      name: "Brute Force (T1110.001)",
      pass: alerts.some(
        (a) =>
          a.detectionRule === "RULE_FAILED_LOGINS_THRESHOLD_5_IN_5MIN" &&
          a.account.includes("sim.bruteforce@acme.test")
      ),
    },
    {
      name: "Credential Stuffing (T1110.003/T1110.004)",
      pass: alerts.some(
        (a) =>
          a.detectionRule === "RULE_CREDENTIAL_STUFFING_DISTINCT_USERS" &&
          a.description.includes("198.51.100.77")
      ),
    },
    {
      name: "Scanner / Recon (T1595)",
      pass: alerts.some(
        (a) =>
          a.detectionRule === "RULE_SCANNER_RECON_PROBING" &&
          a.description.includes("198.51.100.88")
      ),
    },
    {
      name: "Injection Probing (T1190)",
      pass: alerts.some(
        (a) =>
          a.detectionRule === "RULE_INJECTION_PROBING_SIGNAL" &&
          a.description.includes("198.51.100.99")
      ),
    },
    {
      name: "Correlation: Recon-then-Exploit Chain (T1595 -> T1190)",
      pass: alerts.some(
        (a) =>
          a.detectionRule.startsWith("builtin_recon_exploit") &&
          a.description.includes("198.51.100.120")
      ),
    },
    {
      name: "Correlation: Account Takeover Chain (T1078)",
      pass: alerts.some(
        (a) =>
          a.detectionRule.startsWith("builtin_ato") &&
          a.account.includes("sim.ato@acme.test")
      ),
    },
    {
      name: "Zero False Positives on Normal Baseline (203.0.113.10)",
      pass: !alerts.some((a) => a.description.includes("203.0.113.10")),
    },
  ];

  console.log("=================================================================");
  console.log("SENTINEL DESK — SIMULATION DETECTION SUMMARY");
  console.log("=================================================================");
  let passed = 0;
  for (const c of checks) {
    console.log(`  ${c.pass ? "PASS [DETECTED/OK]" : "FAIL [MISSED/FP]  "} : ${c.name}`);
    if (c.pass) passed++;
  }
  console.log(`\nSummary: ${passed}/${checks.length} checks passed.`);
  if (passed < checks.length) process.exit(1);
}

main().catch((err) => {
  console.error("Verification error:", err.message || err);
  process.exit(1);
});
