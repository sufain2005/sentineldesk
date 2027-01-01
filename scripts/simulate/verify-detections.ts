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

  const fwRes = await fetch(`${BASE_URL}/api/firewall/history?hours=24&limit=200`, {
    headers: { cookie },
  });
  const fwData = await fwRes.json().catch(() => ({}));
  const fwDecisions: Array<{
    ipAddress: string;
    scoreAfter: number;
    action: string;
    reasonCodes: Array<{ code: string }>;
  }> = fwData.decisions || [];
  const fwOffenders: Array<{
    ipAddress: string;
    score: number;
    lastAction: string;
  }> = fwData.offenders || [];

  const attackChecks = [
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
      name: "Firewall: Scanner Scenario Scored & Flagged (198.51.100.88)",
      pass:
        fwDecisions.some(
          (d) =>
            d.ipAddress === "198.51.100.88" &&
            d.scoreAfter >= 20 &&
            d.reasonCodes.some((r) => r.code.includes("SCANNER"))
        ) || fwOffenders.some((o) => o.ipAddress === "198.51.100.88" && o.score >= 20),
    },
    {
      name: "Firewall: Credential Stuffing Scored & Escalated (198.51.100.77)",
      pass:
        fwDecisions.some(
          (d) => d.ipAddress === "198.51.100.77" && d.scoreAfter >= 20
        ) || fwOffenders.some((o) => o.ipAddress === "198.51.100.77" && o.score >= 20),
    },
    {
      name: "Firewall: Bot-Flood Burst Scored & Escalated (198.51.100.130)",
      pass:
        fwDecisions.some(
          (d) =>
            d.ipAddress === "198.51.100.130" &&
            (d.scoreAfter >= 20 || d.action !== "ALLOW")
        ) || fwOffenders.some((o) => o.ipAddress === "198.51.100.130" && o.score >= 20),
    },
  ];

  const baselineChecks = [
    {
      name: "Zero False Positives: Normal Baseline Alerts (203.0.113.10)",
      pass: !alerts.some((a) => a.description.includes("203.0.113.10")),
    },
    {
      name: "Zero False Positives: Legitimate User NEVER Blocked/Challenged by Firewall (203.0.113.10)",
      pass: !fwDecisions.some(
        (d) =>
          d.ipAddress === "203.0.113.10" &&
          ["CHALLENGE", "TARPIT", "RATE_LIMIT", "BLOCK_TEMP", "BLOCK_PERM_RECOMMENDED"].includes(
            d.action
          )
      ),
    },
  ];

  console.log("=================================================================");
  console.log("SENTINEL DESK — SIMULATION DETECTION & FIREWALL SUMMARY");
  console.log("=================================================================");
  let detected = 0;
  let missed = 0;
  for (const c of attackChecks) {
    console.log(`  ${c.pass ? "PASS [DETECTED]" : "FAIL [MISSED]  "} : ${c.name}`);
    if (c.pass) detected++;
    else missed++;
  }
  let falsePositives = 0;
  for (const b of baselineChecks) {
    console.log(`  ${b.pass ? "PASS [0 FP]    " : "FAIL [FALSE+ ] "} : ${b.name}`);
    if (!b.pass) falsePositives++;
  }
  console.log(
    `\nSummary: Detected=${detected}/${attackChecks.length} | Missed=${missed} | False Positives=${falsePositives}`
  );
  if (missed > 0 || falsePositives > 0) process.exit(1);
}

main().catch((err) => {
  console.error("Verification error:", err.message || err);
  process.exit(1);
});
