import fs from "fs";
import path from "path";
import { prisma, runWithTenant } from "../src/lib/prisma";
import { runAllDetections } from "../src/lib/detections";
import { dispatchAlertNotification, retryNotificationDelivery, setMockTransportFailure } from "../src/lib/notifications/dispatcher";

function loadDotEnv() {
  for (const rawLine of fs.readFileSync(path.join(process.cwd(), ".env"), "utf8").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    const k = line.slice(0, eq).trim();
    const v = line.slice(eq + 1).trim().replace(/^"(.*)"$/, "$1").replace(/^'(.*)'$/, "$1");
    process.env[k] = v;
  }
}

async function main() {
  loadDotEnv();
  process.env.SENTINEL_STORAGE_BACKEND = "postgres";

  console.log("1. Testing NotificationDelivery dispatch + retry...");
  setMockTransportFailure(true);
  const existingAlert = await runWithTenant("org_acme_corp", () =>
    prisma.securityAlert.findFirst({ where: { organisationId: "org_acme_corp" } })
  );
  console.log("Alert:", existingAlert?.id);
  const d = await dispatchAlertNotification(
    {
      id: existingAlert!.id,
      title: "Debug",
      severity: "CRITICAL",
      detectionRule: "RULE_BURST",
      account: "debug@acme.test",
      source: "auth-service",
      matchedEventsCount: 5,
    },
    "org_acme_corp"
  );
  console.log("Dispatched id:", d?.id, "status:", d?.status);
  setMockTransportFailure(false);
  try {
    const r = await retryNotificationDelivery(d!.id, "org_acme_corp", "usr_analyst_alex");
    console.log("Retry OK:", r.status);
  } catch (e: any) {
    console.error("Retry ERR:", e.code, e.message);
  }

  console.log("2. Testing 1x runAllDetections timing...");
  const t0 = Date.now();
  await runAllDetections({
    id: `dbg_${t0}`,
    organisationId: "org_acme_corp",
    eventSourceId: "src_acme_auth",
    sourceName: "auth-service",
    eventType: "auth.login.failed",
    account: `dbg_${t0}@acme.test`,
    sourceIp: "198.51.100.244",
    severity: "MEDIUM",
    action: "BLOCKED",
    occurredAt: new Date(),
  });
  console.log("1x runAllDetections took ms:", Date.now() - t0);

  await prisma.$disconnect();
}

main().catch((e) => {
  console.error("Debug error:", e);
  process.exit(1);
});
