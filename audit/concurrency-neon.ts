import fs from "fs";
import path from "path";
import crypto from "crypto";
import { NextRequest } from "next/server";
import { prisma, runWithTenant } from "../src/lib/prisma";
import { POST as ingestPost } from "../src/app/api/events/route";
import { hashIngestionKey } from "../src/lib/ingestion/credentials";

function loadDotEnv() {
  const envPath = path.join(process.cwd(), ".env");
  if (!fs.existsSync(envPath)) return;
  for (const rawLine of fs.readFileSync(envPath, "utf8").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    process.env[key] = val;
  }
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx];
}

async function main() {
  loadDotEnv();
  process.env.SENTINEL_STORAGE_BACKEND = "postgres";

  // Clean up any leftover ephemeral concurrency test sources from aborted runs
  await runWithTenant("org_acme_corp", async () => {
    await prisma.securityEvent.deleteMany({
      where: { organisationId: "org_acme_corp", eventSourceId: { startsWith: "src_conc_" } },
    });
    await prisma.securityAlert.deleteMany({
      where: { organisationId: "org_acme_corp", source: { startsWith: "conc-load-" } },
    });
    await prisma.eventSource.deleteMany({
      where: { organisationId: "org_acme_corp", id: { startsWith: "src_conc_" } },
    });
  });
  await prisma.rateLimitBucket.deleteMany({ where: { key: { contains: "src_conc_" } } });

  const ts = Date.now();
  const sourceId = `src_conc_${ts}`;
  const sourceName = `conc-load-${ts}`;
  const rawToken = `snt_ingest_conctest_${crypto.randomBytes(16).toString("hex")}`;
  const apiKeyHash = hashIngestionKey(rawToken);
  const testAccount = `conc200.${ts}@acme.test`;

  await prisma.eventSource.create({
    data: {
      id: sourceId,
      organisationId: "org_acme_corp",
      name: sourceName,
      type: "LOAD_TEST",
      apiKeyHash,
      keyPrefix: rawToken.slice(0, 18) + "...",
      status: "ACTIVE",
    },
  });

  console.log(`Provisioned ephemeral Neon EventSource ${sourceId} for 200-event parallel concurrency check.`);

  const latencies: number[] = [];
  const statusCounts: Record<number, number> = {};

  const wallStart = Date.now();
  const requests = Array.from({ length: 200 }, (_, i) => async () => {
    const t0 = Date.now();
    const req = new NextRequest("http://localhost/api/events", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        authorization: `Bearer ${rawToken}`,
        "x-forwarded-for": `203.0.113.${(i % 20) + 1}`,
      },
      body: JSON.stringify({
        eventId: `conc200_${ts}_${i}`,
        eventType: "auth.login.failed",
        account: testAccount,
        sourceIp: "198.51.100.250",
        severity: "HIGH",
        action: "BLOCKED",
        occurredAt: new Date(ts + i * 5).toISOString(),
        metadata: { batchIndex: i },
      }),
    });
    const res = await ingestPost(req);
    const dt = Date.now() - t0;
    latencies.push(dt);
    statusCounts[res.status] = (statusCounts[res.status] || 0) + 1;
    return res.status;
  });

  await Promise.all(requests.map((fn) => fn()));
  const wallMs = Date.now() - wallStart;

  const sortedLat = [...latencies].sort((a, b) => a - b);
  const p50 = percentile(sortedLat, 50);
  const p95 = percentile(sortedLat, 95);
  const minLat = sortedLat[0] ?? 0;
  const maxLat = sortedLat[sortedLat.length - 1] ?? 0;

  const dbEventsCount = await prisma.securityEvent.count({
    where: { organisationId: "org_acme_corp", eventSourceId: sourceId },
  });
  const dbAlerts = await prisma.securityAlert.findMany({
    where: { organisationId: "org_acme_corp", account: testAccount, source: sourceName },
    select: { id: true, status: true, detectionRule: true, matchedEventsCount: true },
  });
  const dbRateBucket = await prisma.rateLimitBucket.findUnique({
    where: { key: `ingest:key:org_acme_corp:${sourceId}` },
  });

  console.log("\n=== NEON 200 PARALLEL INGESTION CONCURRENCY RESULTS ===");
  console.log(`Total wall time      : ${wallMs} ms`);
  console.log(`HTTP status counts   : ${JSON.stringify(statusCounts)}`);
  console.log(`Latency min/p50/p95/max (ms): ${minLat} / ${p50} / ${p95} / ${maxLat}`);
  console.log(`DB SecurityEvent rows: ${dbEventsCount} (expected ~ HTTP 201 count = ${statusCounts[201] || 0})`);
  console.log(`DB SecurityAlert rows: ${dbAlerts.length} -> ${JSON.stringify(dbAlerts)}`);
  console.log(`DB RateLimitBucket   : ${JSON.stringify(dbRateBucket)}`);

  // Cleanup ephemeral concurrency source + test rows
  await runWithTenant("org_acme_corp", async () => {
    await prisma.securityEvent.deleteMany({ where: { organisationId: "org_acme_corp", eventSourceId: sourceId } });
    await prisma.securityAlert.deleteMany({ where: { organisationId: "org_acme_corp", account: testAccount, source: sourceName } });
    await prisma.eventSource.delete({ where: { id: sourceId } });
  });
  await prisma.rateLimitBucket.deleteMany({ where: { key: { contains: sourceId } } });

  await prisma.$disconnect();
}

main().catch(async (err) => {
  console.error("Concurrency test failed:", err.message || err);
  await prisma.$disconnect().catch(() => {});
  process.exit(1);
});
