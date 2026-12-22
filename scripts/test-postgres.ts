import { execSync } from "child_process";
import { prisma, isDatabaseConnected } from "../src/lib/prisma";
import { getStateStore } from "../src/lib/storage/state-store";

async function main() {
  console.log("===============================================================================");
  console.log("SENTINEL DESK — POSTGRESQL STATE STORE & PARITY TEST RUNNER");
  console.log("===============================================================================");

  if (!process.env.DATABASE_URL) {
    console.error(
      "ERROR: DATABASE_URL is not set. Point DATABASE_URL to a local PostgreSQL or Neon/Supabase test DB and re-run `npm run test:postgres`."
    );
    process.exit(1);
  }

  process.env.SENTINEL_STORAGE_BACKEND = "postgres";

  const connected = await isDatabaseConnected();
  if (!connected) {
    console.error(
      "ERROR: Unable to connect to PostgreSQL at DATABASE_URL. Ensure PostgreSQL is running and migrations/schema are pushed (`npx prisma db push`)."
    );
    process.exit(1);
  }

  const store = await getStateStore();
  if (store.backendName !== "postgres") {
    throw new Error(`Expected postgres StateStore backend, got '${store.backendName}'.`);
  }
  console.log("✓ Connected to PostgreSQL StateStore backend");

  // Verify PostgresStateStore window hit, distinct window hit, and idempotency parity
  const suffix = Date.now();
  const win1 = await store.recordWindowHit(`pg_test_win_${suffix}`, 60_000);
  const win2 = await store.recordWindowHit(`pg_test_win_${suffix}`, 60_000);
  if (win1.count !== 1 || win2.count !== 2) {
    throw new Error(`PostgresStateStore recordWindowHit parity mismatch: ${win1.count}, ${win2.count}`);
  }
  console.log("✓ PostgresStateStore.recordWindowHit matches in-memory window semantics");

  const d1 = await store.recordDistinctWindowHit(`pg_test_dist_${suffix}`, "alice", 60_000);
  const d2 = await store.recordDistinctWindowHit(`pg_test_dist_${suffix}`, "alice", 60_000);
  const d3 = await store.recordDistinctWindowHit(`pg_test_dist_${suffix}`, "bob", 60_000);
  if (d1.distinctCount !== 1 || d2.distinctCount !== 1 || d3.distinctCount !== 2) {
    throw new Error(`PostgresStateStore recordDistinctWindowHit mismatch`);
  }
  console.log("✓ PostgresStateStore.recordDistinctWindowHit matches in-memory distinct semantics");

  const idemp1 = await store.acquireIdempotencyKey(`pg_idemp_${suffix}`, 60_000);
  const idemp2 = await store.acquireIdempotencyKey(`pg_idemp_${suffix}`, 60_000);
  if (!idemp1 || idemp2) {
    throw new Error("PostgresStateStore.acquireIdempotencyKey failed deduplication check");
  }
  console.log("✓ PostgresStateStore.acquireIdempotencyKey matches in-memory deduplication");

  // Cleanup test buckets
  await prisma.stateCounter.deleteMany({
    where: {
      OR: [
        { bucketKey: `pg_test_win_${suffix}` },
        { bucketKey: `pg_test_dist_${suffix}` },
        { member: `pg_idemp_${suffix}` },
      ],
    },
  });

  console.log("\nRunning Stage 8 & Week 1 suites with SENTINEL_STORAGE_BACKEND=postgres...");
  execSync("npx tsx scripts/test-week1-detections.ts", {
    stdio: "inherit",
    env: { ...process.env, SENTINEL_STORAGE_BACKEND: "postgres" },
  });
  execSync("npx tsx scripts/test-stage8-security-verification.ts", {
    stdio: "inherit",
    env: { ...process.env, SENTINEL_STORAGE_BACKEND: "postgres" },
  });

  await prisma.$disconnect();
}

main().catch(async (err) => {
  console.error("Postgres test runner failed:", err);
  await prisma.$disconnect().catch(() => {});
  process.exit(1);
});
