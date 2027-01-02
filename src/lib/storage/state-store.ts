import { prisma, isDatabaseConnected } from "@/lib/prisma";
import { assertProductionEnv } from "@/lib/env";

/**
 * Storage interface for rate limits, dedup locks, and sliding-window counters.
 * Defaults to in-memory locally (`SENTINEL_STORAGE_BACKEND=memory`) and switches
 * to PostgreSQL (`SENTINEL_STORAGE_BACKEND=postgres`) in serverless/Vercel deployments.
 */
export interface StateStore {
  readonly backendName: "memory" | "postgres";

  /**
   * Increments a sliding-window counter and returns the count within [now - windowMs, now].
   */
  recordWindowHit(key: string, windowMs: number, nowMs?: number): Promise<{
    count: number;
    resetSeconds: number;
  }>;

  /**
   * Records a distinct member inside a sliding window (e.g., distinct usernames per IP)
   * and returns the number of distinct active members in [now - windowMs, now].
   */
  recordDistinctWindowHit(
    key: string,
    member: string,
    windowMs: number,
    nowMs?: number
  ): Promise<{
    distinctCount: number;
  }>;

  /**
   * Checks whether a dedup key has already been seen; if not, marks it seen for ttlMs.
   * Returns true if newly recorded, false if duplicate.
   */
  acquireIdempotencyKey(key: string, ttlMs?: number): Promise<boolean>;

  /**
   * Acquires a bounded concurrency lease in the backing store (serverless-safe).
   * Returns { acquired: true, leaseId } when within maxConcurrency; otherwise { acquired: false }.
   */
  acquireConcurrencySlot(
    key: string,
    maxConcurrency: number,
    ttlMs?: number
  ): Promise<{
    acquired: boolean;
    leaseId: string | null;
    activeCount: number;
  }>;

  /**
   * Releases a previously acquired concurrency lease immediately.
   */
  releaseConcurrencySlot(key: string, leaseId: string): Promise<void>;
}

class InMemoryStateStore implements StateStore {
  readonly backendName = "memory" as const;
  private windowHits = new Map<string, number[]>();
  private distinctHits = new Map<string, Map<string, number>>();
  private idempotencyKeys = new Map<string, number>();
  private concurrencyLeases = new Map<string, Map<string, number>>();

  async recordWindowHit(
    key: string,
    windowMs: number,
    nowMs = Date.now()
  ): Promise<{ count: number; resetSeconds: number }> {
    const cutoff = nowMs - windowMs;
    const existing = (this.windowHits.get(key) || []).filter((ts) => ts > cutoff);
    existing.push(nowMs);
    this.windowHits.set(key, existing);
    const oldest = existing[0] ?? nowMs;
    const resetSeconds = Math.max(1, Math.ceil((oldest + windowMs - nowMs) / 1000));
    return { count: existing.length, resetSeconds };
  }

  async recordDistinctWindowHit(
    key: string,
    member: string,
    windowMs: number,
    nowMs = Date.now()
  ): Promise<{ distinctCount: number }> {
    const cutoff = nowMs - windowMs;
    let members = this.distinctHits.get(key);
    if (!members) {
      members = new Map<string, number>();
      this.distinctHits.set(key, members);
    }
    for (const [m, ts] of Array.from(members.entries())) {
      if (ts <= cutoff) {
        members.delete(m);
      }
    }
    members.set(member.toLowerCase().trim(), nowMs);
    return { distinctCount: members.size };
  }

  async acquireIdempotencyKey(key: string, ttlMs = 24 * 60 * 60 * 1000): Promise<boolean> {
    const now = Date.now();
    const exp = this.idempotencyKeys.get(key);
    if (exp && exp > now) {
      return false;
    }
    this.idempotencyKeys.set(key, now + ttlMs);
    return true;
  }

  async acquireConcurrencySlot(
    key: string,
    maxConcurrency: number,
    ttlMs = 4000
  ): Promise<{ acquired: boolean; leaseId: string | null; activeCount: number }> {
    const now = Date.now();
    let leases = this.concurrencyLeases.get(key);
    if (!leases) {
      leases = new Map<string, number>();
      this.concurrencyLeases.set(key, leases);
    }
    for (const [id, exp] of Array.from(leases.entries())) {
      if (exp <= now) {
        leases.delete(id);
      }
    }
    if (leases.size >= maxConcurrency) {
      return { acquired: false, leaseId: null, activeCount: leases.size };
    }
    const leaseId = `lease_${now}_${Math.random().toString(36).slice(2, 10)}`;
    leases.set(leaseId, now + ttlMs);
    return { acquired: true, leaseId, activeCount: leases.size };
  }

  async releaseConcurrencySlot(key: string, leaseId: string): Promise<void> {
    const leases = this.concurrencyLeases.get(key);
    if (leases) {
      leases.delete(leaseId);
    }
  }

  resetForTesting(): void {
    this.windowHits.clear();
    this.distinctHits.clear();
    this.idempotencyKeys.clear();
    this.concurrencyLeases.clear();
  }
}

class PostgresStateStore implements StateStore {
  readonly backendName = "postgres" as const;

  async recordWindowHit(
    key: string,
    windowMs: number,
    nowMs = Date.now()
  ): Promise<{ count: number; resetSeconds: number }> {
    const cutoff = new Date(nowMs - windowMs);
    const expiresAt = new Date(nowMs + windowMs);
    await prisma.stateCounter.create({
      data: {
        bucketKey: key,
        member: String(nowMs) + ":" + Math.random().toString(36).slice(2, 8),
        occurredAt: new Date(nowMs),
        expiresAt,
      },
    });
    const count = await prisma.stateCounter.count({
      where: {
        bucketKey: key,
        occurredAt: { gt: cutoff },
      },
    });
    return { count, resetSeconds: Math.max(1, Math.ceil(windowMs / 1000)) };
  }

  async recordDistinctWindowHit(
    key: string,
    member: string,
    windowMs: number,
    nowMs = Date.now()
  ): Promise<{ distinctCount: number }> {
    const cutoff = new Date(nowMs - windowMs);
    const expiresAt = new Date(nowMs + windowMs);
    const cleanMember = member.toLowerCase().trim();
    await prisma.stateCounter.upsert({
      where: {
        bucketKey_member: { bucketKey: key, member: cleanMember },
      },
      update: {
        occurredAt: new Date(nowMs),
        expiresAt,
      },
      create: {
        bucketKey: key,
        member: cleanMember,
        occurredAt: new Date(nowMs),
        expiresAt,
      },
    });
    const distinctCount = await prisma.stateCounter.count({
      where: {
        bucketKey: key,
        occurredAt: { gt: cutoff },
      },
    });
    return { distinctCount };
  }

  async acquireIdempotencyKey(key: string, ttlMs = 24 * 60 * 60 * 1000): Promise<boolean> {
    const now = new Date();
    const expiresAt = new Date(now.getTime() + ttlMs);
    await prisma.stateCounter.deleteMany({
      where: {
        bucketKey: "idempotency",
        member: key,
        expiresAt: { lte: now },
      },
    });
    const inserted = await prisma.stateCounter.createMany({
      data: [
        {
          bucketKey: "idempotency",
          member: key,
          occurredAt: now,
          expiresAt,
        },
      ],
      skipDuplicates: true,
    });
    return inserted.count > 0;
  }

  async acquireConcurrencySlot(
    key: string,
    maxConcurrency: number,
    ttlMs = 4000
  ): Promise<{ acquired: boolean; leaseId: string | null; activeCount: number }> {
    const now = new Date();
    const expiresAt = new Date(now.getTime() + ttlMs);
    const leaseId = `lease_${now.getTime()}_${Math.random().toString(36).slice(2, 10)}`;

    await prisma.stateCounter.deleteMany({
      where: {
        bucketKey: key,
        expiresAt: { lte: now },
      },
    });

    await prisma.stateCounter.create({
      data: {
        bucketKey: key,
        member: leaseId,
        occurredAt: now,
        expiresAt,
      },
    });

    const activeCount = await prisma.stateCounter.count({
      where: {
        bucketKey: key,
        expiresAt: { gt: now },
      },
    });

    if (activeCount > maxConcurrency) {
      await prisma.stateCounter
        .deleteMany({ where: { bucketKey: key, member: leaseId } })
        .catch(() => {});
      return { acquired: false, leaseId: null, activeCount: Math.max(0, activeCount - 1) };
    }

    return { acquired: true, leaseId, activeCount };
  }

  async releaseConcurrencySlot(key: string, leaseId: string): Promise<void> {
    await prisma.stateCounter
      .deleteMany({
        where: { bucketKey: key, member: leaseId },
      })
      .catch(() => {});
  }
}

const globalForStateStore = globalThis as unknown as {
  inMemoryStateStore: InMemoryStateStore | undefined;
};

export const inMemoryStateStore =
  globalForStateStore.inMemoryStateStore ?? new InMemoryStateStore();
if (process.env.NODE_ENV !== "production") {
  globalForStateStore.inMemoryStateStore = inMemoryStateStore;
}
export const postgresStateStore = new PostgresStateStore();

/**
 * Selects the configured StateStore backend via SENTINEL_STORAGE_BACKEND.
 * Defaults to in-memory locally; in production runtime requires DATABASE_URL.
 */
export async function getStateStore(): Promise<StateStore> {
  assertProductionEnv();
  if (
    process.env.NODE_ENV === "production" &&
    process.env.NEXT_PHASE !== "phase-production-build" &&
    !process.env.DATABASE_URL
  ) {
    throw new Error(
      "FATAL: In production (NODE_ENV=production), DATABASE_URL must be configured. In-memory fallback is disabled in production."
    );
  }

  const configured = (process.env.SENTINEL_STORAGE_BACKEND || "memory").toLowerCase();
  if (configured === "postgres") {
    const connected = await isDatabaseConnected();
    if (connected) {
      return postgresStateStore;
    }
    if (process.env.NODE_ENV === "production") {
      throw new Error("FATAL: SENTINEL_STORAGE_BACKEND=postgres is set, but PostgreSQL is unreachable.");
    }
  }

  return inMemoryStateStore;
}
