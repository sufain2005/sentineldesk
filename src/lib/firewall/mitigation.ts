import crypto from "crypto";
import { NextResponse } from "next/server";
import { getStateStore } from "@/lib/storage/state-store";
import { upsertDetectorAlert } from "@/lib/detections/alert-helper";
import { recordAuditEvent } from "@/lib/audit/tamper-evident";
import { runWithTenant } from "@/lib/prisma";
import { FirewallPolicyRecord } from "./types";

export const FLOOD_RULE_ID = "RULE_FIREWALL_TRAFFIC_FLOOD";

function sha256Short(value: string): string {
  return crypto.createHash("sha256").update(value).digest("hex").slice(0, 16);
}

/**
 * Computes a jittered tarpit delay strictly bounded between 1,000 ms and 3,000 ms.
 */
export function computeJitteredTarpitDelayMs(policyDelayMs: number): number {
  const cappedMax = Math.min(3000, Math.max(1000, Math.round(policyDelayMs || 1500)));
  const minMs = 1000;
  if (cappedMax <= minMs) return minMs;
  const span = cappedMax - minMs + 1;
  const rand = crypto.randomInt(0, span);
  return minMs + rand;
}

export interface TarpitExecutionResult {
  applied: boolean;
  fallbackTo429: boolean;
  delayMs: number;
  status: number;
  retryAfterSec: number | null;
  reason: string;
}

/**
 * Serverless-safe tarpit executor.
 * - Never delays real, allowlisted, private, kill-switched, monitor-mode, or passed-challenge traffic.
 * - Enforces global concurrency cap, per-tenant concurrency cap, and per-tenant 60s budget in StateStore.
 * - Falls back immediately to fast 429 when any cap/budget is reached.
 */
export async function executeTarpitWithGuards(params: {
  organisationId: string;
  ip: string;
  score: number;
  policy: FirewallPolicyRecord;
  isAllowlisted: boolean;
  isPrivate: boolean;
  passedChallenge: boolean;
  sleepFn?: (ms: number) => Promise<void>;
}): Promise<TarpitExecutionResult> {
  const {
    organisationId,
    score,
    policy,
    isAllowlisted,
    isPrivate,
    passedChallenge,
    sleepFn = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms)),
  } = params;

  if (
    isPrivate ||
    isAllowlisted ||
    passedChallenge ||
    policy.killSwitchEnabled ||
    policy.mode !== "ENFORCE"
  ) {
    return {
      applied: false,
      fallbackTo429: false,
      delayMs: 0,
      status: 200,
      retryAfterSec: null,
      reason: "SAFEGUARD_BYPASS",
    };
  }

  if (score < policy.thresholds.tarpitThreshold) {
    return {
      applied: false,
      fallbackTo429: false,
      delayMs: 0,
      status: 200,
      retryAfterSec: null,
      reason: "BELOW_TARPIT_THRESHOLD",
    };
  }

  const stateStore = await getStateStore();
  const tenantConcurrentCap = Math.max(1, policy.tarpitMaxConcurrency);
  const globalCap = Math.max(1, Number(process.env.FIREWALL_TARPIT_GLOBAL_CAP) || 20);
  const tenantBudgetPerMin = Math.max(
    tenantConcurrentCap,
    Number(process.env.FIREWALL_TARPIT_TENANT_BUDGET) || tenantConcurrentCap * 5
  );

  // 1. Check per-tenant 60s tarpit budget first
  const budgetHit = await stateStore.recordWindowHit(
    `fw:tarpit:budget:${organisationId}`,
    60_000
  );
  if (budgetHit.count > tenantBudgetPerMin) {
    return {
      applied: false,
      fallbackTo429: true,
      delayMs: 0,
      status: 429,
      retryAfterSec: budgetHit.resetSeconds,
      reason: "TENANT_TARPIT_BUDGET_EXCEEDED",
    };
  }

  // 2. Acquire per-tenant active concurrency lease
  const tenantSlot = await stateStore.acquireConcurrencySlot(
    `fw:tarpit:active:${organisationId}`,
    tenantConcurrentCap,
    8000
  );
  if (!tenantSlot.acquired || !tenantSlot.leaseId) {
    return {
      applied: false,
      fallbackTo429: true,
      delayMs: 0,
      status: 429,
      retryAfterSec: 60,
      reason: "TENANT_TARPIT_CONCURRENCY_CAP",
    };
  }

  // 3. Acquire global cross-tenant concurrency lease
  const globalSlot = await stateStore.acquireConcurrencySlot(
    "fw:tarpit:global",
    globalCap,
    8000
  );
  if (!globalSlot.acquired || !globalSlot.leaseId) {
    await stateStore.releaseConcurrencySlot(`fw:tarpit:active:${organisationId}`, tenantSlot.leaseId);
    return {
      applied: false,
      fallbackTo429: true,
      delayMs: 0,
      status: 429,
      retryAfterSec: 60,
      reason: "GLOBAL_TARPIT_CONCURRENCY_CAP",
    };
  }

  const delayMs = computeJitteredTarpitDelayMs(policy.tarpitDelayMs);
  try {
    await sleepFn(delayMs);
    return {
      applied: true,
      fallbackTo429: false,
      delayMs,
      status: 429,
      retryAfterSec: Math.max(1, Math.ceil(delayMs / 1000)),
      reason: "TARPIT_APPLIED",
    };
  } finally {
    await Promise.all([
      stateStore.releaseConcurrencySlot("fw:tarpit:global", globalSlot.leaseId!),
      stateStore.releaseConcurrencySlot(`fw:tarpit:active:${organisationId}`, tenantSlot.leaseId!),
    ]);
  }
}

/**
 * Probes tenant budget and active global/tenant tarpit concurrency slots without sleeping.
 * Used by /api/firewall/decide to fall back immediately to rate_limit when tarpit capacity is full.
 */
export async function checkTarpitCapacityAvailable(
  organisationId: string,
  policy: FirewallPolicyRecord
): Promise<{ available: boolean; reason: string }> {
  const stateStore = await getStateStore();
  const tenantConcurrentCap = Math.max(1, policy.tarpitMaxConcurrency);
  const globalCap = Math.max(1, Number(process.env.FIREWALL_TARPIT_GLOBAL_CAP) || 20);
  const tenantBudgetPerMin = Math.max(
    tenantConcurrentCap,
    Number(process.env.FIREWALL_TARPIT_TENANT_BUDGET) || tenantConcurrentCap * 5
  );

  const budgetHit = await stateStore.recordWindowHit(
    `fw:tarpit:budget:${organisationId}`,
    60_000
  );
  if (budgetHit.count > tenantBudgetPerMin) {
    return { available: false, reason: "TENANT_TARPIT_BUDGET_EXCEEDED" };
  }

  const tenantSlot = await stateStore.acquireConcurrencySlot(
    `fw:tarpit:active:${organisationId}`,
    tenantConcurrentCap,
    500
  );
  if (!tenantSlot.acquired || !tenantSlot.leaseId) {
    return { available: false, reason: "TENANT_TARPIT_CONCURRENCY_CAP" };
  }

  const globalSlot = await stateStore.acquireConcurrencySlot(
    "fw:tarpit:global",
    globalCap,
    500
  );
  if (!globalSlot.acquired || !globalSlot.leaseId) {
    await stateStore.releaseConcurrencySlot(`fw:tarpit:active:${organisationId}`, tenantSlot.leaseId);
    return { available: false, reason: "GLOBAL_TARPIT_CONCURRENCY_CAP" };
  }

  await Promise.all([
    stateStore.releaseConcurrencySlot("fw:tarpit:global", globalSlot.leaseId),
    stateStore.releaseConcurrencySlot(`fw:tarpit:active:${organisationId}`, tenantSlot.leaseId),
  ]);

  return { available: true, reason: "AVAILABLE" };
}

/**
 * Returns a minimal zero-body drop-fast response (403 or 429) saving compute & bandwidth.
 */
export function buildDropFastResponse(
  status: 403 | 429,
  retryAfterSec?: number | null
): NextResponse {
  return new NextResponse(null, {
    status,
    headers: {
      "Cache-Control": "no-store",
      ...(retryAfterSec ? { "Retry-After": String(retryAfterSec) } : {}),
    },
  });
}

export interface FloodCheckResult {
  flooded: boolean;
  scope?: "IP" | "KEY" | "PATH";
  hitCount?: number;
  resetSeconds?: number;
  alertId?: string | null;
}

/**
 * Evaluates sliding-window rate flood counters per IP, per key, and per path in StateStore.
 * When exceeded, raises at most ONE deduplicated HIGH alert per 60s window per target.
 */
export async function evaluateTrafficFloodAndDedupAlert(params: {
  organisationId: string;
  eventSourceId?: string | null;
  sourceName?: string;
  ip: string;
  path: string;
  nowMs?: number;
}): Promise<FloodCheckResult> {
  const { organisationId, eventSourceId, sourceName, ip, path, nowMs = Date.now() } = params;
  const stateStore = await getStateStore();

  const ipLimit = Math.max(5, Number(process.env.FIREWALL_FLOOD_IP_LIMIT) || 40);
  const keyLimit = Math.max(10, Number(process.env.FIREWALL_FLOOD_KEY_LIMIT) || 250);
  const pathLimit = Math.max(10, Number(process.env.FIREWALL_FLOOD_PATH_LIMIT) || 120);
  const pathOnly = String(path || "/").split("?")[0].toLowerCase().trim() || "/";
  const pathKey = sha256Short(pathOnly);

  const [ipHit, keyHit, pathHit] = await Promise.all([
    stateStore.recordWindowHit(`fw:flood:ip:${organisationId}:${ip}`, 10_000, nowMs),
    stateStore.recordWindowHit(`fw:flood:key:${organisationId}:${eventSourceId || "none"}`, 10_000, nowMs),
    stateStore.recordWindowHit(`fw:flood:path:${organisationId}:${pathKey}`, 10_000, nowMs),
  ]);

  let triggeredScope: "IP" | "KEY" | "PATH" | null = null;
  let target = ip;
  let hitCount = 0;
  let resetSeconds = 10;

  if (ipHit.count > ipLimit) {
    triggeredScope = "IP";
    target = ip;
    hitCount = ipHit.count;
    resetSeconds = ipHit.resetSeconds;
  } else if (pathHit.count > pathLimit) {
    triggeredScope = "PATH";
    target = pathOnly;
    hitCount = pathHit.count;
    resetSeconds = pathHit.resetSeconds;
  } else if (keyHit.count > keyLimit) {
    triggeredScope = "KEY";
    target = eventSourceId || "source";
    hitCount = keyHit.count;
    resetSeconds = keyHit.resetSeconds;
  }

  if (!triggeredScope) {
    return { flooded: false };
  }

  // Raise alert ONCE (deduped via StateStore idempotency key per 60s window)
  const dedupKey = `fw:flood:alert:${organisationId}:${triggeredScope}:${sha256Short(target)}`;
  const shouldAlert = await stateStore.acquireIdempotencyKey(dedupKey, 60_000);
  let alertId: string | null = null;
  if (shouldAlert) {
    const upserted = await upsertDetectorAlert({
      organisationId,
      eventSourceId: eventSourceId || "firewall-flood",
      sourceName: sourceName || "adaptive-firewall",
      groupKey: `fw_flood:${triggeredScope}:${sha256Short(target)}`,
      account: triggeredScope === "IP" ? `ip:${ip}` : `flood:${triggeredScope.toLowerCase()}`,
      title: `Firewall Traffic Flood Detected (${triggeredScope})`,
      description: `Sliding-window flood threshold crossed on ${triggeredScope} '${target}' (${hitCount} req / 10s, IP ${ip}). Switched to drop-fast.`,
      severity: "HIGH",
      detectionRule: FLOOD_RULE_ID,
      mitreTechnique: "T1498",
      mitreTactic: "Impact",
      eventId: `flood_${nowMs}`,
      matchedEventsCount: hitCount,
    }).catch((err) => {
      console.error("Flood alert upsert failed:", err);
      return null;
    });
    alertId = upserted?.alert?.id ?? null;

    await runWithTenant(organisationId, () =>
      recordAuditEvent({
        organisationId,
        userId: null,
        userName: "Sentinel Adaptive Firewall",
        action: "FIREWALL_FLOOD_DETECTED",
        targetType: "FIREWALL_DECISION",
        targetId: dedupKey,
        ipAddress: ip,
        details: { scope: triggeredScope, target: target.slice(0, 120), hitCount, alertId },
      })
    ).catch(() => {});
  }

  return {
    flooded: true,
    scope: triggeredScope,
    hitCount,
    resetSeconds,
    alertId,
  };
}
