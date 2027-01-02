import { prisma, isDatabaseConnected, runWithTenant } from "@/lib/prisma";
import { recordAuditEvent } from "@/lib/audit/tamper-evident";
import {
  FirewallMode,
  FirewallPolicyRecord,
  FirewallSignalCode,
  FirewallSignalWeights,
  FirewallThresholds,
} from "./types";

export const DEFAULT_FIREWALL_THRESHOLDS: FirewallThresholds = {
  logThreshold: 15,
  challengeThreshold: 35,
  tarpitThreshold: 55,
  rateLimitThreshold: 75,
  tempBlockThreshold: 95,
  permRecommendThreshold: 140,
};

export const DEFAULT_FIREWALL_WEIGHTS: FirewallSignalWeights = {
  DETECTION_ALERT: 30,
  HONEYTOKEN_HIT: 60,
  SCANNER_PATH: 35,
  INJECTION_SIGNAL: 45,
  CREDENTIAL_STUFFING: 40,
  HIGH_REQUEST_RATE: 25,
  HIGH_FAILURE_RATIO: 20,
  THREAT_INTEL_HIGH: 35,
  CHALLENGE_FAILED: 25,
  MISSING_OR_ODD_HEADERS: 15,
};

const VALID_SIGNAL_CODES = new Set<string>(Object.keys(DEFAULT_FIREWALL_WEIGHTS));

const globalForFirewallPolicy = globalThis as unknown as {
  memoryPolicies: Map<string, FirewallPolicyRecord> | undefined;
};

const memoryPolicies =
  globalForFirewallPolicy.memoryPolicies ?? new Map<string, FirewallPolicyRecord>();

if (process.env.NODE_ENV !== "production") {
  globalForFirewallPolicy.memoryPolicies = memoryPolicies;
}

export function makeDefaultFirewallPolicy(organisationId: string): FirewallPolicyRecord {
  const now = new Date().toISOString();
  return {
    id: `fwp_default_${organisationId}`,
    organisationId,
    mode: "MONITOR", // Default MONITOR ONLY per safety-net requirement
    killSwitchEnabled: false,
    retentionDays: 30,
    maxBlockDurationHours: 24,
    tarpitMaxConcurrency: 10,
    tarpitDelayMs: 1500,
    puzzleDifficulty: 4,
    decayHalfLifeMinutes: 60,
    thresholds: { ...DEFAULT_FIREWALL_THRESHOLDS },
    signalWeights: { ...DEFAULT_FIREWALL_WEIGHTS },
    updatedById: null,
    createdAt: now,
    updatedAt: now,
  };
}

function normalizeThresholds(
  raw: unknown,
  fallback: FirewallThresholds
): FirewallThresholds {
  const src = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  const pick = (k: keyof FirewallThresholds, min: number, max: number) => {
    const val = src[k];
    if (typeof val === "number" && Number.isFinite(val)) {
      return Math.min(max, Math.max(min, Math.round(val)));
    }
    return fallback[k];
  };

  const logThreshold = pick("logThreshold", 1, 500);
  const challengeThreshold = Math.max(logThreshold, pick("challengeThreshold", 5, 600));
  const tarpitThreshold = Math.max(challengeThreshold, pick("tarpitThreshold", 10, 700));
  const rateLimitThreshold = Math.max(tarpitThreshold, pick("rateLimitThreshold", 15, 800));
  const tempBlockThreshold = Math.max(rateLimitThreshold, pick("tempBlockThreshold", 20, 900));
  const permRecommendThreshold = Math.max(
    tempBlockThreshold,
    pick("permRecommendThreshold", 30, 1000)
  );

  return {
    logThreshold,
    challengeThreshold,
    tarpitThreshold,
    rateLimitThreshold,
    tempBlockThreshold,
    permRecommendThreshold,
  };
}

function normalizeWeights(
  raw: unknown,
  fallback: FirewallSignalWeights
): FirewallSignalWeights {
  const next: FirewallSignalWeights = { ...fallback };
  if (!raw || typeof raw !== "object") return next;

  for (const [key, val] of Object.entries(raw as Record<string, unknown>)) {
    if (!VALID_SIGNAL_CODES.has(key)) continue;
    if (typeof val === "number" && Number.isFinite(val)) {
      next[key as FirewallSignalCode] = Math.min(200, Math.max(0, Math.round(val)));
    }
  }
  return next;
}

export async function getFirewallPolicy(
  organisationId: string
): Promise<FirewallPolicyRecord> {
  const defaults = makeDefaultFirewallPolicy(organisationId);
  const dbConnected = await isDatabaseConnected();

  if (dbConnected) {
    const row = await runWithTenant(organisationId, () =>
      prisma.firewallPolicy.findUnique({
        where: { organisationId },
      })
    );
    if (!row) return defaults;
    return {
      id: row.id,
      organisationId: row.organisationId,
      mode: row.mode === "ENFORCE" ? "ENFORCE" : "MONITOR",
      killSwitchEnabled: row.killSwitchEnabled,
      retentionDays: row.retentionDays,
      maxBlockDurationHours: row.maxBlockDurationHours,
      tarpitMaxConcurrency: row.tarpitMaxConcurrency,
      tarpitDelayMs: row.tarpitDelayMs,
      puzzleDifficulty: row.puzzleDifficulty,
      decayHalfLifeMinutes: row.decayHalfLifeMinutes,
      thresholds: normalizeThresholds(row.thresholds, DEFAULT_FIREWALL_THRESHOLDS),
      signalWeights: normalizeWeights(row.signalWeights, DEFAULT_FIREWALL_WEIGHTS),
      updatedById: row.updatedById,
      createdAt: row.createdAt.toISOString(),
      updatedAt: row.updatedAt.toISOString(),
    };
  }

  return memoryPolicies.get(organisationId) || defaults;
}

export async function updateFirewallPolicy(params: {
  organisationId: string;
  userId: string;
  userName: string;
  mode?: FirewallMode;
  killSwitchEnabled?: boolean;
  retentionDays?: number;
  maxBlockDurationHours?: number;
  tarpitMaxConcurrency?: number;
  tarpitDelayMs?: number;
  puzzleDifficulty?: number;
  decayHalfLifeMinutes?: number;
  thresholds?: Partial<FirewallThresholds>;
  signalWeights?: Partial<FirewallSignalWeights>;
}): Promise<FirewallPolicyRecord> {
  const { organisationId, userId, userName } = params;
  const current = await getFirewallPolicy(organisationId);

  const clampInt = (val: unknown, fallback: number, min: number, max: number) => {
    if (typeof val === "number" && Number.isFinite(val)) {
      return Math.min(max, Math.max(min, Math.round(val)));
    }
    return fallback;
  };

  const nextMode: FirewallMode =
    params.mode === "ENFORCE" || params.mode === "MONITOR" ? params.mode : current.mode;

  const next: FirewallPolicyRecord = {
    ...current,
    mode: nextMode,
    killSwitchEnabled:
      typeof params.killSwitchEnabled === "boolean"
        ? params.killSwitchEnabled
        : current.killSwitchEnabled,
    retentionDays: clampInt(params.retentionDays, current.retentionDays, 1, 365),
    maxBlockDurationHours: clampInt(
      params.maxBlockDurationHours,
      current.maxBlockDurationHours,
      1,
      168
    ),
    tarpitMaxConcurrency: clampInt(
      params.tarpitMaxConcurrency,
      current.tarpitMaxConcurrency,
      1,
      100
    ),
    tarpitDelayMs: clampInt(params.tarpitDelayMs, current.tarpitDelayMs, 100, 3000),
    puzzleDifficulty: clampInt(params.puzzleDifficulty, current.puzzleDifficulty, 2, 6),
    decayHalfLifeMinutes: clampInt(
      params.decayHalfLifeMinutes,
      current.decayHalfLifeMinutes,
      5,
      1440
    ),
    thresholds: params.thresholds
      ? normalizeThresholds({ ...current.thresholds, ...params.thresholds }, current.thresholds)
      : current.thresholds,
    signalWeights: params.signalWeights
      ? normalizeWeights({ ...current.signalWeights, ...params.signalWeights }, current.signalWeights)
      : current.signalWeights,
    updatedById: userId,
    updatedAt: new Date().toISOString(),
  };

  const dbConnected = await isDatabaseConnected();
  if (dbConnected) {
    const saved = await runWithTenant(organisationId, () =>
      prisma.firewallPolicy.upsert({
        where: { organisationId },
        update: {
          mode: next.mode,
          killSwitchEnabled: next.killSwitchEnabled,
          retentionDays: next.retentionDays,
          maxBlockDurationHours: next.maxBlockDurationHours,
          tarpitMaxConcurrency: next.tarpitMaxConcurrency,
          tarpitDelayMs: next.tarpitDelayMs,
          puzzleDifficulty: next.puzzleDifficulty,
          decayHalfLifeMinutes: next.decayHalfLifeMinutes,
          thresholds: next.thresholds as any,
          signalWeights: next.signalWeights as any,
          updatedById: userId,
        },
        create: {
          organisationId,
          mode: next.mode,
          killSwitchEnabled: next.killSwitchEnabled,
          retentionDays: next.retentionDays,
          maxBlockDurationHours: next.maxBlockDurationHours,
          tarpitMaxConcurrency: next.tarpitMaxConcurrency,
          tarpitDelayMs: next.tarpitDelayMs,
          puzzleDifficulty: next.puzzleDifficulty,
          decayHalfLifeMinutes: next.decayHalfLifeMinutes,
          thresholds: next.thresholds as any,
          signalWeights: next.signalWeights as any,
          updatedById: userId,
        },
      })
    );
    next.id = saved.id;
    next.createdAt = saved.createdAt.toISOString();
    next.updatedAt = saved.updatedAt.toISOString();
  } else {
    memoryPolicies.set(organisationId, next);
  }

  await runWithTenant(organisationId, () =>
    recordAuditEvent({
      organisationId,
      userId,
      userName,
      action: "FIREWALL_POLICY_UPDATED",
      targetType: "FIREWALL_POLICY",
      targetId: next.id,
      details: {
        mode: next.mode,
        killSwitchEnabled: next.killSwitchEnabled,
        retentionDays: next.retentionDays,
        maxBlockDurationHours: next.maxBlockDurationHours,
        thresholds: next.thresholds,
        signalWeights: next.signalWeights,
      },
    })
  );

  return next;
}

export function resetFirewallPoliciesForTesting(): void {
  memoryPolicies.clear();
}
