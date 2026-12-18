import { prisma, isDatabaseConnected } from "@/lib/prisma";
import { recordAuditEvent } from "@/lib/audit/tamper-evident";
import { TenantThresholds } from "./types";

const memoryConfigs = new Map<string, TenantThresholds>();

export function getDefaultThresholds(organisationId: string): TenantThresholds {
  return {
    organisationId,
    bruteForceThreshold: Number(process.env.DETECTION_BRUTE_FORCE_THRESHOLD) || 5,
    bruteForceWindowSec: Number(process.env.DETECTION_BRUTE_FORCE_WINDOW_SEC) || 300,
    credStuffingUserThreshold: Number(process.env.DETECTION_CRED_STUFFING_USERS) || 10,
    credStuffingWindowSec: Number(process.env.DETECTION_CRED_STUFFING_WINDOW_SEC) || 300,
    scanner404Threshold: Number(process.env.DETECTION_SCANNER_404_THRESHOLD) || 15,
    scannerWindowSec: Number(process.env.DETECTION_SCANNER_WINDOW_SEC) || 300,
  };
}

export async function getTenantDetectionConfig(organisationId: string): Promise<TenantThresholds> {
  const defaults = getDefaultThresholds(organisationId);
  const dbConnected = await isDatabaseConnected();

  if (dbConnected) {
    const row = await prisma.tenantDetectionConfig.findUnique({
      where: { organisationId },
    });
    if (row) {
      return {
        organisationId,
        bruteForceThreshold: row.bruteForceThreshold,
        bruteForceWindowSec: row.bruteForceWindowSec,
        credStuffingUserThreshold: row.credStuffingUserThreshold,
        credStuffingWindowSec: row.credStuffingWindowSec,
        scanner404Threshold: row.scanner404Threshold,
        scannerWindowSec: row.scannerWindowSec,
      };
    }
    return defaults;
  }

  return memoryConfigs.get(organisationId) || defaults;
}

export async function updateTenantDetectionConfig(params: {
  organisationId: string;
  userId: string;
  userName: string;
  updates: Partial<Omit<TenantThresholds, "organisationId">>;
}): Promise<TenantThresholds> {
  const { organisationId, userId, userName, updates } = params;
  const current = await getTenantDetectionConfig(organisationId);

  const clamp = (val: unknown, fallback: number, min: number, max: number) => {
    const num = typeof val === "number" && Number.isFinite(val) ? Math.floor(val) : fallback;
    return Math.min(max, Math.max(min, num));
  };

  const next: TenantThresholds = {
    organisationId,
    bruteForceThreshold: clamp(updates.bruteForceThreshold, current.bruteForceThreshold, 2, 100),
    bruteForceWindowSec: clamp(updates.bruteForceWindowSec, current.bruteForceWindowSec, 30, 3600),
    credStuffingUserThreshold: clamp(updates.credStuffingUserThreshold, current.credStuffingUserThreshold, 2, 200),
    credStuffingWindowSec: clamp(updates.credStuffingWindowSec, current.credStuffingWindowSec, 30, 3600),
    scanner404Threshold: clamp(updates.scanner404Threshold, current.scanner404Threshold, 3, 500),
    scannerWindowSec: clamp(updates.scannerWindowSec, current.scannerWindowSec, 30, 3600),
  };

  const dbConnected = await isDatabaseConnected();
  if (dbConnected) {
    await prisma.tenantDetectionConfig.upsert({
      where: { organisationId },
      update: {
        bruteForceThreshold: next.bruteForceThreshold,
        bruteForceWindowSec: next.bruteForceWindowSec,
        credStuffingUserThreshold: next.credStuffingUserThreshold,
        credStuffingWindowSec: next.credStuffingWindowSec,
        scanner404Threshold: next.scanner404Threshold,
        scannerWindowSec: next.scannerWindowSec,
        updatedById: userId,
      },
      create: {
        organisationId,
        bruteForceThreshold: next.bruteForceThreshold,
        bruteForceWindowSec: next.bruteForceWindowSec,
        credStuffingUserThreshold: next.credStuffingUserThreshold,
        credStuffingWindowSec: next.credStuffingWindowSec,
        scanner404Threshold: next.scanner404Threshold,
        scannerWindowSec: next.scannerWindowSec,
        updatedById: userId,
      },
    });
  } else {
    memoryConfigs.set(organisationId, next);
  }

  await recordAuditEvent({
    organisationId,
    userId,
    userName,
    action: "DETECTION_RULE_UPDATED",
    targetType: "DETECTION_RULE",
    targetId: organisationId,
    details: {
      previous: current,
      updated: next,
    },
  });

  return next;
}

export function resetTenantDetectionConfigsForTesting(): void {
  memoryConfigs.clear();
}
