import { Severity, SecurityAlert } from "@/types/security";
import { StateStore } from "@/lib/storage/state-store";

export interface TenantThresholds {
  organisationId: string;
  bruteForceThreshold: number;
  bruteForceWindowSec: number;
  credStuffingUserThreshold: number;
  credStuffingWindowSec: number;
  scanner404Threshold: number;
  scannerWindowSec: number;
}

export interface DetectorEvent {
  id: string;
  organisationId: string;
  eventSourceId: string;
  sourceName: string;
  eventType: string;
  account: string;
  sourceIp: string;
  severity: Severity;
  action: "BLOCKED" | "ALLOWED" | "ALERTED";
  occurredAt: Date;
  userAgent?: string;
  path?: string;
  method?: string;
  statusCode?: number;
  metadata?: Record<string, unknown>;
}

export interface DetectorContext {
  organisationId: string;
  eventSourceId: string;
  sourceName: string;
  thresholds: TenantThresholds;
  stateStore: StateStore;
}

export interface Detector {
  id: string;
  name: string;
  mitreTechnique: string;
  tactic: string;
  severity: Severity;
  evaluate(event: DetectorEvent, ctx: DetectorContext): Promise<SecurityAlert | null>;
}

const detectorRegistry = new Map<string, Detector>();

export function registerDetector(detector: Detector): void {
  detectorRegistry.set(detector.id, detector);
}

export function getRegisteredDetectors(): Detector[] {
  return Array.from(detectorRegistry.values());
}

export async function evaluateRegisteredDetectors(
  event: DetectorEvent,
  ctx: DetectorContext
): Promise<SecurityAlert[]> {
  const results = await Promise.all(
    getRegisteredDetectors().map(async (detector) => {
      try {
        return await detector.evaluate(event, ctx);
      } catch (err) {
        console.error(`Detector '${detector.id}' failed:`, err);
        return null;
      }
    })
  );
  return results.filter((a): a is SecurityAlert => a !== null);
}
