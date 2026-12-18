import scannerConfig from "./scanner-paths.json";
import { Detector, DetectorEvent, DetectorContext, registerDetector } from "./types";
import { upsertDetectorAlert } from "./alert-helper";
import { SecurityAlert } from "@/types/security";

export const SCANNER_RULE_ID = "RULE_SCANNER_RECON_PROBING";

function extractPath(event: DetectorEvent): string {
  const raw =
    event.path ||
    (typeof event.metadata?.path === "string" ? event.metadata.path : "") ||
    "";
  return raw.split("?")[0].toLowerCase().trim();
}

function isSensitivePath(path: string): boolean {
  if (!path) return false;
  for (const sensitive of scannerConfig.sensitivePaths) {
    if (path === sensitive || path.startsWith(sensitive + "/")) {
      return true;
    }
  }
  for (const ext of scannerConfig.backupExtensions) {
    if (path.endsWith(ext)) {
      return true;
    }
  }
  return false;
}

/**
 * Scanner / Recon Detector
 * Triggers on bursts of 404/403 from a single IP OR any hit on configured sensitive paths.
 * MITRE ATT&CK: T1595 (Active Scanning)
 */
export const scannerReconDetector: Detector = {
  id: SCANNER_RULE_ID,
  name: "Automated Scanner / Reconnaissance Probing",
  mitreTechnique: "T1595",
  tactic: "Reconnaissance",
  severity: "HIGH",

  async evaluate(event: DetectorEvent, ctx: DetectorContext): Promise<SecurityAlert | null> {
    const path = extractPath(event);
    const statusCode =
      event.statusCode ??
      (typeof event.metadata?.statusCode === "number" ? event.metadata.statusCode : undefined);

    const sensitiveHit = isSensitivePath(path);
    const isErrorProbe = statusCode === 404 || statusCode === 403 || event.eventType === "http.scan.probe";

    let burstCount = 0;
    if (isErrorProbe) {
      const windowMs = ctx.thresholds.scannerWindowSec * 1000;
      const res = await ctx.stateStore.recordWindowHit(
        `scanner:${ctx.organisationId}:${event.sourceIp}`,
        windowMs,
        event.occurredAt.getTime()
      );
      burstCount = res.count;
    }

    const burstTriggered = burstCount >= ctx.thresholds.scanner404Threshold;
    if (!sensitiveHit && !burstTriggered) {
      return null;
    }

    const reason = sensitiveHit
      ? `Sensitive path probe detected (${path}) from IP ${event.sourceIp}.`
      : `Scanner burst detected: ${burstCount} 404/403 responses from IP ${event.sourceIp} within ${ctx.thresholds.scannerWindowSec}s.`;

    const { alert } = await upsertDetectorAlert({
      organisationId: ctx.organisationId,
      eventSourceId: ctx.eventSourceId,
      sourceName: ctx.sourceName,
      groupKey: `scanner:${event.sourceIp}`,
      account: `ip:${event.sourceIp}`,
      title: sensitiveHit
        ? "Sensitive Path Reconnaissance Detected"
        : "HTTP 404/403 Scanner Burst Detected",
      description: reason,
      severity: sensitiveHit ? "HIGH" : "MEDIUM",
      detectionRule: this.id,
      mitreTechnique: this.mitreTechnique,
      mitreTactic: this.tactic,
      eventId: event.id,
      matchedEventsCount: Math.max(1, burstCount),
    });

    return alert;
  },
};

registerDetector(scannerReconDetector);
