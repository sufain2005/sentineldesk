import { Detector, DetectorEvent, DetectorContext, registerDetector } from "./types";
import { upsertDetectorAlert } from "./alert-helper";
import { SecurityAlert } from "@/types/security";

export const CRED_STUFFING_RULE_ID = "RULE_CREDENTIAL_STUFFING_DISTINCT_USERS";

/**
 * Credential Stuffing / Password Spraying Detector
 * Triggers when many distinct usernames fail authentication from the same IP
 * within the tenant's configured sliding window (default: 10 distinct users / 5 min).
 * MITRE ATT&CK: T1110.003 / T1110.004
 */
export const credentialStuffingDetector: Detector = {
  id: CRED_STUFFING_RULE_ID,
  name: "Credential Stuffing / Password Spraying",
  mitreTechnique: "T1110.003/T1110.004",
  tactic: "Credential Access",
  severity: "HIGH",

  async evaluate(event: DetectorEvent, ctx: DetectorContext): Promise<SecurityAlert | null> {
    if (event.eventType !== "auth.login.failed") {
      return null;
    }

    const threshold = ctx.thresholds.credStuffingUserThreshold;
    const windowMs = ctx.thresholds.credStuffingWindowSec * 1000;
    const key = `credstuff:${ctx.organisationId}:${event.sourceIp}`;

    const { distinctCount } = await ctx.stateStore.recordDistinctWindowHit(
      key,
      event.account,
      windowMs,
      event.occurredAt.getTime()
    );

    if (distinctCount < threshold) {
      return null;
    }

    const { alert } = await upsertDetectorAlert({
      organisationId: ctx.organisationId,
      eventSourceId: ctx.eventSourceId,
      sourceName: ctx.sourceName,
      groupKey: `credstuff:${event.sourceIp}`,
      account: `ip:${event.sourceIp}`,
      title: "Credential Stuffing / Password Spraying Detected",
      description: `${distinctCount} distinct accounts failed login from IP ${event.sourceIp} within ${ctx.thresholds.credStuffingWindowSec}s (threshold: ${threshold}).`,
      severity: this.severity,
      detectionRule: this.id,
      mitreTechnique: this.mitreTechnique,
      mitreTactic: this.tactic,
      eventId: event.id,
      matchedEventsCount: distinctCount,
    });

    return alert;
  },
};

registerDetector(credentialStuffingDetector);
