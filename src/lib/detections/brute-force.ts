import { evaluateBruteForceDetection, DETECTION_RULE_ID } from "@/lib/detection/engine";
import { Detector, DetectorEvent, DetectorContext, registerDetector } from "./types";
import { SecurityAlert } from "@/types/security";

/**
 * Wraps the existing Stage 5 brute-force detector into the Task 1 detector framework
 * without altering any of its core logic, and enriches returned alerts with MITRE ATT&CK tags.
 */
export const bruteForceDetector: Detector = {
  id: DETECTION_RULE_ID,
  name: "Brute Force Authentication Burst",
  mitreTechnique: "T1110.001",
  tactic: "Credential Access",
  severity: "CRITICAL",

  async evaluate(event: DetectorEvent, _ctx: DetectorContext): Promise<SecurityAlert | null> {
    if (event.eventType !== "auth.login.failed") {
      return null;
    }

    const result = await evaluateBruteForceDetection({
      organisationId: event.organisationId,
      eventSourceId: event.eventSourceId,
      sourceName: event.sourceName,
      account: event.account,
      sourceIp: event.sourceIp,
      occurredAt: event.occurredAt,
      eventId: event.id,
    });

    if (!result.thresholdCrossed || !result.alert) {
      return null;
    }

    return {
      ...result.alert,
      mitreTechnique: this.mitreTechnique,
      mitreTactic: this.tactic,
    };
  },
};

registerDetector(bruteForceDetector);
