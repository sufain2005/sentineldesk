import { Severity, AlertStatus } from "@/types/security";

export interface DetectionContext {
  organisationId: string;
  eventSourceId: string;
  sourceName: string;
  account: string;
  sourceIp: string;
  occurredAt: Date;
  eventId: string;
}

export type DetectionAction = "CREATED" | "UPDATED" | "NONE";

export interface DetectionResult {
  ruleId: string;
  thresholdCrossed: boolean;
  matchedEventsCount: number;
  action: DetectionAction;
  alertId?: string;
  alert?: {
    id: string;
    title: string;
    description: string;
    severity: Severity;
    status: AlertStatus;
    detectionRule: string;
    account: string;
    source: string;
    matchedEventsCount: number;
    createdAt: string;
    updatedAt: string;
  };
  reason: string;
}
