export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export type SecurityEventType =
  | "auth.login.failed"
  | "auth.login.success"
  | "auth.mfa.failed"
  | "auth.password.reset"
  | "iam.privilege.escalated"
  | "network.port_scan"
  | "endpoint.malware_alert"
  | "api.key.revoked";

export interface SecurityEvent {
  id: string;
  timestamp: string;
  eventType: SecurityEventType;
  eventSource: string;
  account: string;
  sourceIp: string;
  severity: Severity;
  action: "BLOCKED" | "ALLOWED" | "ALERTED";
  userAgent?: string;
  location?: string;
  metadata?: Record<string, string | number | boolean>;
}

export type AlertStatus = "OPEN" | "INVESTIGATING" | "RESOLVED";

export interface SecurityAlert {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  status: AlertStatus;
  createdAt: string;
  updatedAt: string;
  assignedTo?: string | null;
  matchedEventsCount: number;
  account: string;
  source: string;
  detectionRule: string;
}

export interface DashboardSummary {
  totalEventsCount: number;
  openAlertsCount: number;
  criticalIncidentsCount: number;
  activeSourcesCount: number;
  severityBreakdown: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
}
