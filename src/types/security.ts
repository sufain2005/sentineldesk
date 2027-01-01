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
  alertId?: string | null;
  httpMethod?: string;
  httpPath?: string;
  httpStatus?: number;
  geoCountry?: string;
  asn?: string;
}

export type AlertStatus = "OPEN" | "INVESTIGATING" | "RESOLVED";

export type ResolutionReason =
  | "CONFIRMED_INCIDENT"
  | "FALSE_POSITIVE"
  | "EXPECTED_ACTIVITY";

export interface AlertNote {
  id: string;
  alertId: string;
  authorId: string;
  authorName: string;
  content: string;
  createdAt: string;
}

export interface SecurityAlert {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  status: AlertStatus;
  createdAt: string;
  updatedAt: string;
  assignedTo?: string | null;
  assignedToId?: string | null;
  matchedEventsCount: number;
  account: string;
  source: string;
  detectionRule: string;
  mitreTechnique?: string | null;
  mitreTactic?: string | null;
  aiTriageSummary?: Record<string, unknown> | null;
  resolutionReason?: ResolutionReason | null;
  resolutionNotes?: string | null;
  resolvedAt?: string | null;
  resolvedBy?: string | null;
  reopenReason?: string | null;
  reopenedAt?: string | null;
  reopenedBy?: string | null;
  notes?: AlertNote[];
  events?: SecurityEvent[];
}

export type AuditAction =
  | "USER_ROLE_CHANGED"
  | "CREDENTIAL_PROVISIONED"
  | "CREDENTIAL_ROTATED"
  | "CREDENTIAL_REVOKED"
  | "ALERT_ASSIGNED"
  | "ALERT_STATUS_CHANGED"
  | "ALERT_RESOLVED"
  | "ALERT_REOPENED"
  | "ALERT_SEVERITY_CHANGED"
  | "INVESTIGATION_NOTE_ADDED"
  | "DETECTION_RULE_UPDATED"
  | "AUDIT_LOGS_EXPORTED"
  | "TELEMETRY_EXPORTED"
  | "ALERT_GENERATED"
  | "ORGANISATION_INITIALIZED"
  | "NOTIFICATION_CONFIG_UPDATED"
  | "NOTIFICATION_DISPATCHED"
  | "NOTIFICATION_RETRIED"
  | "HONEYTOKEN_CREATED"
  | "HONEYTOKEN_DELETED"
  | "IP_LIST_UPDATED"
  | "RESPONSE_PROPOSED"
  | "RESPONSE_APPROVED"
  | "RESPONSE_REJECTED"
  | "RESPONSE_EXECUTED"
  | "RESPONSE_EXPIRED"
  | "RESPONSE_SETTINGS_UPDATED"
  | "FIREWALL_POLICY_UPDATED"
  | "FIREWALL_DECISION_RECORDED"
  | "FIREWALL_MANUAL_ACTION"
  | "FIREWALL_CHALLENGE_ISSUED"
  | "FIREWALL_CHALLENGE_PASSED"
  | "FIREWALL_CHALLENGE_FAILED"
  | "FIREWALL_FLOOD_DETECTED"
  | "FIREWALL_DECOY_SERVED"
  | "FIREWALL_HISTORY_EXPORTED"
  | "FIREWALL_RETENTION_CLEANED";

export interface AuditRecord {
  id: string;
  organisationId: string;
  userId?: string | null;
  userName?: string | null;
  action: AuditAction;
  targetType: "ALERT" | "USER" | "EVENT_SOURCE" | "DETECTION_RULE" | "EXPORT" | "ORGANISATION" | "NOTIFICATION" | "HONEYTOKEN" | "IP_LIST" | "RESPONSE_ACTION" | "CORRELATION_RULE" | "FIREWALL_POLICY" | "FIREWALL_DECISION" | "CLIENT_REPUTATION" | "FIREWALL_CHALLENGE";
  targetId: string;
  details?: Record<string, unknown>;
  ipAddress?: string | null;
  createdAt: string;
  previousHash?: string | null;
  recordHash?: string | null;
}

// -------------------------------------------------------------
// STAGE 7: NOTIFICATIONS & MONITORING HEALTH
// -------------------------------------------------------------

export type DeliveryStatus = "PENDING" | "DELIVERED" | "RETRYING" | "FAILED";

export interface NotificationConfig {
  id: string;
  organisationId: string;
  channel: "EMAIL" | "WEBHOOK";
  enabled: boolean;
  recipient: string;
  minSeverity: Severity;
  includeMinimal: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface NotificationDelivery {
  id: string;
  organisationId: string;
  alertId: string;
  alertTitle?: string;
  channel: string;
  recipient: string;
  subject: string;
  payloadSnippet: string; // Sanitized summary with minimal sensitive detail
  status: DeliveryStatus;
  attempts: number;
  maxAttempts: number;
  errorReason?: string | null;
  deliveredAt?: string | null;
  lastAttemptAt: string;
  createdAt: string;
}

export interface SourceHealthStatus {
  id: string;
  name: string;
  type: string;
  status: "ACTIVE" | "SILENT_WARNING" | "REVOKED" | "EXPIRED";
  lastHeartbeat: string | null;
  silenceDurationMinutes: number;
  isSilent: boolean;
  message: string;
}

export interface SystemHealthMetrics {
  processingDelay: {
    medianMs: number;
    p95Ms: number;
    maxMs: number;
    sampleCount: number;
    status: "HEALTHY" | "DEGRADED" | "CRITICAL";
  };
  ingestionErrors: {
    rateLimited429: number;
    validationFailed400: number;
    authFailed401: number;
    payloadTooLarge413: number;
    total: number;
  };
  databaseHealth: {
    status: "HEALTHY" | "DEGRADED" | "UNHEALTHY";
    latencyMs: number;
    mode: "POSTGRESQL" | "IN_MEMORY_FALLBACK";
  };
  storageUsage: {
    totalEvents: number;
    totalAlerts: number;
    totalAuditRecords: number;
    estimatedBytes: number;
    formattedSize: string;
  };
  sourceLiveness: {
    totalSources: number;
    activeSources: number;
    silentSources: number;
    sources: SourceHealthStatus[];
  };
  generatedAt: string;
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
