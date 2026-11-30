import {
  SecurityEvent,
  SecurityAlert,
  DashboardSummary,
  Severity,
  AlertStatus,
  AlertNote,
  AuditRecord,
  AuditAction,
  NotificationConfig,
  NotificationDelivery,
  DeliveryStatus,
  SourceHealthStatus,
} from "@/types/security";
import { SAMPLE_EVENTS, SAMPLE_ALERTS, SAMPLE_SUMMARY } from "@/data/sampleData";
import { computeAuditRecordHash } from "@/lib/audit/hash";

export interface StoredEvent extends SecurityEvent {
  organisationId: string;
  eventSourceId: string;
  sourceEventId?: string;
  occurredAt: Date;
  receivedAt: Date;
  alertId?: string | null;
}

export interface StoredAlert extends SecurityAlert {
  organisationId: string;
}

export interface StoredAuditRecord extends AuditRecord {}

class MemoryStore {
  private events: StoredEvent[] = [];
  private alerts: StoredAlert[] = [];
  private notes: (AlertNote & { organisationId: string })[] = [];
  private auditRecords: StoredAuditRecord[] = [];
  private notificationConfigs: Map<string, NotificationConfig> = new Map();
  private notificationDeliveries: NotificationDelivery[] = [];
  private sources: Map<
    string,
    {
      id: string;
      organisationId: string;
      name: string;
      type: string;
      status: string;
      lastHeartbeat: Date | null;
    }
  > = new Map();
  private ingestionErrors: Map<
    string,
    {
      rateLimited429: number;
      validationFailed400: number;
      authFailed401: number;
      payloadTooLarge413: number;
      total: number;
    }
  > = new Map();
  private initialized = false;

  constructor() {
    this.initialize();
  }

  private initialize() {
    if (this.initialized) return;

    // 1. Seed Acme Corp events
    SAMPLE_EVENTS.forEach((e) => {
      this.events.push({
        ...e,
        organisationId: "org_acme_corp",
        eventSourceId: e.eventSource === "auth-service" ? "src_acme_auth" : "src_acme_other",
        occurredAt: new Date(e.timestamp),
        receivedAt: new Date(e.timestamp),
        alertId:
          e.eventType === "auth.login.failed" && e.account === "admin@sentineldesk.internal"
            ? "ALT-2026-001"
            : null,
      });
    });

    // 2. Seed Acme Corp alerts
    SAMPLE_ALERTS.forEach((a) => {
      this.alerts.push({
        ...a,
        organisationId: "org_acme_corp",
        assignedToId: a.assignedTo ? "usr_analyst_alex" : null,
      });
    });

    // 3. Seed Acme Corp initial notes
    this.notes.push({
      id: "note_init_01",
      alertId: "ALT-2026-001",
      organisationId: "org_acme_corp",
      authorId: "usr_analyst_alex",
      authorName: "Alex Chen",
      content: "Initial triage: Observed 5 consecutive login failures from IP 198.51.100.42. Origin appears to be an automated Python scanner. Escalating priority.",
      createdAt: new Date(Date.now() - 1000 * 60 * 8).toISOString(),
    });

    // 4. Seed CyberShield Logistics events & alert
    this.events.push({
      id: "EVT-CS-101",
      timestamp: new Date(Date.now() - 1000 * 60 * 5).toISOString(),
      eventType: "auth.login.failed",
      eventSource: "fleet-telematics-api",
      organisationId: "org_cybershield",
      eventSourceId: "src_cs_fleet",
      account: "dispatcher.karen@cybershield.logistics",
      sourceIp: "198.51.100.99",
      severity: "HIGH",
      action: "BLOCKED",
      userAgent: "FleetManager/4.2 (iOS)",
      location: "Chicago, US",
      occurredAt: new Date(Date.now() - 1000 * 60 * 5),
      receivedAt: new Date(Date.now() - 1000 * 60 * 5),
      metadata: {
        tenantScope: "CyberShield Logistics",
        failureReason: "INVALID_PASSCODE",
      },
    });

    this.alerts.push({
      id: "ALT-CS-001",
      title: "Unauthorized IoT Telemetry Pipeline Escalation",
      description:
        "Service account 'svc-iot-ingest' attempted unauthorized bind to cluster-admin in CyberShield k8s cluster.",
      severity: "CRITICAL",
      status: "OPEN",
      createdAt: new Date(Date.now() - 1000 * 60 * 20).toISOString(),
      updatedAt: new Date(Date.now() - 1000 * 60 * 18).toISOString(),
      assignedTo: null,
      assignedToId: null,
      matchedEventsCount: 1,
      account: "svc-iot-ingest",
      source: "cargo-tracking-cluster",
      detectionRule: "RULE_K8S_UNAUTHORIZED_CLUSTER_ROLE_BINDING",
      organisationId: "org_cybershield",
    });

    // 5. Seed Initial Cryptographic Tamper-Evident Audit Records (Genesis + Seed Chain)
    const seedTime1 = new Date(Date.now() - 1000 * 60 * 60 * 2).toISOString();
    const record1 = {
      id: "aud_acme_init_1",
      organisationId: "org_acme_corp",
      action: "ORGANISATION_INITIALIZED",
      targetType: "ORGANISATION",
      targetId: "org_acme_corp",
      createdAt: seedTime1,
      details: { seedVersion: "stage_2" },
    };
    const hash1 = computeAuditRecordHash({ ...record1, userId: "usr_admin_morgan", ipAddress: "127.0.0.1" }, "GENESIS");

    this.auditRecords.push({
      ...record1,
      userId: "usr_admin_morgan",
      userName: "Morgan Vance",
      action: "ORGANISATION_INITIALIZED",
      targetType: "ORGANISATION",
      ipAddress: "127.0.0.1",
      previousHash: "GENESIS",
      recordHash: hash1,
    });

    const seedTime2 = new Date(Date.now() - 1000 * 60 * 30).toISOString();
    const record2 = {
      id: "aud_acme_init_2",
      organisationId: "org_acme_corp",
      action: "CREDENTIAL_PROVISIONED",
      targetType: "EVENT_SOURCE",
      targetId: "src_acme_auth",
      createdAt: seedTime2,
      details: { sourceName: "auth-service" },
    };
    const hash2 = computeAuditRecordHash({ ...record2, userId: "usr_admin_morgan", ipAddress: "127.0.0.1" }, hash1);

    this.auditRecords.push({
      ...record2,
      userId: "usr_admin_morgan",
      userName: "Morgan Vance",
      action: "CREDENTIAL_PROVISIONED",
      targetType: "EVENT_SOURCE",
      ipAddress: "127.0.0.1",
      previousHash: hash1,
      recordHash: hash2,
    });

    // 6. Stage 7 Seed: Notification Configurations
    this.notificationConfigs.set("org_acme_corp", {
      id: "cfg_acme_default",
      organisationId: "org_acme_corp",
      channel: "EMAIL",
      enabled: true,
      recipient: "soc-alerts@sentineldesk.internal",
      minSeverity: "HIGH",
      includeMinimal: true,
      createdAt: new Date(Date.now() - 1000 * 60 * 60 * 24).toISOString(),
      updatedAt: new Date(Date.now() - 1000 * 60 * 60 * 24).toISOString(),
    });

    this.notificationConfigs.set("org_cybershield", {
      id: "cfg_cs_default",
      organisationId: "org_cybershield",
      channel: "EMAIL",
      enabled: true,
      recipient: "security-ops@cybershield.logistics",
      minSeverity: "CRITICAL",
      includeMinimal: true,
      createdAt: new Date(Date.now() - 1000 * 60 * 60 * 24).toISOString(),
      updatedAt: new Date(Date.now() - 1000 * 60 * 60 * 24).toISOString(),
    });

    // 7. Stage 7 Seed: Outbound Notification Deliveries
    this.notificationDeliveries.push({
      id: "del_acme_001",
      organisationId: "org_acme_corp",
      alertId: "ALT-2026-001",
      alertTitle: "Multiple Failed Logins Detected",
      channel: "EMAIL",
      recipient: "soc-alerts@sentineldesk.internal",
      subject: "[CRITICAL ALERT] Multiple Failed Logins Detected",
      payloadSnippet:
        "Alert ID: ALT-2026-001 | Severity: CRITICAL | Target: admin@sentineldesk.internal | Source: auth-service | Matched Events: 5 | Console: /alerts?alertId=ALT-2026-001",
      status: "DELIVERED",
      attempts: 1,
      maxAttempts: 3,
      deliveredAt: new Date(Date.now() - 1000 * 60 * 10).toISOString(),
      lastAttemptAt: new Date(Date.now() - 1000 * 60 * 10).toISOString(),
      createdAt: new Date(Date.now() - 1000 * 60 * 10).toISOString(),
    });

    // 8. Stage 7 Seed: Event Sources & Heartbeat Tracking
    // Note: aws-cloudtrail last reported 25 mins ago -> Demonstrates "source stopped reporting" vs "no attacks"
    this.sources.set("src_acme_auth", {
      id: "src_acme_auth",
      organisationId: "org_acme_corp",
      name: "auth-service",
      type: "IDP",
      status: "ACTIVE",
      lastHeartbeat: new Date(Date.now() - 1000 * 60 * 1), // 1 min ago -> HEALTHY
    });

    this.sources.set("src_acme_vpn", {
      id: "src_acme_vpn",
      organisationId: "org_acme_corp",
      name: "vpn-gateway",
      type: "VPN",
      status: "ACTIVE",
      lastHeartbeat: new Date(Date.now() - 1000 * 60 * 4), // 4 mins ago -> HEALTHY
    });

    this.sources.set("src_acme_cloudtrail", {
      id: "src_acme_cloudtrail",
      organisationId: "org_acme_corp",
      name: "aws-cloudtrail",
      type: "CLOUD_TRAIL",
      status: "ACTIVE",
      lastHeartbeat: new Date(Date.now() - 1000 * 60 * 25), // 25 mins ago -> SILENT WARNING!
    });

    this.sources.set("src_cs_fleet", {
      id: "src_cs_fleet",
      organisationId: "org_cybershield",
      name: "fleet-telematics-api",
      type: "IDP",
      status: "ACTIVE",
      lastHeartbeat: new Date(Date.now() - 1000 * 60 * 3),
    });

    // 9. Stage 7 Seed: Baseline Ingestion Error Stats
    this.ingestionErrors.set("org_acme_corp", {
      rateLimited429: 2,
      validationFailed400: 1,
      authFailed401: 0,
      payloadTooLarge413: 0,
      total: 3,
    });

    this.initialized = true;
  }

  // --- EVENTS ---

  addEvent(event: StoredEvent): StoredEvent {
    this.events.unshift(event);
    return event;
  }

  getEvents(
    organisationId: string,
    options?: { severity?: string; source?: string; search?: string; limit?: number }
  ): SecurityEvent[] {
    let list = this.events.filter((e) => e.organisationId === organisationId);

    if (options?.severity && options.severity !== "ALL") {
      list = list.filter((e) => e.severity === options.severity);
    }
    if (options?.source && options.source !== "ALL") {
      list = list.filter((e) => e.eventSource === options.source);
    }
    if (options?.search && options.search.trim() !== "") {
      const q = options.search.toLowerCase();
      list = list.filter(
        (e) =>
          e.account.toLowerCase().includes(q) ||
          e.sourceIp.includes(q) ||
          e.eventType.toLowerCase().includes(q)
      );
    }

    if (options?.limit) {
      list = list.slice(0, options.limit);
    }

    return list;
  }

  findRecentFailedLogins(
    organisationId: string,
    account: string,
    eventSourceId: string,
    windowStart: Date,
    windowEnd: Date
  ): StoredEvent[] {
    const targetAccount = account.toLowerCase().trim();
    return this.events.filter((e) => {
      if (e.organisationId !== organisationId) return false;
      if (e.eventType !== "auth.login.failed") return false;
      if (e.account.toLowerCase().trim() !== targetAccount) return false;
      if (e.eventSourceId !== eventSourceId && e.eventSource !== eventSourceId) return false;

      const eventTime = e.occurredAt.getTime();
      return eventTime >= windowStart.getTime() && eventTime <= windowEnd.getTime();
    });
  }

  linkEventsToAlert(eventIds: string[], alertId: string): void {
    const idSet = new Set(eventIds);
    this.events.forEach((e) => {
      if (idSet.has(e.id)) {
        e.alertId = alertId;
      }
    });
  }

  getEventTimeline(alertId: string, organisationId: string): SecurityEvent[] {
    const alert = this.alerts.find((a) => a.id === alertId && a.organisationId === organisationId);
    if (!alert) return [];

    return this.events
      .filter((e) => {
        if (e.organisationId !== organisationId) return false;
        if (e.alertId === alertId) return true;
        // Also correlate events targeting same account within 1 hour of alert creation
        if (e.account.toLowerCase() === alert.account.toLowerCase()) {
          const diffMs = Math.abs(
            new Date(e.timestamp).getTime() - new Date(alert.createdAt).getTime()
          );
          return diffMs <= 1000 * 60 * 60;
        }
        return false;
      })
      .sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime());
  }

  // --- ALERTS ---

  getAlerts(
    organisationId: string,
    options?: { status?: string; severity?: string; account?: string }
  ): SecurityAlert[] {
    let list = this.alerts.filter((a) => a.organisationId === organisationId);

    if (options?.status && options.status !== "ALL") {
      list = list.filter((a) => a.status === options.status);
    }
    if (options?.severity && options.severity !== "ALL") {
      list = list.filter((a) => a.severity === options.severity);
    }
    if (options?.account && options.account.trim() !== "") {
      const q = options.account.toLowerCase().trim();
      list = list.filter((a) => a.account.toLowerCase().includes(q));
    }

    return list.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
  }

  getAlertById(alertId: string, organisationId: string): SecurityAlert | undefined {
    const alert = this.alerts.find((a) => a.id === alertId && a.organisationId === organisationId);
    if (!alert) return undefined;

    return {
      ...alert,
      notes: this.getNotes(alertId, organisationId),
      events: this.getEventTimeline(alertId, organisationId),
    };
  }

  findOpenAlertForGroup(
    organisationId: string,
    account: string,
    source: string
  ): StoredAlert | undefined {
    const targetAccount = account.toLowerCase().trim();
    const targetSource = source.toLowerCase().trim();

    return this.alerts.find(
      (a) =>
        a.organisationId === organisationId &&
        a.account.toLowerCase().trim() === targetAccount &&
        a.source.toLowerCase().trim() === targetSource &&
        (a.status === "OPEN" || a.status === "INVESTIGATING")
    );
  }

  createAlert(alertData: StoredAlert): StoredAlert {
    this.alerts.unshift(alertData);
    return alertData;
  }

  updateAlert(alertId: string, updates: Partial<StoredAlert>): StoredAlert | undefined {
    const alert = this.alerts.find((a) => a.id === alertId);
    if (!alert) return undefined;

    Object.assign(alert, updates, { updatedAt: new Date().toISOString() });
    return alert;
  }

  // --- INVESTIGATION NOTES ---

  addNote(note: AlertNote, organisationId: string): AlertNote {
    this.notes.unshift({ ...note, organisationId });
    return note;
  }

  getNotes(alertId: string, organisationId: string): AlertNote[] {
    return this.notes
      .filter((n) => n.alertId === alertId && n.organisationId === organisationId)
      .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
  }

  // --- DASHBOARD SUMMARY ---

  getSummary(organisationId: string): DashboardSummary {
    const events = this.events.filter((e) => e.organisationId === organisationId);
    const alerts = this.alerts.filter((a) => a.organisationId === organisationId);

    const openAlerts = alerts.filter((a) => a.status === "OPEN" || a.status === "INVESTIGATING");
    const criticalAlerts = alerts.filter((a) => a.severity === "CRITICAL" && a.status === "OPEN");

    const activeSources = new Set(events.map((e) => e.eventSource)).size;

    const breakdown = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    };

    events.forEach((e) => {
      const key = e.severity.toLowerCase() as keyof typeof breakdown;
      if (key in breakdown) {
        breakdown[key]++;
      }
    });

    return {
      totalEventsCount: events.length,
      openAlertsCount: openAlerts.length,
      criticalIncidentsCount: criticalAlerts.length,
      activeSourcesCount: activeSources || 1,
      severityBreakdown: breakdown,
    };
  }

  // --- APPEND-ONLY TAMPER-EVIDENT AUDIT RECORDS ---

  addAuditRecord(record: StoredAuditRecord): void {
    this.auditRecords.unshift(record);
  }

  getAuditRecords(
    organisationId: string,
    filters?: { action?: string; targetType?: string; userId?: string }
  ): StoredAuditRecord[] {
    let list = this.auditRecords.filter((r) => r.organisationId === organisationId);

    if (filters?.action && filters.action !== "ALL") {
      list = list.filter((r) => r.action === filters.action);
    }
    if (filters?.targetType && filters.targetType !== "ALL") {
      list = list.filter((r) => r.targetType === filters.targetType);
    }
    if (filters?.userId && filters.userId !== "ALL") {
      list = list.filter((r) => r.userId === filters.userId);
    }

    return list.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
  }

  // --- STAGE 7: NOTIFICATION CONFIGURATION & QUEUE ---

  getNotificationConfig(organisationId: string): NotificationConfig {
    const existing = this.notificationConfigs.get(organisationId);
    if (existing) return existing;

    const defaultConfig: NotificationConfig = {
      id: `cfg_${organisationId}`,
      organisationId,
      channel: "EMAIL",
      enabled: true,
      recipient: `soc-alerts@${organisationId.replace("org_", "")}.internal`,
      minSeverity: "HIGH",
      includeMinimal: true,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    this.notificationConfigs.set(organisationId, defaultConfig);
    return defaultConfig;
  }

  saveNotificationConfig(config: NotificationConfig): NotificationConfig {
    this.notificationConfigs.set(config.organisationId, {
      ...config,
      updatedAt: new Date().toISOString(),
    });
    return this.notificationConfigs.get(config.organisationId)!;
  }

  addNotificationDelivery(delivery: NotificationDelivery): NotificationDelivery {
    this.notificationDeliveries.unshift(delivery);
    return delivery;
  }

  getNotificationDeliveries(organisationId: string, limit = 50): NotificationDelivery[] {
    return this.notificationDeliveries
      .filter((d) => d.organisationId === organisationId)
      .slice(0, limit);
  }

  getNotificationDeliveryById(id: string, organisationId: string): NotificationDelivery | undefined {
    return this.notificationDeliveries.find(
      (d) => d.id === id && d.organisationId === organisationId
    );
  }

  updateNotificationDelivery(
    id: string,
    updates: Partial<NotificationDelivery>
  ): NotificationDelivery | undefined {
    const delivery = this.notificationDeliveries.find((d) => d.id === id);
    if (!delivery) return undefined;

    Object.assign(delivery, updates, { lastAttemptAt: new Date().toISOString() });
    return delivery;
  }

  // --- STAGE 7: SOURCES & LIVENESS MONITORING ---

  getSources(organisationId: string) {
    return Array.from(this.sources.values()).filter((s) => s.organisationId === organisationId);
  }

  updateSourceHeartbeat(sourceId: string, timestamp = new Date()): void {
    const source = this.sources.get(sourceId);
    if (source) {
      source.lastHeartbeat = timestamp;
    }
  }

  recordIngestionFailure(organisationId: string, type: "429" | "400" | "401" | "413"): void {
    const current = this.ingestionErrors.get(organisationId) || {
      rateLimited429: 0,
      validationFailed400: 0,
      authFailed401: 0,
      payloadTooLarge413: 0,
      total: 0,
    };

    if (type === "429") current.rateLimited429++;
    if (type === "400") current.validationFailed400++;
    if (type === "401") current.authFailed401++;
    if (type === "413") current.payloadTooLarge413++;
    current.total++;

    this.ingestionErrors.set(organisationId, current);
  }

  getIngestionErrors(organisationId: string) {
    return (
      this.ingestionErrors.get(organisationId) || {
        rateLimited429: 0,
        validationFailed400: 0,
        authFailed401: 0,
        payloadTooLarge413: 0,
        total: 0,
      }
    );
  }

  // --- STAGE 8: BACKUP & DISASTER RECOVERY ---

  exportTenantData(organisationId: string) {
    return {
      events: this.events.filter((e) => e.organisationId === organisationId),
      alerts: this.alerts.filter((a) => a.organisationId === organisationId),
      notes: this.notes.filter((n) => n.organisationId === organisationId),
      auditRecords: this.auditRecords
        .filter((r) => r.organisationId === organisationId)
        .sort((a, b) => new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime()),
      sources: Array.from(this.sources.values()).filter((s) => s.organisationId === organisationId),
      notificationConfig: this.notificationConfigs.get(organisationId) || null,
      notificationDeliveries: this.notificationDeliveries.filter(
        (d) => d.organisationId === organisationId
      ),
    };
  }

  wipeTenantData(organisationId: string): void {
    this.events = this.events.filter((e) => e.organisationId !== organisationId);
    this.alerts = this.alerts.filter((a) => a.organisationId !== organisationId);
    this.notes = this.notes.filter((n) => n.organisationId !== organisationId);
    this.auditRecords = this.auditRecords.filter((r) => r.organisationId !== organisationId);
    this.notificationDeliveries = this.notificationDeliveries.filter(
      (d) => d.organisationId !== organisationId
    );
    this.notificationConfigs.delete(organisationId);

    this.sources.forEach((source, key) => {
      if (source.organisationId === organisationId) {
        this.sources.delete(key);
      }
    });
  }

  restoreTenantData(
    organisationId: string,
    data: {
      events?: StoredEvent[];
      alerts?: StoredAlert[];
      notes?: (AlertNote & { organisationId: string })[];
      auditRecords?: StoredAuditRecord[];
      sources?: Array<{
        id: string;
        organisationId: string;
        name: string;
        type: string;
        status: string;
        lastHeartbeat: Date | string | null;
      }>;
      notificationConfig?: NotificationConfig | null;
      notificationDeliveries?: NotificationDelivery[];
    }
  ): { restoredEvents: number; restoredAlerts: number; restoredAuditRecords: number } {
    this.wipeTenantData(organisationId);

    if (data.events) {
      data.events.forEach((e) => this.events.push({ ...e, organisationId }));
    }
    if (data.alerts) {
      data.alerts.forEach((a) => this.alerts.push({ ...a, organisationId }));
    }
    if (data.notes) {
      data.notes.forEach((n) => this.notes.push({ ...n, organisationId }));
    }
    if (data.auditRecords) {
      data.auditRecords.forEach((r) => this.auditRecords.push({ ...r, organisationId }));
    }
    if (data.sources) {
      data.sources.forEach((s) =>
        this.sources.set(s.id, {
          ...s,
          organisationId,
          lastHeartbeat: s.lastHeartbeat ? new Date(s.lastHeartbeat) : null,
        })
      );
    }
    if (data.notificationConfig) {
      this.notificationConfigs.set(organisationId, {
        ...data.notificationConfig,
        organisationId,
      });
    }
    if (data.notificationDeliveries) {
      data.notificationDeliveries.forEach((d) =>
        this.notificationDeliveries.push({ ...d, organisationId })
      );
    }

    return {
      restoredEvents: data.events?.length ?? 0,
      restoredAlerts: data.alerts?.length ?? 0,
      restoredAuditRecords: data.auditRecords?.length ?? 0,
    };
  }

  // Helper for testing
  resetForTesting(): void {
    this.events = [];
    this.alerts = [];
    this.notes = [];
    this.auditRecords = [];
    this.notificationConfigs.clear();
    this.notificationDeliveries = [];
    this.sources.clear();
    this.ingestionErrors.clear();
    this.initialized = false;
    this.initialize();
  }
}

const globalForMemoryStore = globalThis as unknown as {
  memoryStore: MemoryStore | undefined;
};

export const memoryStore = globalForMemoryStore.memoryStore ?? new MemoryStore();

if (process.env.NODE_ENV !== "production") {
  globalForMemoryStore.memoryStore = memoryStore;
}
