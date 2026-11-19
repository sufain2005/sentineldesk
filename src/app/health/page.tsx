"use client";

import React, { useState, useEffect, useCallback } from "react";
import {
  Server,
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  RefreshCw,
  Bell,
  Mail,
  Shield,
  Database,
  HardDrive,
  RotateCw,
  ExternalLink,
  Info,
  Lock,
} from "lucide-react";
import { useOrganisation } from "@/components/OrganisationProvider";
import {
  SystemHealthMetrics,
  NotificationConfig,
  NotificationDelivery,
  Severity,
} from "@/types/security";

export default function SystemHealthPage() {
  const { currentOrg, currentUser } = useOrganisation();

  const [metrics, setMetrics] = useState<SystemHealthMetrics | null>(null);
  const [config, setConfig] = useState<NotificationConfig | null>(null);
  const [deliveries, setDeliveries] = useState<NotificationDelivery[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Retry state
  const [retryingId, setRetryingId] = useState<string | null>(null);
  const [feedbackMsg, setFeedbackMsg] = useState<{ type: "success" | "error"; text: string } | null>(
    null
  );

  // Config editing state
  const [isEditingConfig, setIsEditingConfig] = useState(false);
  const [configForm, setConfigForm] = useState({
    enabled: true,
    recipient: "",
    minSeverity: "HIGH" as Severity,
  });
  const [savingConfig, setSavingConfig] = useState(false);
  const [configAdminRestricted, setConfigAdminRestricted] = useState(false);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      // 1. Fetch Health Metrics
      const resHealth = await fetch(
        `/api/health?orgId=${currentOrg.id}&userId=${currentUser.id}`
      );
      const dataHealth = await resHealth.json();
      if (dataHealth.success) {
        setMetrics(dataHealth.metrics);
      } else {
        setError(dataHealth.message || "Failed to load system health metrics.");
      }

      // 2. Fetch Notification Deliveries
      const resDeliveries = await fetch(
        `/api/notifications/deliveries?orgId=${currentOrg.id}&userId=${currentUser.id}`
      );
      const dataDeliveries = await resDeliveries.json();
      if (dataDeliveries.success) {
        setDeliveries(dataDeliveries.deliveries);
      }

      // 3. Fetch Notification Config (Admin restricted)
      const resConfig = await fetch(
        `/api/notifications/config?orgId=${currentOrg.id}&userId=${currentUser.id}`
      );
      const dataConfig = await resConfig.json();
      if (dataConfig.success) {
        setConfig(dataConfig.config);
        setConfigForm({
          enabled: dataConfig.config.enabled,
          recipient: dataConfig.config.recipient,
          minSeverity: dataConfig.config.minSeverity,
        });
        setConfigAdminRestricted(false);
      } else if (resConfig.status === 403) {
        setConfigAdminRestricted(true);
      }
    } catch (err: any) {
      setError(err?.message || "Network error loading system health telemetry.");
    } finally {
      setLoading(false);
    }
  }, [currentOrg.id, currentUser.id]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleRetryDelivery = async (deliveryId: string) => {
    setRetryingId(deliveryId);
    setFeedbackMsg(null);
    try {
      const res = await fetch("/api/notifications/retry", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          orgId: currentOrg.id,
          userId: currentUser.id,
          deliveryId,
        }),
      });

      const data = await res.json();
      if (data.success) {
        setDeliveries((prev) =>
          prev.map((d) => (d.id === deliveryId ? data.delivery : d))
        );
        setFeedbackMsg({
          type: "success",
          text: `Notification retry successful! Status: ${data.delivery.status} (Attempt ${data.delivery.attempts}/${data.delivery.maxAttempts}).`,
        });
      } else {
        setFeedbackMsg({
          type: "error",
          text: data.message || "Retry failed.",
        });
      }
    } catch (err: any) {
      setFeedbackMsg({
        type: "error",
        text: err?.message || "Failed to initiate retry.",
      });
    } finally {
      setRetryingId(null);
    }
  };

  const handleSaveConfig = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingConfig(true);
    setFeedbackMsg(null);
    try {
      const res = await fetch("/api/notifications/config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          orgId: currentOrg.id,
          userId: currentUser.id,
          updates: configForm,
        }),
      });

      const data = await res.json();
      if (data.success) {
        setConfig(data.config);
        setIsEditingConfig(false);
        setFeedbackMsg({
          type: "success",
          text: "Notification configuration updated and sealed into tamper-evident audit history.",
        });
      } else {
        setFeedbackMsg({
          type: "error",
          text: data.message || "Failed to update notification settings.",
        });
      }
    } catch (err: any) {
      setFeedbackMsg({
        type: "error",
        text: err?.message || "Network error updating notification settings.",
      });
    } finally {
      setSavingConfig(false);
    }
  };

  // Find any silent sources for the prominent warning banner
  const silentSources = metrics?.sourceLiveness.sources.filter((s) => s.isSilent) || [];

  return (
    <div className="space-y-6 pb-12">
      {/* Top Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 border-b border-border pb-5">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-2xl font-bold tracking-tight text-foreground">
              System Health & Monitoring
            </h1>
          </div>
          <p className="text-sm text-muted-foreground mt-1">
            Real-time telemetry liveness, ingestion delay percentiles, database health, and
            outbound alert delivery monitoring.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <div className="text-xs text-muted-foreground hidden sm:block text-right">
            <div>Scope: <strong className="text-foreground">{currentOrg.name}</strong></div>
            {metrics && (
              <div>Last sampled: {new Date(metrics.generatedAt).toLocaleTimeString()}</div>
            )}
          </div>
          <button
            onClick={loadData}
            disabled={loading}
            className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium rounded-lg bg-secondary text-foreground hover:bg-secondary/80 border border-border transition-colors disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh Telemetry
          </button>
        </div>
      </div>

      {/* Global Feedback Message */}
      {feedbackMsg && (
        <div
          className={`p-3.5 rounded-lg border text-xs flex items-center justify-between ${
            feedbackMsg.type === "success"
              ? "bg-emerald-500/10 border-emerald-500/20 text-emerald-400"
              : "bg-red-500/10 border-red-500/20 text-red-400"
          }`}
        >
          <div className="flex items-center gap-2">
            {feedbackMsg.type === "success" ? (
              <CheckCircle2 className="w-4 h-4 shrink-0" />
            ) : (
              <AlertTriangle className="w-4 h-4 shrink-0" />
            )}
            <span>{feedbackMsg.text}</span>
          </div>
          <button
            onClick={() => setFeedbackMsg(null)}
            className="text-muted-foreground hover:text-foreground text-xs"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* CRITICAL SOC WARNING: Silent Source Detection */}
      {silentSources.length > 0 && (
        <div className="p-4 rounded-xl border border-amber-500/30 bg-amber-500/10 text-amber-200 shadow-sm space-y-2">
          <div className="flex items-start gap-3">
            <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
            <div className="space-y-1">
              <h3 className="text-sm font-semibold text-amber-300">
                Telemetry Liveness Alert: {silentSources.length} Event Source(s) Stopped Reporting
              </h3>
              <p className="text-xs text-amber-200/90 leading-relaxed">
                <strong>CRITICAL SOC PRINCIPLE:</strong> Distinguish &quot;no suspicious events&quot; from &quot;the
                source stopped reporting.&quot; An absence of alerts does NOT mean your systems are secure—it can
                indicate network disconnection, daemon crashes, or an attacker killing the telemetry agent.
              </p>
              <div className="pt-2 flex flex-wrap gap-2">
                {silentSources.map((s) => (
                  <span
                    key={s.id}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-amber-500/20 border border-amber-500/40 text-xs font-mono text-amber-200"
                  >
                    <Clock className="w-3 h-3 text-amber-400" />
                    <strong>{s.name}</strong>: Silent for {s.silenceDurationMinutes}m
                  </span>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* 4 Core Health Metric Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* Processing Delay */}
        <div className="p-4 rounded-xl border border-border bg-card text-card-foreground shadow-sm space-y-2">
          <div className="flex items-center justify-between text-muted-foreground">
            <span className="text-xs font-medium">Processing Delay</span>
            <Activity className="w-4 h-4 text-blue-400" />
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-2xl font-bold font-mono text-foreground">
              {metrics ? `${metrics.processingDelay.medianMs}ms` : "..."}
            </span>
            <span className="text-xs text-muted-foreground font-mono">
              (p95: {metrics ? `${metrics.processingDelay.p95Ms}ms` : "..."})
            </span>
          </div>
          <div className="flex items-center justify-between text-xs pt-1 border-t border-border/50">
            <span className="text-muted-foreground">Max Lag: {metrics?.processingDelay.maxMs ?? 0}ms</span>
            <span
              className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                metrics?.processingDelay.status === "HEALTHY"
                  ? "bg-emerald-500/10 text-emerald-400"
                  : "bg-amber-500/10 text-amber-400"
              }`}
            >
              {metrics?.processingDelay.status ?? "ANALYZING"}
            </span>
          </div>
        </div>

        {/* Database Latency */}
        <div className="p-4 rounded-xl border border-border bg-card text-card-foreground shadow-sm space-y-2">
          <div className="flex items-center justify-between text-muted-foreground">
            <span className="text-xs font-medium">Database Health</span>
            <Database className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-2xl font-bold font-mono text-foreground">
              {metrics ? `${metrics.databaseHealth.latencyMs}ms` : "..."}
            </span>
            <span className="text-xs text-muted-foreground">ping latency</span>
          </div>
          <div className="flex items-center justify-between text-xs pt-1 border-t border-border/50">
            <span className="text-muted-foreground font-mono text-[11px]">
              {metrics?.databaseHealth.mode === "POSTGRESQL" ? "PostgreSQL" : "In-Memory Store"}
            </span>
            <span className="px-1.5 py-0.5 rounded text-[10px] font-semibold bg-emerald-500/10 text-emerald-400">
              {metrics?.databaseHealth.status ?? "ONLINE"}
            </span>
          </div>
        </div>

        {/* Ingestion Errors */}
        <div className="p-4 rounded-xl border border-border bg-card text-card-foreground shadow-sm space-y-2">
          <div className="flex items-center justify-between text-muted-foreground">
            <span className="text-xs font-medium">Rejected Ingestions</span>
            <AlertTriangle className="w-4 h-4 text-amber-400" />
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-2xl font-bold font-mono text-foreground">
              {metrics?.ingestionErrors.total ?? 0}
            </span>
            <span className="text-xs text-muted-foreground">total blocked</span>
          </div>
          <div className="flex items-center justify-between text-[11px] text-muted-foreground pt-1 border-t border-border/50 font-mono">
            <span>429: {metrics?.ingestionErrors.rateLimited429 ?? 0}</span>
            <span>400: {metrics?.ingestionErrors.validationFailed400 ?? 0}</span>
            <span>401: {metrics?.ingestionErrors.authFailed401 ?? 0}</span>
            <span>413: {metrics?.ingestionErrors.payloadTooLarge413 ?? 0}</span>
          </div>
        </div>

        {/* Storage Metrics */}
        <div className="p-4 rounded-xl border border-border bg-card text-card-foreground shadow-sm space-y-2">
          <div className="flex items-center justify-between text-muted-foreground">
            <span className="text-xs font-medium">Storage Estimation</span>
            <HardDrive className="w-4 h-4 text-purple-400" />
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-2xl font-bold font-mono text-foreground">
              {metrics?.storageUsage.formattedSize ?? "0 B"}
            </span>
            <span className="text-xs text-muted-foreground">estimated</span>
          </div>
          <div className="flex items-center justify-between text-xs pt-1 border-t border-border/50 text-muted-foreground">
            <span>{metrics?.storageUsage.totalEvents ?? 0} events</span>
            <span>{metrics?.storageUsage.totalAlerts ?? 0} alerts</span>
            <span>{metrics?.storageUsage.totalAuditRecords ?? 0} audit</span>
          </div>
        </div>
      </div>

      {/* Source Liveness & Telemetry Heartbeat Table */}
      <div className="rounded-xl border border-border bg-card text-card-foreground shadow-sm overflow-hidden">
        <div className="px-5 py-4 border-b border-border flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Server className="w-4 h-4 text-primary" />
            <h2 className="text-sm font-semibold">Event Source Liveness Console</h2>
          </div>
          <div className="flex items-center gap-2 text-xs">
            <span className="inline-flex items-center gap-1 text-emerald-400">
              <span className="w-2 h-2 rounded-full bg-emerald-400"></span>
              {metrics?.sourceLiveness.activeSources ?? 0} Active
            </span>
            <span className="inline-flex items-center gap-1 text-amber-400 ml-2">
              <span className="w-2 h-2 rounded-full bg-amber-400"></span>
              {metrics?.sourceLiveness.silentSources ?? 0} Silent Warning
            </span>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-muted/40 text-muted-foreground border-b border-border font-medium">
              <tr>
                <th className="px-5 py-3">Source Name</th>
                <th className="px-5 py-3">Type</th>
                <th className="px-5 py-3">Liveness Status</th>
                <th className="px-5 py-3">Last Heartbeat</th>
                <th className="px-5 py-3">Elapsed Silence</th>
                <th className="px-5 py-3">Diagnostic Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border font-mono">
              {metrics?.sourceLiveness.sources.map((src) => (
                <tr key={src.id} className="hover:bg-muted/20 transition-colors">
                  <td className="px-5 py-3.5 font-semibold text-foreground">{src.name}</td>
                  <td className="px-5 py-3.5 text-muted-foreground">{src.type}</td>
                  <td className="px-5 py-3.5">
                    {src.status === "ACTIVE" ? (
                      <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[11px] font-semibold bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                        <CheckCircle2 className="w-3 h-3" />
                        ACTIVE
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[11px] font-semibold bg-amber-500/10 text-amber-400 border border-amber-500/20">
                        <AlertTriangle className="w-3 h-3" />
                        SILENT WARNING
                      </span>
                    )}
                  </td>
                  <td className="px-5 py-3.5 text-muted-foreground">
                    {src.lastHeartbeat
                      ? new Date(src.lastHeartbeat).toLocaleTimeString()
                      : "Never"}
                  </td>
                  <td className="px-5 py-3.5">
                    <span
                      className={
                        src.silenceDurationMinutes >= 15
                          ? "text-amber-400 font-bold"
                          : "text-muted-foreground"
                      }
                    >
                      {src.silenceDurationMinutes === 0
                        ? "< 1 min"
                        : `${src.silenceDurationMinutes} mins`}
                    </span>
                  </td>
                  <td className="px-5 py-3.5 font-sans text-xs text-muted-foreground">
                    {src.message}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Two Column Grid: Notification Config (Admin) & Outbound Queue */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left Column: Notification Configuration */}
        <div className="lg:col-span-1 rounded-xl border border-border bg-card text-card-foreground shadow-sm p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-border pb-3">
            <div className="flex items-center gap-2">
              <Bell className="w-4 h-4 text-primary" />
              <h2 className="text-sm font-semibold">Alert Dispatch Settings</h2>
            </div>
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-semibold bg-primary/10 text-primary border border-primary/20">
              <Lock className="w-2.5 h-2.5" />
              ADMIN ONLY
            </span>
          </div>

          {configAdminRestricted ? (
            <div className="p-4 rounded-lg bg-muted/40 border border-border text-xs text-muted-foreground space-y-2">
              <div className="flex items-center gap-2 text-foreground font-medium">
                <Shield className="w-4 h-4 text-amber-400" />
                Administrative Permission Required
              </div>
              <p>
                Only organization administrators are authorized to modify notification dispatch
                recipients or severity thresholds. Scoped to role <strong>ADMIN</strong>.
              </p>
            </div>
          ) : config ? (
            <div className="space-y-4 text-xs">
              {!isEditingConfig ? (
                <>
                  <div className="space-y-2.5">
                    <div className="flex items-center justify-between">
                      <span className="text-muted-foreground">Primary Channel:</span>
                      <span className="font-semibold text-foreground font-mono flex items-center gap-1">
                        <Mail className="w-3.5 h-3.5 text-blue-400" />
                        {config.channel}
                      </span>
                    </div>

                    <div className="flex items-center justify-between">
                      <span className="text-muted-foreground">Dispatch Status:</span>
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                          config.enabled
                            ? "bg-emerald-500/10 text-emerald-400"
                            : "bg-red-500/10 text-red-400"
                        }`}
                      >
                        {config.enabled ? "ENABLED" : "DISABLED"}
                      </span>
                    </div>

                    <div className="flex flex-col gap-1">
                      <span className="text-muted-foreground">Recipient Email:</span>
                      <span className="font-mono text-foreground bg-muted/50 p-2 rounded border border-border break-all">
                        {config.recipient}
                      </span>
                    </div>

                    <div className="flex items-center justify-between">
                      <span className="text-muted-foreground">Minimum Severity:</span>
                      <span className="font-semibold px-2 py-0.5 rounded bg-red-500/10 text-red-400 border border-red-500/20 font-mono">
                        {config.minSeverity}
                      </span>
                    </div>

                    <div className="p-2.5 rounded bg-blue-500/10 border border-blue-500/20 text-blue-300 text-[11px] space-y-1">
                      <div className="font-semibold flex items-center gap-1">
                        <Info className="w-3 h-3 text-blue-400" />
                        Minimal Sensitive Detail
                      </div>
                      <p className="text-blue-300/80 leading-relaxed">
                        Credentials, cleartext passwords, and raw packets are automatically
                        redacted. Notifications link analysts to the authenticated console.
                      </p>
                    </div>
                  </div>

                  <button
                    onClick={() => setIsEditingConfig(true)}
                    className="w-full mt-2 px-3 py-2 text-xs font-medium rounded-lg bg-primary text-primary-foreground hover:bg-primary/90 transition-colors"
                  >
                    Edit Notification Rules
                  </button>
                </>
              ) : (
                <form onSubmit={handleSaveConfig} className="space-y-3">
                  <div className="space-y-1">
                    <label className="text-muted-foreground font-medium">Notification Channel</label>
                    <input
                      type="text"
                      disabled
                      value="EMAIL (Secure SOC Dispatcher)"
                      className="w-full bg-muted/40 border border-border rounded px-2.5 py-1.5 text-xs text-muted-foreground cursor-not-allowed"
                    />
                  </div>

                  <div className="space-y-1">
                    <label className="text-muted-foreground font-medium">Recipient Email</label>
                    <input
                      type="email"
                      required
                      value={configForm.recipient}
                      onChange={(e) => setConfigForm({ ...configForm, recipient: e.target.value })}
                      className="w-full bg-background border border-border rounded px-2.5 py-1.5 text-xs text-foreground focus:outline-none focus:ring-1 focus:ring-primary"
                    />
                  </div>

                  <div className="space-y-1">
                    <label className="text-muted-foreground font-medium">Minimum Severity Threshold</label>
                    <select
                      value={configForm.minSeverity}
                      onChange={(e) =>
                        setConfigForm({
                          ...configForm,
                          minSeverity: e.target.value as Severity,
                        })
                      }
                      className="w-full bg-background border border-border rounded px-2.5 py-1.5 text-xs text-foreground focus:outline-none focus:ring-1 focus:ring-primary"
                    >
                      <option value="CRITICAL">CRITICAL (Burst & System Breaches only)</option>
                      <option value="HIGH">HIGH (High & Critical Alerts)</option>
                      <option value="MEDIUM">MEDIUM (Medium, High & Critical)</option>
                    </select>
                  </div>

                  <div className="flex items-center gap-2 pt-1">
                    <input
                      type="checkbox"
                      id="enabledToggle"
                      checked={configForm.enabled}
                      onChange={(e) => setConfigForm({ ...configForm, enabled: e.target.checked })}
                      className="rounded border-border text-primary focus:ring-primary"
                    />
                    <label htmlFor="enabledToggle" className="text-xs text-foreground">
                      Dispatch alert notifications active
                    </label>
                  </div>

                  <div className="flex items-center gap-2 pt-2">
                    <button
                      type="button"
                      onClick={() => setIsEditingConfig(false)}
                      className="flex-1 px-3 py-1.5 text-xs rounded border border-border text-muted-foreground hover:bg-muted/50"
                    >
                      Cancel
                    </button>
                    <button
                      type="submit"
                      disabled={savingConfig}
                      className="flex-1 px-3 py-1.5 text-xs font-medium rounded bg-primary text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
                    >
                      {savingConfig ? "Saving..." : "Save Settings"}
                    </button>
                  </div>
                </form>
              )}
            </div>
          ) : (
            <div className="text-xs text-muted-foreground">Loading configuration...</div>
          )}
        </div>

        {/* Right Column: Outbound Notification Queue & Delivery Status */}
        <div className="lg:col-span-2 rounded-xl border border-border bg-card text-card-foreground shadow-sm flex flex-col overflow-hidden">
          <div className="px-5 py-4 border-b border-border flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Mail className="w-4 h-4 text-primary" />
              <h2 className="text-sm font-semibold">Outbound Notification Delivery Queue</h2>
            </div>
            <span className="text-xs text-muted-foreground">
              {deliveries.length} total deliveries
            </span>
          </div>

          <div className="overflow-x-auto flex-1">
            {deliveries.length === 0 ? (
              <div className="p-8 text-center text-xs text-muted-foreground space-y-1">
                <CheckCircle2 className="w-6 h-6 text-emerald-400 mx-auto" />
                <p className="text-foreground font-medium">No recent notification deliveries</p>
                <p>New CRITICAL or HIGH alerts will dispatch notifications to the configured recipient.</p>
              </div>
            ) : (
              <table className="w-full text-left text-xs">
                <thead className="bg-muted/40 text-muted-foreground border-b border-border font-medium">
                  <tr>
                    <th className="px-4 py-3">Alert / Subject</th>
                    <th className="px-4 py-3">Recipient</th>
                    <th className="px-4 py-3">Minimal Snippet</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3">Attempts</th>
                    <th className="px-4 py-3 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {deliveries.map((del) => (
                    <tr key={del.id} className="hover:bg-muted/20 transition-colors">
                      <td className="px-4 py-3 font-medium text-foreground max-w-[200px] truncate">
                        <div>{del.subject}</div>
                        <div className="text-[11px] text-muted-foreground font-mono">{del.alertId}</div>
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] text-muted-foreground">
                        {del.recipient}
                      </td>
                      <td className="px-4 py-3 max-w-[220px]">
                        <span
                          className="font-mono text-[10px] text-muted-foreground block truncate"
                          title={del.payloadSnippet}
                        >
                          {del.payloadSnippet}
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        {del.status === "DELIVERED" && (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-semibold bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                            <CheckCircle2 className="w-2.5 h-2.5" />
                            DELIVERED
                          </span>
                        )}
                        {del.status === "RETRYING" && (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-semibold bg-amber-500/10 text-amber-400 border border-amber-500/20">
                            <RotateCw className="w-2.5 h-2.5" />
                            RETRYING
                          </span>
                        )}
                        {del.status === "FAILED" && (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-semibold bg-red-500/10 text-red-400 border border-red-500/20">
                            <AlertTriangle className="w-2.5 h-2.5" />
                            FAILED
                          </span>
                        )}
                        {del.status === "PENDING" && (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-semibold bg-blue-500/10 text-blue-400 border border-blue-500/20">
                            <Clock className="w-2.5 h-2.5" />
                            PENDING
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] text-muted-foreground">
                        {del.attempts}/{del.maxAttempts}
                      </td>
                      <td className="px-4 py-3 text-right">
                        {del.status !== "DELIVERED" ? (
                          <button
                            onClick={() => handleRetryDelivery(del.id)}
                            disabled={retryingId === del.id}
                            className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium rounded bg-secondary text-foreground hover:bg-secondary/80 border border-border disabled:opacity-50"
                          >
                            <RotateCw
                              className={`w-3 h-3 ${retryingId === del.id ? "animate-spin" : ""}`}
                            />
                            Retry
                          </button>
                        ) : (
                          <span className="text-[11px] text-emerald-500/70">Delivered</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
