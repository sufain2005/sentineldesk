"use client";

import React, { useState, useEffect, useCallback } from "react";
import Link from "next/link";
import {
  AlertTriangle,
  ArrowLeft,
  RefreshCw,
  ShieldAlert,
  Flame,
  CheckCircle2,
  Clock,
  Search,
  Filter,
  Layers,
  ChevronDown,
  ChevronUp,
  Terminal,
  Zap,
  UserCheck,
  MessageSquare,
  FileText,
  RotateCcw,
  Check,
  Send,
  Calendar,
  ShieldCheck,
  ArrowRight,
  X,
  Sparkles,
} from "lucide-react";
import { StatusBanner } from "@/components/StatusBanner";
import { SeverityBadge } from "@/components/SeverityBadge";
import { LoadingSkeleton } from "@/components/LoadingSkeleton";
import { EmptyState } from "@/components/EmptyState";
import { ErrorState } from "@/components/ErrorState";
import { useOrganisation } from "@/components/OrganisationProvider";
import {
  SecurityAlert,
  Severity,
  AlertStatus,
  ResolutionReason,
  AlertNote,
  SecurityEvent,
} from "@/types/security";
import { formatRelativeTime } from "@/lib/utils";

export default function AlertsPage() {
  const { currentOrg, currentUser } = useOrganisation();

  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [isLiveDb, setIsLiveDb] = useState(false);

  // Filters
  const [statusFilter, setStatusFilter] = useState<string>("ALL");
  const [severityFilter, setSeverityFilter] = useState<string>("ALL");
  const [searchQuery, setSearchQuery] = useState<string>("");

  // Threat Simulator state
  const [simAccount, setSimAccount] = useState("admin@sentineldesk.internal");
  const [simSource, setSimSource] = useState("auth-service");
  const [simulating, setSimulating] = useState(false);
  const [simResult, setSimResult] = useState<any>(null);

  // Expanded details map
  const [expandedAlerts, setExpandedAlerts] = useState<Record<string, boolean>>({});

  // Active Triage Modal / Drawer state
  const [triageAlert, setTriageAlert] = useState<SecurityAlert | null>(null);
  const [triageNotes, setTriageNotes] = useState<AlertNote[]>([]);
  const [triageTimeline, setTriageTimeline] = useState<SecurityEvent[]>([]);
  const [triageFirewallDecisions, setTriageFirewallDecisions] = useState<
    Array<{
      id: string;
      ipAddress: string;
      action: string;
      outcome: string;
      scoreAfter: number;
      path: string;
      decidedAt: string;
    }>
  >([]);
  const [newNoteContent, setNewNoteContent] = useState("");
  const [submittingNote, setSubmittingNote] = useState(false);

  // Resolution Modal State
  const [resolveModalOpen, setResolveModalOpen] = useState(false);
  const [resolvingAlert, setResolvingAlert] = useState<SecurityAlert | null>(null);
  const [resolutionReason, setResolutionReason] = useState<ResolutionReason>("CONFIRMED_INCIDENT");
  const [resolutionNotes, setResolutionNotes] = useState("");
  const [isResolving, setIsResolving] = useState(false);
  const [resolutionError, setResolutionError] = useState<string | null>(null);
  const [actionSuccessToast, setActionSuccessToast] = useState<string | null>(null);

  // Reopen Modal State
  const [reopenModalOpen, setReopenModalOpen] = useState(false);
  const [reopenReason, setReopenReason] = useState("");

  // Optional Advisory AI Triage State (off by default via AI_TRIAGE_ENABLED)
  const [aiTriageLoading, setAiTriageLoading] = useState(false);
  const [aiTriageError, setAiTriageError] = useState<string | null>(null);
  const [aiTriageResult, setAiTriageResult] = useState<{
    whatHappened: string;
    likelyAttackType: string;
    confidence: string;
    recommendedActions: string[];
    label: string;
  } | null>(null);

  const handleRunAiTriage = async () => {
    if (!triageAlert) return;
    setAiTriageLoading(true);
    setAiTriageError(null);
    try {
      const res = await fetch(`/api/alerts/${triageAlert.id}/ai-triage`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-sentinel-csrf": "1" },
        body: JSON.stringify({}),
      });
      const data = await res.json();
      if (!res.ok) {
        setAiTriageError(data.message || data.error || "AI triage unavailable.");
      } else {
        setAiTriageResult(data.triage);
      }
    } catch {
      setAiTriageError("Failed to contact AI triage service.");
    } finally {
      setAiTriageLoading(false);
    }
  };

  const handleProposeQuickAction = async (actionType: "BLOCK_IP" | "NOTIFY") => {
    if (!triageAlert) return;
    const extractedIp = triageAlert.account.startsWith("ip:")
      ? triageAlert.account.slice(3)
      : triageTimeline[0]?.sourceIp || "";
    const target = actionType === "BLOCK_IP" ? extractedIp : triageAlert.account;
    if (!target) {
      setActionSuccessToast("No public IP target found on this alert — propose manually on /responses.");
      return;
    }
    const res = await fetch("/api/responses", {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-sentinel-csrf": "1" },
      body: JSON.stringify({
        actionType,
        target,
        alertId: triageAlert.id,
        reason: `Proposed from incident ${triageAlert.id}: ${triageAlert.title}`,
      }),
    });
    const d = await res.json();
    if (res.ok) {
      setActionSuccessToast(`SOAR action proposed (${d.action.actionType} -> ${d.action.target}). Review in /responses.`);
    } else {
      setActionSuccessToast(`Action rejected: ${d.error || "failed safety check"}`);
    }
  };

  const toggleExpand = (id: string) => {
    setExpandedAlerts((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const fetchAlerts = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({
        orgId: currentOrg.id,
        userId: currentUser.id,
        status: statusFilter,
        severity: severityFilter,
      });

      if (searchQuery.trim()) {
        params.append("account", searchQuery.trim());
      }

      const res = await fetch(`/api/alerts?${params.toString()}`);
      if (!res.ok) {
        throw new Error(`Failed to load alerts: HTTP ${res.status}`);
      }

      const json = await res.json();
      setAlerts(json.alerts || []);
      setIsLiveDb(Boolean(json.isLiveDatabase));
    } catch (err: any) {
      setError(err.message || "Failed to load alerts.");
    } finally {
      setLoading(false);
    }
  }, [currentOrg.id, currentUser.id, statusFilter, severityFilter, searchQuery]);

  useEffect(() => {
    fetchAlerts();
  }, [fetchAlerts]);

  // Open incident triage view (supports deep links from /firewall?alertId=...)
  const openTriage = useCallback(
    async (alert: SecurityAlert) => {
      setTriageAlert(alert);
      setTriageFirewallDecisions([]);
      try {
        const res = await fetch(`/api/alerts/${alert.id}?orgId=${currentOrg.id}&userId=${currentUser.id}`);
        if (res.ok) {
          const data = await res.json();
          if (data.alert) {
            setTriageAlert(data.alert);
            setTriageNotes(data.alert.notes || []);
            setTriageTimeline(data.alert.events || []);
            setTriageFirewallDecisions(data.alert.linkedFirewallDecisions || []);
          }
        }
      } catch (err) {
        console.error("Failed to load incident details", err);
      }
    },
    [currentOrg.id, currentUser.id]
  );

  useEffect(() => {
    if (typeof window === "undefined") return;
    const alertIdParam = new URLSearchParams(window.location.search).get("alertId");
    if (!alertIdParam) return;
    void fetch(`/api/alerts/${encodeURIComponent(alertIdParam)}?orgId=${currentOrg.id}&userId=${currentUser.id}`)
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (data?.alert) {
          setTriageAlert(data.alert);
          setTriageNotes(data.alert.notes || []);
          setTriageTimeline(data.alert.events || []);
          setTriageFirewallDecisions(data.alert.linkedFirewallDecisions || []);
        }
      })
      .catch(() => {});
  }, [currentOrg.id, currentUser.id]);

  const openResolveModal = (alert: SecurityAlert) => {
    setResolvingAlert(alert);
    setResolutionReason("CONFIRMED_INCIDENT");
    setResolutionNotes("");
    setResolutionError(null);
    setResolveModalOpen(true);
  };

  // Status transition handler
  const handleTransitionStatus = async (
    newStatus: AlertStatus,
    extra?: { resolutionReason?: ResolutionReason; resolutionNotes?: string; reopenReason?: string }
  ) => {
    const targetAlert = resolvingAlert || triageAlert || (alerts.length > 0 ? alerts[0] : null);
    if (!targetAlert) {
      setResolveModalOpen(false);
      return;
    }

    setIsResolving(true);
    setResolutionError(null);

    try {
      const res = await fetch(`/api/alerts/${targetAlert.id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "transition_status",
          orgId: currentOrg.id,
          userId: currentUser.id,
          userName: currentUser.name,
          newStatus,
          ...extra,
        }),
      });

      const data = await res.json();

      if (!res.ok) {
        throw new Error(data.message || data.error || "Status transition failed");
      }

      setTriageAlert(null); // Close investigation modal so user sees updated list
      setResolvingAlert(null);
      setResolveModalOpen(false);
      setReopenModalOpen(false);
      setResolutionNotes("");
      setReopenReason("");

      // Switch filter to ALL so the resolved alert remains visible
      if (statusFilter !== "ALL" && newStatus === "RESOLVED") {
        setStatusFilter("ALL");
      }

      setActionSuccessToast(
        newStatus === "RESOLVED"
          ? `✓ Case ${targetAlert.id} marked as RESOLVED (${extra?.resolutionReason || "Confirmed"}). Documented in protected audit history.`
          : `✓ Case ${targetAlert.id} status updated to ${newStatus}.`
      );
      setTimeout(() => setActionSuccessToast(null), 5000);

      await fetchAlerts();
    } catch (err: any) {
      setResolutionError(err.message || "Failed to update incident.");
    } finally {
      setIsResolving(false);
    }
  };

  // Assignee change handler
  const handleAssignChange = async (assigneeId: string) => {
    if (!triageAlert) return;
    const assigneeName =
      assigneeId === "usr_analyst_alex"
        ? "Alex Chen"
        : assigneeId === "usr_admin_morgan"
        ? "Morgan Vance"
        : null;

    try {
      const res = await fetch(`/api/alerts/${triageAlert.id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "assign",
          orgId: currentOrg.id,
          userId: currentUser.id,
          userName: currentUser.name,
          assigneeId: assigneeId === "unassigned" ? null : assigneeId,
          assigneeName,
        }),
      });

      const data = await res.json();
      if (res.ok) {
        setTriageAlert(data.alert);
        await fetchAlerts();
      }
    } catch (err) {
      console.error("Assign error", err);
    }
  };

  // Severity change handler
  const handleSeverityChange = async (newSeverity: Severity) => {
    if (!triageAlert) return;
    try {
      const res = await fetch(`/api/alerts/${triageAlert.id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "priority",
          orgId: currentOrg.id,
          userId: currentUser.id,
          userName: currentUser.name,
          newSeverity,
        }),
      });

      const data = await res.json();
      if (res.ok) {
        setTriageAlert(data.alert);
        await fetchAlerts();
      }
    } catch (err) {
      console.error("Priority change error", err);
    }
  };

  // Add investigation note
  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!triageAlert || !newNoteContent.trim()) return;

    setSubmittingNote(true);
    try {
      const res = await fetch(`/api/alerts/${triageAlert.id}/notes`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          orgId: currentOrg.id,
          content: newNoteContent.trim(),
          userId: currentUser.id,
          userName: currentUser.name,
        }),
      });

      if (res.ok) {
        const data = await res.json();
        setTriageNotes([data.note, ...triageNotes]);
        setNewNoteContent("");
      }
    } catch (err) {
      console.error("Add note error", err);
    } finally {
      setSubmittingNote(false);
    }
  };

  // Simulation handler
  const runSimulation = async (burstCount: number, action = "simulate") => {
    setSimulating(true);
    setSimResult(null);

    try {
      const res = await fetch("/api/alerts/simulate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          orgId: currentOrg.id,
          account: simAccount,
          sourceName: simSource,
          burstCount,
          action,
          userId: currentUser.id,
        }),
      });

      const data = await res.json();
      setSimResult(data);
      await fetchAlerts();
    } catch (err: any) {
      setSimResult({ success: false, error: err.message || "Simulation failed." });
    } finally {
      setSimulating(false);
    }
  };

  // Metrics computation
  const totalAlerts = alerts.length;
  const openAlerts = alerts.filter((a) => a.status === "OPEN").length;
  const investigatingAlerts = alerts.filter((a) => a.status === "INVESTIGATING").length;
  const resolvedAlerts = alerts.filter((a) => a.status === "RESOLVED").length;
  const criticalAlerts = alerts.filter((a) => a.severity === "CRITICAL").length;

  return (
    <div className="space-y-6">
      <StatusBanner statusText="Incident Management & Protected Audit History Active" />

      {/* Real-time Incident Action Notification */}
      {actionSuccessToast && (
        <div className="p-3.5 rounded-xl bg-emerald-600 text-white text-xs font-semibold flex items-center justify-between shadow-lg transition-all">
          <div className="flex items-center gap-2.5">
            <CheckCircle2 className="w-4 h-4 text-emerald-200 shrink-0" />
            <span>{actionSuccessToast}</span>
          </div>
          <button
            type="button"
            onClick={() => setActionSuccessToast(null)}
            className="text-emerald-200 hover:text-white font-bold ml-2 cursor-pointer"
          >
            ✕
          </button>
        </div>
      )}

      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-slate-200 dark:border-slate-800/80">
        <div>
          <div className="flex items-center gap-2">
            <span className="p-1.5 rounded-lg bg-rose-50 dark:bg-rose-500/10 text-rose-600 dark:text-rose-400 border border-rose-200 dark:border-rose-500/20">
              <ShieldAlert className="w-4 h-4" />
            </span>
            <h2 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
              Incident Alert Queue &amp; Case Management
            </h2>
          </div>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Investigate threats, assign analysts, document findings with notes, and manage case resolution with protected audit history.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <Link
            href="/audit"
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-50 hover:bg-emerald-100 dark:bg-emerald-950/40 dark:hover:bg-emerald-900/40 text-emerald-700 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-800 text-xs font-semibold transition shadow-xs"
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>Audit History</span>
          </Link>

          <button
            onClick={() => fetchAlerts()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white hover:bg-slate-50 border border-slate-200 dark:bg-slate-900 dark:hover:bg-slate-800 dark:border-slate-800 text-xs text-slate-700 dark:text-slate-300 font-medium transition shadow-xs disabled:opacity-50 cursor-pointer"
            title="Refresh alerts"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            <span>Refresh</span>
          </button>

          <Link
            href="/events"
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white hover:bg-slate-50 border border-slate-200 dark:bg-slate-900 dark:hover:bg-slate-800 dark:border-slate-800 text-xs text-slate-700 dark:text-slate-300 font-medium transition shadow-xs"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Events Stream</span>
          </Link>
        </div>
      </div>

      {/* KPI Metric Summary Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
        <div className="p-3.5 rounded-xl bg-white dark:bg-slate-900/60 border border-slate-200 dark:border-slate-800/80 shadow-xs">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">Total Alerts</p>
          <p className="text-2xl font-bold text-slate-900 dark:text-white mt-1">{totalAlerts}</p>
        </div>
        <div className="p-3.5 rounded-xl bg-white dark:bg-slate-900/60 border border-rose-200/60 dark:border-rose-900/40 shadow-xs">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-rose-600 dark:text-rose-400">Open</p>
          <p className="text-2xl font-bold text-rose-600 dark:text-rose-400 mt-1">{openAlerts}</p>
        </div>
        <div className="p-3.5 rounded-xl bg-white dark:bg-slate-900/60 border border-amber-200/60 dark:border-amber-900/40 shadow-xs">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-amber-600 dark:text-amber-400">Investigating</p>
          <p className="text-2xl font-bold text-amber-600 dark:text-amber-400 mt-1">{investigatingAlerts}</p>
        </div>
        <div className="p-3.5 rounded-xl bg-white dark:bg-slate-900/60 border border-emerald-200/60 dark:border-emerald-900/40 shadow-xs">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-emerald-600 dark:text-emerald-400">Resolved</p>
          <p className="text-2xl font-bold text-emerald-600 dark:text-emerald-400 mt-1">{resolvedAlerts}</p>
        </div>
        <div className="p-3.5 rounded-xl bg-white dark:bg-slate-900/60 border border-red-200/60 dark:border-red-900/40 shadow-xs col-span-2 sm:col-span-1">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-red-600 dark:text-red-400">Critical Severity</p>
          <p className="text-2xl font-bold text-red-600 dark:text-red-400 mt-1">{criticalAlerts}</p>
        </div>
      </div>

      {/* Threat Simulator Console */}
      <div className="rounded-xl border border-rose-200 dark:border-rose-900/50 bg-gradient-to-br from-rose-50/50 via-white to-orange-50/30 dark:from-rose-950/20 dark:via-slate-900/60 dark:to-orange-950/10 p-5 shadow-xs">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-rose-200/60 dark:border-rose-900/40">
          <div className="flex items-center gap-2">
            <span className="p-1 rounded bg-rose-600 text-white">
              <Zap className="w-3.5 h-3.5" />
            </span>
            <h3 className="text-sm font-bold text-slate-900 dark:text-white">
              Threat Generator: Test Detection &amp; Case Triage
            </h3>
          </div>
          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[10px] font-mono font-semibold bg-rose-100 dark:bg-rose-950/60 text-rose-800 dark:text-rose-300 border border-rose-200 dark:border-rose-800">
            Rule: RULE_FAILED_LOGINS_THRESHOLD_5_IN_5MIN
          </span>
        </div>

        {/* Action Buttons */}
        <div className="mt-4 flex flex-wrap items-center gap-2">
          <button
            onClick={() => runSimulation(5)}
            disabled={simulating}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-xs font-semibold shadow-xs transition disabled:opacity-50 cursor-pointer"
          >
            <Flame className="w-3.5 h-3.5" />
            <span>Generate 5 Failed Logins (Trigger Case)</span>
          </button>

          <button
            onClick={() => runSimulation(1)}
            disabled={simulating}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-orange-600 hover:bg-orange-700 text-white text-xs font-semibold shadow-xs transition disabled:opacity-50 cursor-pointer"
          >
            <Zap className="w-3.5 h-3.5" />
            <span>Increment Existing Alert (+1 Attempt)</span>
          </button>

          <button
            onClick={() => runSimulation(0, "reset")}
            disabled={simulating}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-600 dark:text-slate-400 text-xs font-medium transition disabled:opacity-50 ml-auto cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Reset Demo Store</span>
          </button>
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 p-3 rounded-xl bg-white dark:bg-slate-900/60 border border-slate-200 dark:border-slate-800 shadow-xs">
        {/* Status Tabs */}
        <div className="flex items-center gap-1 overflow-x-auto pb-1 sm:pb-0">
          {["ALL", "OPEN", "INVESTIGATING", "RESOLVED"].map((status) => (
            <button
              key={status}
              onClick={() => setStatusFilter(status)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium transition whitespace-nowrap cursor-pointer ${
                statusFilter === status
                  ? "bg-slate-900 text-white dark:bg-white dark:text-slate-900 shadow-xs"
                  : "text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white"
              }`}
            >
              {status}
            </button>
          ))}
        </div>

        {/* Severity Filter & Search */}
        <div className="flex items-center gap-2">
          <div className="relative">
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              aria-label="Filter by severity level"
              className="pl-3 pr-8 py-1.5 rounded-lg text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 focus:outline-hidden appearance-none cursor-pointer"
            >
              <option value="ALL">All Severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
            </select>
            <Filter className="w-3 h-3 text-slate-400 absolute right-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          </div>

          <div className="relative flex-1 sm:w-64">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search by account..."
              className="w-full pl-8 pr-3 py-1.5 rounded-lg text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-white placeholder-slate-400 focus:outline-hidden focus:ring-1 focus:ring-indigo-500"
            />
          </div>
        </div>
      </div>

      {/* Alerts Stream List */}
      <div className="space-y-3">
        <div className="flex items-center justify-between text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
          <span>{currentOrg.name} Incident Queue ({alerts.length} records)</span>
          <span className="font-mono text-[11px] lowercase">
            {isLiveDb ? "database: postgresql" : "store: isolated in-memory"}
          </span>
        </div>

        {loading ? (
          <div className="p-6 bg-white dark:bg-slate-900/60 rounded-xl border border-slate-200 dark:border-slate-800">
            <LoadingSkeleton />
          </div>
        ) : error ? (
          <ErrorState message={error} onRetry={fetchAlerts} />
        ) : alerts.length === 0 ? (
          <EmptyState
            title="No alerts match the selected criteria"
            description="Use the Threat Generator above to simulate brute-force attacks and open new incident cases."
            actionText="Simulate 5 Failed Logins"
            onAction={() => runSimulation(5)}
          />
        ) : (
          alerts.map((alert) => {
            const isExpanded = expandedAlerts[alert.id];
            return (
              <div
                key={alert.id}
                className="p-4 rounded-xl bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700/80 transition shadow-xs space-y-3"
              >
                {/* Header Row */}
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="font-mono text-xs font-bold text-slate-700 dark:text-slate-300">
                      {alert.id}
                    </span>
                    <SeverityBadge severity={alert.severity} />
                    <span
                      className={`text-[10px] font-bold uppercase px-2 py-0.5 rounded ${
                        alert.status === "OPEN"
                          ? "bg-rose-500/15 text-rose-700 dark:text-rose-300 border border-rose-500/20"
                          : alert.status === "INVESTIGATING"
                          ? "bg-amber-500/15 text-amber-700 dark:text-amber-300 border border-amber-500/20"
                          : "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-500/20"
                      }`}
                    >
                      Status: {alert.status}
                    </span>
                    {alert.resolutionReason && (
                      <span className="px-2 py-0.5 rounded text-[10px] font-mono font-medium bg-emerald-100 dark:bg-emerald-950/60 text-emerald-800 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-800">
                        Resolution: {alert.resolutionReason}
                      </span>
                    )}
                    {alert.mitreTechnique && (
                      <span className="px-2 py-0.5 rounded text-[10px] font-mono font-semibold bg-purple-100 dark:bg-purple-950/60 text-purple-800 dark:text-purple-300 border border-purple-200 dark:border-purple-800">
                        MITRE {alert.mitreTechnique}{alert.mitreTactic ? ` · ${alert.mitreTactic}` : ""}
                      </span>
                    )}
                    <span className="px-2 py-0.5 rounded text-[10px] font-mono font-medium bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400">
                      {alert.matchedEventsCount} events grouped
                    </span>
                  </div>

                  <div className="flex items-center gap-2 text-xs text-slate-500 font-mono">
                    <span>{formatRelativeTime(alert.createdAt)}</span>
                    <button
                      onClick={() => openTriage(alert)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-indigo-50 hover:bg-indigo-100 dark:bg-indigo-950/50 dark:hover:bg-indigo-900/50 text-indigo-700 dark:text-indigo-300 border border-indigo-200 dark:border-indigo-800 font-sans font-semibold transition cursor-pointer"
                    >
                      <UserCheck className="w-3 h-3" />
                      <span>Investigate / Triage</span>
                    </button>
                    {alert.status !== "RESOLVED" && (
                      <button
                        onClick={() => openResolveModal(alert)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-50 hover:bg-emerald-100 dark:bg-emerald-950/50 dark:hover:bg-emerald-900/50 text-emerald-700 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-800 font-sans font-semibold transition cursor-pointer"
                      >
                        <CheckCircle2 className="w-3 h-3 text-emerald-600 dark:text-emerald-400" />
                        <span>Resolve</span>
                      </button>
                    )}
                    <button
                      onClick={() => toggleExpand(alert.id)}
                      className="p-1 rounded hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 transition cursor-pointer"
                      title={isExpanded ? "Collapse" : "Expand Details"}
                    >
                      {isExpanded ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
                    </button>
                  </div>
                </div>

                {/* Title & Description */}
                <div>
                  <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">{alert.title}</h4>
                  <p className="text-xs text-slate-600 dark:text-slate-400 mt-1 leading-relaxed">{alert.description}</p>
                </div>

                {/* Metadata Row */}
                <div className="pt-2 border-t border-slate-100 dark:border-slate-800/80 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400 font-mono">
                  <span>Account: <strong className="text-slate-800 dark:text-slate-200">{alert.account}</strong></span>
                  <span>Source: <strong className="text-slate-800 dark:text-slate-200">{alert.source}</strong></span>
                  <span>Assignee: <strong className="text-slate-800 dark:text-slate-200">{alert.assignedTo || "Unassigned"}</strong></span>
                  <Link href={`/audit?targetId=${alert.id}`} className="text-indigo-600 dark:text-indigo-400 hover:underline inline-flex items-center gap-1 font-sans">
                    <ShieldCheck className="w-3 h-3" />
                    <span>View Audit Trail</span>
                  </Link>
                </div>

                {/* Expandable Preview */}
                {isExpanded && (
                  <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-2 text-xs text-slate-700 dark:text-slate-300">
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs font-mono">
                      <div><span className="text-slate-400">Rule: </span>{alert.detectionRule}</div>
                      <div><span className="text-slate-400">Last Telemetry: </span>{formatRelativeTime(alert.updatedAt)}</div>
                      {alert.reopenReason && (
                        <div className="sm:col-span-2 text-amber-600 dark:text-amber-400">
                          <span className="font-bold">Reopen Justification: </span>{alert.reopenReason}
                        </div>
                      )}
                    </div>
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>

      {/* ============================================================= */}
      {/* INCIDENT INVESTIGATION DRAWER / MODAL */}
      {/* ============================================================= */}
      {triageAlert && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-xs overflow-y-auto">
          <div className="relative w-full max-w-3xl my-8 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl shadow-2xl p-6 space-y-6 max-h-[90vh] overflow-y-auto">
            {/* Modal Header */}
            <div className="flex items-start justify-between pb-4 border-b border-slate-200 dark:border-slate-800">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-xs font-bold text-slate-500">{triageAlert.id}</span>
                  <SeverityBadge severity={triageAlert.severity} />
                  <span
                    className={`text-[10px] font-bold uppercase px-2 py-0.5 rounded ${
                      triageAlert.status === "OPEN"
                        ? "bg-rose-500/15 text-rose-700 dark:text-rose-300"
                        : triageAlert.status === "INVESTIGATING"
                        ? "bg-amber-500/15 text-amber-700 dark:text-amber-300"
                        : "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                    }`}
                  >
                    {triageAlert.status}
                  </span>
                </div>
                <h3 className="text-lg font-bold text-slate-900 dark:text-white">{triageAlert.title}</h3>
                <p className="text-xs text-slate-600 dark:text-slate-400">{triageAlert.description}</p>
              </div>

              <button
                onClick={() => setTriageAlert(null)}
                className="p-1 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Quick Triage Controls Strip */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 p-3.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
              {/* Assignee Control */}
              <div>
                <label className="block text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-1">
                  Assigned Analyst
                </label>
                <select
                  value={triageAlert.assignedToId || "unassigned"}
                  onChange={(e) => handleAssignChange(e.target.value)}
                  className="w-full px-2.5 py-1.5 rounded-lg text-xs bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-200 focus:outline-hidden"
                >
                  <option value="unassigned">Unassigned</option>
                  <option value="usr_analyst_alex">Alex Chen (Analyst)</option>
                  <option value="usr_admin_morgan">Morgan Vance (Admin)</option>
                </select>
              </div>

              {/* Priority / Severity Control */}
              <div>
                <label className="block text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-1">
                  Severity / Priority
                </label>
                <select
                  value={triageAlert.severity}
                  onChange={(e) => handleSeverityChange(e.target.value as Severity)}
                  className="w-full px-2.5 py-1.5 rounded-lg text-xs bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-200 focus:outline-hidden"
                >
                  <option value="CRITICAL">Critical (P1)</option>
                  <option value="HIGH">High (P2)</option>
                  <option value="MEDIUM">Medium (P3)</option>
                  <option value="LOW">Low (P4)</option>
                  <option value="INFO">Info (P5)</option>
                </select>
              </div>

              {/* Status Action Buttons */}
              <div className="flex flex-col justify-end">
                <label className="block text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-1">
                  Lifecycle Transition
                </label>
                <div className="flex gap-2">
                  {triageAlert.status === "OPEN" && (
                    <button
                      onClick={() => handleTransitionStatus("INVESTIGATING")}
                      className="w-full py-1.5 px-3 rounded-lg bg-amber-600 hover:bg-amber-700 text-white text-xs font-semibold shadow-xs transition cursor-pointer"
                    >
                      Start Investigation
                    </button>
                  )}

                  {triageAlert.status !== "RESOLVED" && (
                    <button
                      onClick={() => openResolveModal(triageAlert)}
                      className="w-full py-1.5 px-3 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-semibold shadow-xs transition cursor-pointer"
                    >
                      Resolve Incident
                    </button>
                  )}

                  {triageAlert.status === "RESOLVED" && (
                    <button
                      onClick={() => setReopenModalOpen(true)}
                      className="w-full py-1.5 px-3 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-xs font-semibold shadow-xs transition cursor-pointer"
                    >
                      Reopen Incident
                    </button>
                  )}
                </div>
              </div>
            </div>

            {/* Advisory AI Triage Assistant (Feature-Flagged) */}
            <div className="p-3.5 rounded-xl bg-indigo-50/50 dark:bg-indigo-950/20 border border-indigo-200 dark:border-indigo-900/50 space-y-2 text-xs">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2 font-semibold text-indigo-900 dark:text-indigo-200">
                  <Sparkles className="w-4 h-4 text-indigo-500" />
                  <span>Advisory AI Triage</span>
                  <span className="px-1.5 py-0.5 rounded text-[10px] bg-amber-500/15 text-amber-700 dark:text-amber-300 font-mono">
                    AI-generated, verify
                  </span>
                </div>
                <button
                  type="button"
                  disabled={aiTriageLoading}
                  onClick={handleRunAiTriage}
                  className="px-2.5 py-1 rounded bg-indigo-600 hover:bg-indigo-500 text-white text-[11px] font-semibold disabled:opacity-50"
                >
                  {aiTriageLoading ? "Analyzing..." : "Generate Advisory Summary"}
                </button>
              </div>
              {aiTriageError && <p className="text-amber-700 dark:text-amber-300">{aiTriageError}</p>}
              {aiTriageResult && (
                <div className="space-y-1.5 pt-1 text-slate-700 dark:text-slate-300">
                  <p><strong>What Happened:</strong> {aiTriageResult.whatHappened}</p>
                  <p><strong>Likely Attack Type:</strong> {aiTriageResult.likelyAttackType} ({aiTriageResult.confidence} confidence)</p>
                  <ul className="list-disc pl-4 space-y-0.5">
                    {aiTriageResult.recommendedActions.map((act, idx) => (
                      <li key={idx}>{act}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>

            {/* Quick SOAR Proposal Strip */}
            <div className="flex flex-wrap items-center justify-between gap-2 p-3 rounded-xl bg-amber-50/50 dark:bg-amber-950/20 border border-amber-200 dark:border-amber-900/50 text-xs">
              <span className="font-semibold text-amber-900 dark:text-amber-200">
                SOAR Response Proposal (Admin approval required):
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => handleProposeQuickAction("BLOCK_IP")}
                  className="px-2.5 py-1 rounded bg-rose-600 hover:bg-rose-500 text-white font-semibold cursor-pointer"
                >
                  Propose Block IP
                </button>
                <button
                  type="button"
                  onClick={() => handleProposeQuickAction("NOTIFY")}
                  className="px-2.5 py-1 rounded bg-indigo-600 hover:bg-indigo-500 text-white font-semibold cursor-pointer"
                >
                  Propose Notify Webhook
                </button>
              </div>
            </div>

            {/* Resolution Information Banner (If Resolved) */}
            {triageAlert.status === "RESOLVED" && triageAlert.resolutionReason && (
              <div className="p-3.5 rounded-xl bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-900/60 text-xs text-emerald-800 dark:text-emerald-300 space-y-1">
                <div className="flex items-center gap-1.5 font-bold">
                  <CheckCircle2 className="w-4 h-4 text-emerald-600" />
                  <span>Resolved: {triageAlert.resolutionReason}</span>
                </div>
                {triageAlert.resolutionNotes && <p className="italic pl-5">&quot;{triageAlert.resolutionNotes}&quot;</p>}
              </div>
            )}

            {/* Tabs Layout: Investigation Notes & Related-Event Timeline */}
            <div className="space-y-4">
              <h4 className="text-xs font-bold uppercase tracking-wider text-slate-700 dark:text-slate-300 flex items-center gap-2">
                <MessageSquare className="w-4 h-4 text-indigo-500" />
                <span>Investigation Notes ({triageNotes.length})</span>
              </h4>

              {/* Add Note Input */}
              <form onSubmit={handleAddNote} className="space-y-2">
                <textarea
                  value={newNoteContent}
                  onChange={(e) => setNewNoteContent(e.target.value)}
                  placeholder="Record investigative findings, forensic details, or remediation actions..."
                  rows={2}
                  className="w-full p-2.5 rounded-xl text-xs bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white focus:outline-hidden focus:ring-2 focus:ring-indigo-500"
                />
                <div className="flex justify-between items-center text-xs">
                  <span className="text-[11px] text-slate-400">Author: {currentUser.name}</span>
                  <button
                    type="submit"
                    disabled={submittingNote || !newNoteContent.trim()}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold disabled:opacity-50 transition cursor-pointer"
                  >
                    <Send className="w-3 h-3" />
                    <span>{submittingNote ? "Saving..." : "Add Note"}</span>
                  </button>
                </div>
              </form>

              {/* Notes List */}
              <div className="space-y-2 max-h-48 overflow-y-auto">
                {triageNotes.length === 0 ? (
                  <p className="text-xs text-slate-500 italic p-3 text-center bg-slate-50 dark:bg-slate-950 rounded-lg">
                    No investigation notes recorded yet. Add one above.
                  </p>
                ) : (
                  triageNotes.map((note) => (
                    <div key={note.id} className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950/80 border border-slate-200 dark:border-slate-800 text-xs space-y-1">
                      <div className="flex justify-between items-center text-slate-500 text-[11px]">
                        <span className="font-semibold text-slate-800 dark:text-slate-200">{note.authorName}</span>
                        <span>{formatRelativeTime(note.createdAt)}</span>
                      </div>
                      <p className="text-slate-700 dark:text-slate-300 whitespace-pre-wrap">{note.content}</p>
                    </div>
                  ))
                )}
              </div>

              {/* Related-Event Timeline */}
              <h4 className="text-xs font-bold uppercase tracking-wider text-slate-700 dark:text-slate-300 flex items-center gap-2 pt-2 border-t border-slate-200 dark:border-slate-800">
                <Clock className="w-4 h-4 text-amber-500" />
                <span>Correlated Threat Telemetry Timeline ({triageTimeline.length} events)</span>
              </h4>

              <div className="space-y-2 max-h-44 overflow-y-auto">
                {triageTimeline.length === 0 ? (
                  <p className="text-xs text-slate-500 italic p-3 text-center bg-slate-50 dark:bg-slate-950 rounded-lg">
                    No linked telemetry events found for this incident window.
                  </p>
                ) : (
                  triageTimeline.map((evt) => (
                    <div key={evt.id} className="p-2.5 rounded-lg bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 flex items-center justify-between text-xs font-mono">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="w-2 h-2 rounded-full bg-rose-500" />
                        <span className="font-bold text-slate-800 dark:text-slate-200">{evt.eventType}</span>
                        <span className="text-slate-400">from {evt.sourceIp}</span>
                        {(evt.geoCountry || evt.asn) && (
                          <span className="px-1.5 py-0.5 rounded bg-slate-200/70 dark:bg-slate-800 text-[10px] text-slate-700 dark:text-slate-300">
                            {[evt.geoCountry, evt.asn].filter(Boolean).join(" · ")}
                          </span>
                        )}
                      </div>
                      <span className="text-[11px] text-slate-500">{formatRelativeTime(evt.timestamp)}</span>
                    </div>
                  ))
                )}
              </div>

              {/* Linked Adaptive Firewall Decisions (Bidirectional Link) */}
              <div className="pt-2 border-t border-slate-200 dark:border-slate-800 space-y-2">
                <div className="flex items-center justify-between">
                  <h4 className="text-xs font-bold uppercase tracking-wider text-slate-700 dark:text-slate-300 flex items-center gap-2">
                    <ShieldAlert className="w-4 h-4 text-indigo-500" />
                    <span>Linked Firewall Decisions ({triageFirewallDecisions.length})</span>
                  </h4>
                  <Link
                    href={`/firewall?alertId=${encodeURIComponent(triageAlert.id)}${
                      triageAlert.account.startsWith("ip:")
                        ? `&ip=${encodeURIComponent(triageAlert.account.slice(3))}`
                        : triageTimeline[0]?.sourceIp
                        ? `&ip=${encodeURIComponent(triageTimeline[0].sourceIp)}`
                        : ""
                    }`}
                    className="text-[11px] font-semibold text-indigo-600 dark:text-indigo-400 hover:underline inline-flex items-center gap-1"
                  >
                    <span>Open in Adaptive Firewall</span>
                    <ArrowRight className="w-3 h-3" />
                  </Link>
                </div>

                {triageFirewallDecisions.length === 0 ? (
                  <p className="text-xs text-slate-500 italic p-2.5 text-center bg-slate-50 dark:bg-slate-950 rounded-lg">
                    No Adaptive Firewall decisions matched this incident&apos;s IPs yet.
                  </p>
                ) : (
                  <div className="space-y-1.5 max-h-36 overflow-y-auto">
                    {triageFirewallDecisions.slice(0, 6).map((fw) => (
                      <div
                        key={fw.id}
                        className="p-2 rounded-lg bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 flex items-center justify-between text-xs"
                      >
                        <div className="flex items-center gap-2 font-mono truncate">
                          <Link
                            href={`/firewall?ip=${encodeURIComponent(fw.ipAddress)}`}
                            className="font-bold text-indigo-600 dark:text-indigo-400 hover:underline"
                          >
                            {fw.ipAddress}
                          </Link>
                          <span className="px-1.5 py-0.5 rounded bg-slate-200/70 dark:bg-slate-800 text-[10px] font-bold">
                            {fw.action}
                          </span>
                          <span className="text-slate-500 truncate">{fw.path}</span>
                        </div>
                        <span className="text-[11px] text-slate-500 shrink-0 ml-2">
                          Score {fw.scoreAfter} · {formatRelativeTime(fw.decidedAt)}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* RESOLUTION REASON MODAL */}
      {resolveModalOpen && (
        <div className="fixed inset-0 z-60 flex items-center justify-center p-4 bg-black/60 backdrop-blur-xs">
          <div className="w-full max-w-md bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl shadow-2xl p-6 space-y-4">
            <h3 className="text-sm font-bold text-slate-900 dark:text-white flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-500" />
                <span>Resolve Incident Case</span>
              </div>
              {(resolvingAlert || triageAlert) && (
                <span className="font-mono text-xs px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300">
                  {(resolvingAlert || triageAlert)?.id}
                </span>
              )}
            </h3>

            {(resolvingAlert || triageAlert) && (
              <p className="text-xs font-medium text-slate-700 dark:text-slate-300 truncate">
                Case: {(resolvingAlert || triageAlert)?.title}
              </p>
            )}

            <p className="text-xs text-slate-500 dark:text-slate-400">
              Select an authoritative resolution reason and record closure notes. This action is permanently documented in the protected audit history.
            </p>

            {resolutionError && (
              <div className="p-3 rounded-lg bg-rose-50 dark:bg-rose-950/40 border border-rose-300 dark:border-rose-800 text-rose-800 dark:text-rose-300 text-xs flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 text-rose-500 shrink-0 mt-0.5" />
                <p>{resolutionError}</p>
              </div>
            )}

            <div>
              <label className="block text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-1">
                Resolution Reason
              </label>
              <select
                value={resolutionReason}
                onChange={(e) => setResolutionReason(e.target.value as ResolutionReason)}
                className="w-full p-2 rounded-lg text-xs bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-200 focus:outline-hidden"
              >
                <option value="CONFIRMED_INCIDENT">Confirmed Incident (Threat neutralized / blocked)</option>
                <option value="FALSE_POSITIVE">False Positive (Benign user behavior / misconfiguration)</option>
                <option value="EXPECTED_ACTIVITY">Expected Activity (Authorized penetration test / drill)</option>
              </select>
            </div>

            <div>
              <label className="block text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-1">
                Resolution Commentary (Optional)
              </label>
              <textarea
                value={resolutionNotes}
                onChange={(e) => setResolutionNotes(e.target.value)}
                placeholder="Document containment steps or rationale..."
                rows={3}
                className="w-full p-2 rounded-lg text-xs bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white focus:outline-hidden"
              />
            </div>

            <div className="flex justify-end gap-2 pt-2 border-t border-slate-200 dark:border-slate-800">
              <button
                type="button"
                disabled={isResolving}
                onClick={() => {
                  setResolveModalOpen(false);
                  setResolutionError(null);
                }}
                className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium text-slate-600 dark:text-slate-400 cursor-pointer disabled:opacity-50"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={isResolving}
                onClick={() =>
                  handleTransitionStatus("RESOLVED", {
                    resolutionReason,
                    resolutionNotes: resolutionNotes.trim() || undefined,
                  })
                }
                className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-semibold shadow-xs cursor-pointer disabled:opacity-50"
              >
                {isResolving && <RefreshCw className="w-3.5 h-3.5 animate-spin" />}
                <span>{isResolving ? "Resolving Case..." : "Confirm Resolution"}</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* CONTROLLED REOPENING MODAL */}
      {reopenModalOpen && (
        <div className="fixed inset-0 z-60 flex items-center justify-center p-4 bg-black/60 backdrop-blur-xs">
          <div className="w-full max-w-md bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl shadow-2xl p-6 space-y-4">
            <h3 className="text-sm font-bold text-slate-900 dark:text-white flex items-center gap-2">
              <RotateCcw className="w-4 h-4 text-rose-500" />
              <span>Controlled Reopening Justification</span>
            </h3>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Controlled reopening requires an explicit rationale. This justification is permanently sealed in the audit chain.
            </p>

            <div>
              <label className="block text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-1">
                Reopening Justification (Mandatory)
              </label>
              <textarea
                value={reopenReason}
                onChange={(e) => setReopenReason(e.target.value)}
                placeholder="Explain why this resolved incident is being reopened (e.g. repeated unauthorized activity observed)..."
                rows={3}
                className="w-full p-2 rounded-lg text-xs bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white focus:outline-hidden"
              />
            </div>

            <div className="flex justify-end gap-2 pt-2 border-t border-slate-200 dark:border-slate-800">
              <button
                type="button"
                disabled={isResolving}
                onClick={() => setReopenModalOpen(false)}
                className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium text-slate-600 dark:text-slate-400 cursor-pointer disabled:opacity-50"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={reopenReason.trim().length < 5 || isResolving}
                onClick={() =>
                  handleTransitionStatus("INVESTIGATING", {
                    reopenReason: reopenReason.trim(),
                  })
                }
                className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-xs font-semibold shadow-xs disabled:opacity-50 cursor-pointer"
              >
                {isResolving && <RefreshCw className="w-3.5 h-3.5 animate-spin" />}
                <span>{isResolving ? "Reopening..." : "Reopen Incident"}</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
