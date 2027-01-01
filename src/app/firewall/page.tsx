"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import {
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Activity,
  Ban,
  Clock,
  Download,
  RefreshCw,
  Sliders,
  Trash2,
  X,
  Check,
  AlertTriangle,
  PowerOff,
  ExternalLink,
  Search,
} from "lucide-react";
import { StatusBanner } from "@/components/StatusBanner";
import { ReauthModal } from "@/components/ReauthModal";
import { useOrganisation } from "@/components/OrganisationProvider";
import { formatRelativeTime } from "@/lib/utils";
import type {
  FirewallPolicyRecord,
  DetailedFirewallReason,
  FirewallThresholds,
} from "@/lib/firewall/types";

interface LinkedAlertBadge {
  id: string;
  title: string;
  severity: string;
  status: string;
  detectionRule: string;
}

interface DecisionRow {
  id: string;
  eventSourceId: string | null;
  sourceName: string | null;
  ipAddress: string;
  uaHash: string;
  path: string;
  method: string;
  reasonCodes: DetailedFirewallReason[];
  scoreBefore: number;
  scoreAfter: number;
  action: string;
  policyMode: string;
  outcome: string;
  challengeId: string | null;
  retryAfterSec: number | null;
  expiresAt: string | null;
  alertId: string | null;
  decidedAt: string;
  linkedAlerts: LinkedAlertBadge[];
}

interface OffenderRow {
  id: string;
  ipAddress: string;
  score: number;
  totalRequests: number;
  failedRequests: number;
  failedChallenges: number;
  passedChallenges: number;
  escalationCount: number;
  blockedUntil: string | null;
  permanentBlockRecommended: boolean;
  permanentBlockStatus: string;
  lastAction: string;
  isAllowlisted: boolean;
  isBlocklisted: boolean;
  geoCountry: string | null;
  asn: string | null;
  linkedAlerts: LinkedAlertBadge[];
}

interface TimeBucket {
  label: string;
  timestampIso: string;
  allow: number;
  challenge: number;
  tarpit: number;
  rateLimit: number;
  block: number;
}

interface AnalyticsSummary {
  totalDecisions: number;
  requestsBlocked: number;
  challengesIssued: number;
  challengesPassed: number;
  challengesFailed: number;
  challengePassRate: number;
  tarpitHits: number;
  tarpitSecondsWasted: number;
  estimatedBotSecondsWasted: number;
  actionsOverTime: TimeBucket[];
}

interface IpEntryRow {
  id: string;
  ipAddress: string;
  listType: "BLOCKLIST" | "ALLOWLIST";
  reason: string;
  createdAt: string;
}

interface SourceRow {
  id: string;
  name: string;
  type: string;
}

interface IpTimelinePayload {
  ipAddress: string;
  isAllowlisted: boolean;
  isBlocklisted: boolean;
  geoCountry: string | null;
  asn: string | null;
  asOrg: string | null;
  reputationScore: number | null;
  summary: {
    currentScore: number;
    challengesIssued: number;
    challengesPassed: number;
    challengesFailed: number;
    tarpitHits: number;
    tarpitSecondsWasted: number;
    tempBlocksCount: number;
    activeBlockedUntil: string | null;
    permanentBlockStatus: string;
  };
  linkedAlerts: LinkedAlertBadge[];
  timeline: Array<{
    id: string;
    kind: "DECISION" | "CHALLENGE" | "ADMIN_AUDIT";
    timestamp: string;
    title: string;
    detail: string;
    scoreBefore?: number;
    scoreAfter?: number;
    action?: string;
    outcome?: string;
    expiresAt?: string | null;
    reasonCodes?: DetailedFirewallReason[];
    alertId?: string | null;
  }>;
}

const ACTION_BADGE_CLASSES: Record<string, string> = {
  ALLOW: "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/20",
  LOG: "bg-slate-500/10 text-slate-600 dark:text-slate-300 border-slate-500/20",
  CHALLENGE: "bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/20",
  TARPIT: "bg-orange-500/10 text-orange-600 dark:text-orange-400 border-orange-500/20",
  RATE_LIMIT: "bg-purple-500/10 text-purple-600 dark:text-purple-400 border-purple-500/20",
  BLOCK_TEMP: "bg-rose-500/10 text-rose-600 dark:text-rose-400 border-rose-500/20",
  BLOCK_PERM_RECOMMENDED: "bg-red-600/15 text-red-600 dark:text-red-400 border-red-600/30",
};

export default function FirewallPage() {
  const { currentOrg, currentUser } = useOrganisation();
  const isAdmin = currentUser.role === "ADMIN";

  const [loading, setLoading] = useState(true);
  const [feedback, setFeedback] = useState<{ type: "ok" | "err"; text: string } | null>(null);

  const [policy, setPolicy] = useState<FirewallPolicyRecord | null>(null);
  const [decisions, setDecisions] = useState<DecisionRow[]>([]);
  const [analytics, setAnalytics] = useState<AnalyticsSummary | null>(null);
  const [offenders, setOffenders] = useState<OffenderRow[]>([]);
  const [pendingRecs, setPendingRecs] = useState<OffenderRow[]>([]);
  const [sources, setSources] = useState<SourceRow[]>([]);
  const [ipLists, setIpLists] = useState<IpEntryRow[]>([]);
  const [timeline, setTimeline] = useState<IpTimelinePayload | null>(null);

  // Filters
  const [hoursFilter, setHoursFilter] = useState<string>("720");
  const [ipFilter, setIpFilter] = useState<string>("");
  const [actionFilter, setActionFilter] = useState<string>("ALL");
  const [reasonFilter, setReasonFilter] = useState<string>("ALL");
  const [sourceFilter, setSourceFilter] = useState<string>("ALL");
  const [alertIdFilter, setAlertIdFilter] = useState<string>("");
  const [selectedTimelineIp, setSelectedTimelineIp] = useState<string | null>(null);

  // Editable Policy Controls (Admin only)
  const [retentionDays, setRetentionDays] = useState(30);
  const [maxBlockHours, setMaxBlockHours] = useState(24);
  const [tarpitDelayMs, setTarpitDelayMs] = useState(1500);
  const [tarpitMaxConcurrency, setTarpitMaxConcurrency] = useState(10);
  const [thresholdsDraft, setThresholdsDraft] = useState<FirewallThresholds>({
    logThreshold: 15,
    challengeThreshold: 35,
    tarpitThreshold: 55,
    rateLimitThreshold: 75,
    tempBlockThreshold: 95,
    permRecommendThreshold: 140,
  });

  // Manual IP Block / Allowlist Forms
  const [manualIp, setManualIp] = useState("");
  const [manualReason, setManualReason] = useState("");
  const [manualHours, setManualHours] = useState(1);
  const [allowIp, setAllowIp] = useState("");
  const [allowReason, setAllowReason] = useState("");

  // Admin Sudo Reauth Modal
  const [reauthOpen, setReauthOpen] = useState(false);
  const [pendingAdminAction, setPendingAdminAction] = useState<(() => Promise<void>) | null>(null);

  // Read deep-linked query parameters (?ip=...&alertId=...) safely client-side
  useEffect(() => {
    if (typeof window === "undefined") return;
    const sp = new URLSearchParams(window.location.search);
    const qIp = sp.get("ip");
    const qAlertId = sp.get("alertId");
    if (qIp) {
      setIpFilter(qIp);
      setSelectedTimelineIp(qIp);
    }
    if (qAlertId) {
      setAlertIdFilter(qAlertId);
    }
  }, []);

  const buildFilterQuery = useCallback(
    (includeTimeline = true) => {
      const sp = new URLSearchParams({ hours: hoursFilter, limit: "200" });
      if (ipFilter.trim()) sp.set("ip", ipFilter.trim());
      if (actionFilter !== "ALL") sp.set("action", actionFilter);
      if (reasonFilter !== "ALL") sp.set("reason", reasonFilter);
      if (sourceFilter !== "ALL") sp.set("sourceId", sourceFilter);
      if (alertIdFilter.trim()) sp.set("alertId", alertIdFilter.trim());
      if (includeTimeline && selectedTimelineIp) sp.set("timelineIp", selectedTimelineIp);
      return sp.toString();
    },
    [hoursFilter, ipFilter, actionFilter, reasonFilter, sourceFilter, alertIdFilter, selectedTimelineIp]
  );

  const loadHistory = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch(`/api/firewall/history?${buildFilterQuery(true)}`, {
        cache: "no-store",
      });
      if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        setFeedback({ type: "err", text: errData.error || "Unable to load firewall history." });
        return;
      }
      const data = await res.json();
      setPolicy(data.policy || null);
      if (data.policy) {
        setRetentionDays(data.policy.retentionDays);
        setMaxBlockHours(data.policy.maxBlockDurationHours);
        setTarpitDelayMs(data.policy.tarpitDelayMs);
        setTarpitMaxConcurrency(data.policy.tarpitMaxConcurrency);
        setThresholdsDraft(data.policy.thresholds);
      }
      setDecisions(data.decisions || []);
      setAnalytics(data.analytics || null);
      setOffenders(data.offenders || []);
      setPendingRecs(data.pendingRecommendations || []);
      setSources(data.sources || []);
      setIpLists(data.ipLists || []);
      setTimeline(data.timeline || null);
    } finally {
      setLoading(false);
    }
  }, [buildFilterQuery]);

  useEffect(() => {
    void loadHistory();
  }, [loadHistory, currentOrg.id]);

  const requireAdminAction = (fn: () => Promise<void>) => {
    if (!isAdmin) {
      setFeedback({
        type: "err",
        text: `Read-only mode: only ADMIN users can modify firewall policy or IP controls (current role: ${currentUser.role}).`,
      });
      return;
    }
    setPendingAdminAction(() => fn);
    setReauthOpen(true);
  };

  const patchPolicy = (updates: Record<string, unknown>, successMsg: string) => {
    requireAdminAction(async () => {
      const res = await fetch("/api/firewall/policy", {
        method: "PATCH",
        headers: { "Content-Type": "application/json", "x-sentinel-csrf": "1" },
        body: JSON.stringify(updates),
      });
      const data = await res.json();
      if (!res.ok) {
        setFeedback({ type: "err", text: data.error || "Policy update failed." });
        return;
      }
      setPolicy(data.policy);
      setFeedback({ type: "ok", text: successMsg });
      await loadHistory();
    });
  };

  const runManualControl = (
    payload: {
      action:
        | "MANUAL_BLOCK"
        | "UNBLOCK"
        | "APPROVE_PERMANENT_BLOCK"
        | "REJECT_PERMANENT_BLOCK"
        | "ADD_ALLOWLIST"
        | "REMOVE_ALLOWLIST";
      ipAddress?: string;
      entryId?: string;
      reason?: string;
      durationHours?: number;
    },
    successMsg: string
  ) => {
    requireAdminAction(async () => {
      const res = await fetch("/api/firewall/actions", {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-sentinel-csrf": "1" },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) {
        setFeedback({ type: "err", text: data.error || "Firewall control action failed." });
        return;
      }
      setFeedback({ type: "ok", text: successMsg });
      await loadHistory();
    });
  };

  const exportCsvUrl = `/api/firewall/export?${buildFilterQuery(false)}`;
  const allowlistEntries = ipLists.filter((e) => e.listType === "ALLOWLIST");

  const maxBucketTotal = Math.max(
    1,
    ...(analytics?.actionsOverTime || []).map(
      (b) => b.allow + b.challenge + b.tarpit + b.rateLimit + b.block
    )
  );

  return (
    <div className="space-y-6">
      <StatusBanner statusText="Adaptive Firewall History, Bot Friction Telemetry & Enforcement Controls" />

      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-4">
        <div>
          <h1 className="text-xl font-bold text-slate-900 dark:text-white flex items-center gap-2">
            <ShieldAlert className="w-5 h-5 text-indigo-500" />
            <span>Adaptive Firewall & Threat Friction</span>
          </h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Inspect live escalation decisions, puzzle friction, tarpit waste, per-IP forensic timelines, and manage Admin enforcement controls for{" "}
            <strong className="text-slate-700 dark:text-slate-200">{currentOrg.name}</strong>.
          </p>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          {policy && (
            <span
              className={`px-2.5 py-1 rounded-full text-[11px] font-bold border ${
                policy.killSwitchEnabled
                  ? "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30"
                  : policy.mode === "ENFORCE"
                  ? "bg-rose-500/15 text-rose-600 dark:text-rose-400 border-rose-500/30"
                  : "bg-indigo-500/15 text-indigo-600 dark:text-indigo-400 border-indigo-500/30"
              }`}
            >
              {policy.killSwitchEnabled
                ? "KILL SWITCH ACTIVE (ALLOW ALL)"
                : `MODE: ${policy.mode}`}
            </span>
          )}
          <a
            href={exportCsvUrl}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export CSV</span>
          </a>
          <button
            type="button"
            onClick={() => void loadHistory()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-700 text-white transition cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {feedback && (
        <div
          className={`p-3 rounded-xl border text-xs flex items-center justify-between gap-2 ${
            feedback.type === "ok"
              ? "bg-emerald-50 dark:bg-emerald-950/30 border-emerald-200 dark:border-emerald-900/50 text-emerald-800 dark:text-emerald-300"
              : "bg-rose-50 dark:bg-rose-950/30 border-rose-200 dark:border-rose-900/50 text-rose-800 dark:text-rose-300"
          }`}
        >
          <span>{feedback.text}</span>
          <button type="button" onClick={() => setFeedback(null)} className="cursor-pointer">
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Pending Permanent-Block Recommendations (Approve-First) */}
      {pendingRecs.length > 0 && (
        <div className="p-4 rounded-xl bg-rose-50 dark:bg-rose-950/30 border border-rose-200 dark:border-rose-900/50 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-bold text-rose-800 dark:text-rose-300">
              <AlertTriangle className="w-4 h-4 text-rose-500" />
              <span>
                Permanent Block Recommendations Pending Admin Approval ({pendingRecs.length})
              </span>
            </div>
            {!isAdmin && (
              <span className="text-[11px] text-rose-600 dark:text-rose-400">
                Admin sudo approval required
              </span>
            )}
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
            {pendingRecs.map((rec) => (
              <div
                key={rec.id}
                className="p-3 rounded-lg bg-white dark:bg-slate-900 border border-rose-200 dark:border-rose-900/40 flex items-center justify-between gap-3 text-xs"
              >
                <div>
                  <button
                    type="button"
                    onClick={() => setSelectedTimelineIp(rec.ipAddress)}
                    className="font-mono font-bold text-slate-900 dark:text-white hover:underline cursor-pointer"
                  >
                    {rec.ipAddress}
                  </button>
                  <p className="text-[11px] text-slate-500">
                    Score: <strong>{rec.score}</strong> · Escalations: {rec.escalationCount} · Failed challenges:{" "}
                    {rec.failedChallenges}
                  </p>
                </div>
                {isAdmin && (
                  <div className="flex items-center gap-1.5 shrink-0">
                    <button
                      type="button"
                      onClick={() =>
                        runManualControl(
                          {
                            action: "APPROVE_PERMANENT_BLOCK",
                            ipAddress: rec.ipAddress,
                            reason: "Approved permanent block after SOC review",
                          },
                          `Approved permanent block for ${rec.ipAddress}.`
                        )
                      }
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-rose-600 hover:bg-rose-700 text-white font-semibold cursor-pointer"
                    >
                      <Check className="w-3 h-3" />
                      <span>Approve</span>
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        runManualControl(
                          {
                            action: "REJECT_PERMANENT_BLOCK",
                            ipAddress: rec.ipAddress,
                            reason: "Rejected permanent block recommendation",
                          },
                          `Rejected permanent block for ${rec.ipAddress}.`
                        )
                      }
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 font-semibold cursor-pointer"
                    >
                      <X className="w-3 h-3" />
                      <span>Reject</span>
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* KPI Summary Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Decisions Evaluated</span>
            <Activity className="w-4 h-4 text-indigo-500" />
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-900 dark:text-white">
            {analytics?.totalDecisions ?? 0}
          </div>
          <p className="text-[11px] text-slate-500 mt-1">
            Retention window: {policy?.retentionDays ?? 30}d
          </p>
        </div>

        <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Requests Blocked / Dropped</span>
            <Ban className="w-4 h-4 text-rose-500" />
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-900 dark:text-white">
            {analytics?.requestsBlocked ?? 0}
          </div>
          <p className="text-[11px] text-slate-500 mt-1">
            Temp blocks, drops & approved perm blocks
          </p>
        </div>

        <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Challenge Pass Rate</span>
            <ShieldCheck className="w-4 h-4 text-emerald-500" />
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-900 dark:text-white">
            {analytics?.challengePassRate ?? 0}%
          </div>
          <p className="text-[11px] text-slate-500 mt-1">
            {analytics?.challengesPassed ?? 0} passed / {analytics?.challengesFailed ?? 0} failed ({analytics?.challengesIssued ?? 0} issued)
          </p>
        </div>

        <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Estimated Bot Time Wasted</span>
            <Clock className="w-4 h-4 text-orange-500" />
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-900 dark:text-white">
            {analytics?.estimatedBotSecondsWasted ?? 0}s
          </div>
          <p className="text-[11px] text-slate-500 mt-1">
            {analytics?.tarpitHits ?? 0} tarpits ({analytics?.tarpitSecondsWasted ?? 0}s direct delay)
          </p>
        </div>
      </div>

      {/* Charts + Top Offenders Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        {/* Actions Over Time Chart */}
        <div className="lg:col-span-2 p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-bold text-slate-900 dark:text-white">
              Firewall Actions Over Time
            </h2>
            <div className="flex items-center gap-3 text-[11px] text-slate-500 flex-wrap">
              <span className="flex items-center gap-1"><i className="w-2.5 h-2.5 rounded-xs bg-emerald-500 inline-block" />Allow/Log</span>
              <span className="flex items-center gap-1"><i className="w-2.5 h-2.5 rounded-xs bg-amber-500 inline-block" />Challenge</span>
              <span className="flex items-center gap-1"><i className="w-2.5 h-2.5 rounded-xs bg-orange-500 inline-block" />Tarpit</span>
              <span className="flex items-center gap-1"><i className="w-2.5 h-2.5 rounded-xs bg-purple-500 inline-block" />Rate Limit</span>
              <span className="flex items-center gap-1"><i className="w-2.5 h-2.5 rounded-xs bg-rose-500 inline-block" />Block/Drop</span>
            </div>
          </div>

          <div className="h-44 flex items-end gap-2 pt-2">
            {(analytics?.actionsOverTime || []).map((bucket) => {
              const total =
                bucket.allow + bucket.challenge + bucket.tarpit + bucket.rateLimit + bucket.block;
              const pct = Math.round((total / maxBucketTotal) * 100);
              return (
                <div
                  key={bucket.timestampIso}
                  className="flex-1 flex flex-col items-center gap-1 min-w-0"
                  title={`${bucket.label}: allow=${bucket.allow}, challenge=${bucket.challenge}, tarpit=${bucket.tarpit}, rateLimit=${bucket.rateLimit}, block=${bucket.block}`}
                >
                  <div className="w-full h-32 flex flex-col justify-end rounded-t bg-slate-100 dark:bg-slate-950 overflow-hidden">
                    {total > 0 && (
                      <div className="w-full flex flex-col-reverse" style={{ height: `${Math.max(8, pct)}%` }}>
                        {bucket.allow > 0 && (
                          <div className="w-full bg-emerald-500" style={{ flexGrow: bucket.allow }} />
                        )}
                        {bucket.challenge > 0 && (
                          <div className="w-full bg-amber-500" style={{ flexGrow: bucket.challenge }} />
                        )}
                        {bucket.tarpit > 0 && (
                          <div className="w-full bg-orange-500" style={{ flexGrow: bucket.tarpit }} />
                        )}
                        {bucket.rateLimit > 0 && (
                          <div className="w-full bg-purple-500" style={{ flexGrow: bucket.rateLimit }} />
                        )}
                        {bucket.block > 0 && (
                          <div className="w-full bg-rose-500" style={{ flexGrow: bucket.block }} />
                        )}
                      </div>
                    )}
                  </div>
                  <span className="text-[10px] text-slate-400 truncate w-full text-center">
                    {bucket.label}
                  </span>
                </div>
              );
            })}
          </div>
        </div>

        {/* Top Offenders Panel */}
        <div className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-bold text-slate-900 dark:text-white">
              Top Offending IPs
            </h2>
            <span className="text-[11px] text-slate-400">Click IP for timeline</span>
          </div>
          <div className="space-y-2 max-h-52 overflow-y-auto pr-1">
            {offenders.length === 0 ? (
              <p className="text-xs text-slate-500 italic">No client reputations recorded yet.</p>
            ) : (
              offenders.slice(0, 12).map((off) => (
                <div
                  key={off.id}
                  className="p-2.5 rounded-lg bg-slate-50 dark:bg-slate-950/70 border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2 text-xs"
                >
                  <div className="min-w-0">
                    <button
                      type="button"
                      onClick={() => setSelectedTimelineIp(off.ipAddress)}
                      className="font-mono font-bold text-indigo-600 dark:text-indigo-400 hover:underline truncate cursor-pointer"
                    >
                      {off.ipAddress}
                    </button>
                    <p className="text-[11px] text-slate-500 truncate">
                      Score {off.score} · {off.totalRequests} reqs ·{" "}
                      {[off.geoCountry, off.asn].filter(Boolean).join(" ") || off.lastAction}
                    </p>
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0">
                    {off.isAllowlisted && (
                      <span className="px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 text-[10px] font-bold">
                        ALLOWLIST
                      </span>
                    )}
                    {off.blockedUntil && new Date(off.blockedUntil).getTime() > Date.now() && (
                      <span className="px-1.5 py-0.5 rounded bg-rose-500/15 text-rose-600 dark:text-rose-400 text-[10px] font-bold">
                        BLOCKED
                      </span>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Filters & Decision History Table */}
      <div className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <h2 className="text-sm font-bold text-slate-900 dark:text-white">
            Live & Historical Firewall Decisions ({decisions.length})
          </h2>

          <div className="flex items-center gap-2 flex-wrap text-xs">
            <select
              aria-label="Time range"
              value={hoursFilter}
              onChange={(e) => setHoursFilter(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-200"
            >
              <option value="1">Last 1h</option>
              <option value="24">Last 24h</option>
              <option value="168">Last 7d</option>
              <option value="720">Last 30d</option>
            </select>

            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-2" />
              <input
                type="text"
                value={ipFilter}
                onChange={(e) => setIpFilter(e.target.value)}
                placeholder="Filter IP..."
                className="pl-7 pr-2.5 py-1.5 w-36 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-200"
              />
            </div>

            <select
              aria-label="Filter action"
              value={actionFilter}
              onChange={(e) => setActionFilter(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-200"
            >
              <option value="ALL">All Actions</option>
              <option value="ALLOW">ALLOW</option>
              <option value="LOG">LOG</option>
              <option value="CHALLENGE">CHALLENGE</option>
              <option value="TARPIT">TARPIT</option>
              <option value="RATE_LIMIT">RATE_LIMIT</option>
              <option value="BLOCK_TEMP">BLOCK_TEMP</option>
              <option value="BLOCK_PERM_RECOMMENDED">BLOCK_PERM_RECOMMENDED</option>
              <option value="DROPPED">DROPPED (Flood / Repeat)</option>
              <option value="DECOY">DECOY Served</option>
            </select>

            <select
              aria-label="Filter reason code"
              value={reasonFilter}
              onChange={(e) => setReasonFilter(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-200"
            >
              <option value="ALL">All Reasons</option>
              <option value="SCANNER_PATH">SCANNER_PATH</option>
              <option value="INJECTION_SIGNAL">INJECTION_SIGNAL</option>
              <option value="HONEYTOKEN_HIT">HONEYTOKEN_HIT</option>
              <option value="CREDENTIAL_STUFFING">CREDENTIAL_STUFFING</option>
              <option value="DETECTION_ALERT">DETECTION_ALERT</option>
              <option value="HIGH_REQUEST_RATE">HIGH_REQUEST_RATE</option>
              <option value="TRAFFIC_FLOOD">TRAFFIC_FLOOD</option>
              <option value="CHALLENGE_FAILED">CHALLENGE_FAILED</option>
              <option value="CHALLENGE_PASSED">CHALLENGE_PASSED</option>
              <option value="DECOY_SERVED">DECOY_SERVED</option>
            </select>

            <select
              aria-label="Filter event source"
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-200"
            >
              <option value="ALL">All Sources</option>
              {sources.map((src) => (
                <option key={src.id} value={src.id}>
                  {src.name}
                </option>
              ))}
            </select>

            {alertIdFilter && (
              <button
                type="button"
                onClick={() => setAlertIdFilter("")}
                className="inline-flex items-center gap-1 px-2 py-1 rounded bg-indigo-500/15 text-indigo-600 dark:text-indigo-400 text-[11px] font-semibold cursor-pointer"
              >
                <span>Alert: {alertIdFilter.slice(0, 12)}...</span>
                <X className="w-3 h-3" />
              </button>
            )}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-[11px] uppercase tracking-wider text-slate-500">
                <th className="py-2 pr-3">Time</th>
                <th className="py-2 pr-3">IP Address</th>
                <th className="py-2 pr-3">Request</th>
                <th className="py-2 pr-3">Score</th>
                <th className="py-2 pr-3">Action / Outcome</th>
                <th className="py-2 pr-3">Signals</th>
                <th className="py-2 pr-3">Source</th>
                <th className="py-2">Linked Alerts</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
              {decisions.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-8 text-center text-slate-500 italic">
                    No firewall decisions matched the active filters.
                  </td>
                </tr>
              ) : (
                decisions.map((d) => (
                  <tr key={d.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="py-2.5 pr-3 whitespace-nowrap text-slate-500">
                      {formatRelativeTime(d.decidedAt)}
                    </td>
                    <td className="py-2.5 pr-3 whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => setSelectedTimelineIp(d.ipAddress)}
                        className="font-mono font-bold text-indigo-600 dark:text-indigo-400 hover:underline cursor-pointer"
                      >
                        {d.ipAddress}
                      </button>
                    </td>
                    <td className="py-2.5 pr-3 max-w-xs truncate font-mono text-[11px] text-slate-700 dark:text-slate-300">
                      <span className="font-bold mr-1">{d.method}</span>
                      <span>{d.path}</span>
                    </td>
                    <td className="py-2.5 pr-3 whitespace-nowrap font-mono">
                      {d.scoreBefore} → <strong>{d.scoreAfter}</strong>
                    </td>
                    <td className="py-2.5 pr-3 whitespace-nowrap">
                      <span
                        className={`px-2 py-0.5 rounded border text-[10px] font-bold ${
                          ACTION_BADGE_CLASSES[d.action] || "bg-slate-500/10 text-slate-500 border-slate-500/20"
                        }`}
                      >
                        {d.action}
                      </span>
                      <span className="ml-1.5 text-[10px] text-slate-500">{d.outcome}</span>
                    </td>
                    <td className="py-2.5 pr-3">
                      <div className="flex flex-wrap gap-1">
                        {d.reasonCodes.slice(0, 3).map((rc, i) => (
                          <span
                            key={`${d.id}-rc-${i}`}
                            title={rc.detail}
                            className="px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-[10px] font-mono text-slate-700 dark:text-slate-300"
                          >
                            {rc.code}
                            {rc.weight !== 0 ? `(${rc.weight > 0 ? "+" : ""}${rc.weight})` : ""}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="py-2.5 pr-3 whitespace-nowrap text-slate-500">
                      {d.sourceName || "—"}
                    </td>
                    <td className="py-2.5 whitespace-nowrap">
                      {d.linkedAlerts.length === 0 ? (
                        <span className="text-slate-400">—</span>
                      ) : (
                        <div className="flex flex-wrap gap-1">
                          {d.linkedAlerts.slice(0, 2).map((al) => (
                            <Link
                              key={al.id}
                              href={`/alerts?alertId=${encodeURIComponent(al.id)}`}
                              className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-rose-500/10 text-rose-600 dark:text-rose-400 border border-rose-500/20 text-[10px] font-semibold hover:underline"
                              title={al.title}
                            >
                              <span>{al.severity}</span>
                              <ExternalLink className="w-2.5 h-2.5" />
                            </Link>
                          ))}
                        </div>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Admin Controls Section (Policy, Thresholds, Allowlist, Manual Block/Unblock) */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        {/* Left: Mode, Kill Switch & Thresholds */}
        <div className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-bold text-slate-900 dark:text-white flex items-center gap-2">
              <Sliders className="w-4 h-4 text-indigo-500" />
              <span>Policy Mode & Escalation Thresholds</span>
            </h2>
            {!isAdmin && (
              <span className="text-[11px] font-semibold text-amber-600 dark:text-amber-400">
                Read-only ({currentUser.role})
              </span>
            )}
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={!isAdmin}
              onClick={() =>
                patchPolicy(
                  { mode: policy?.mode === "ENFORCE" ? "MONITOR" : "ENFORCE" },
                  `Switched firewall mode to ${policy?.mode === "ENFORCE" ? "MONITOR" : "ENFORCE"}.`
                )
              }
              className={`px-3 py-1.5 rounded-lg text-xs font-semibold cursor-pointer disabled:opacity-50 ${
                policy?.mode === "ENFORCE"
                  ? "bg-indigo-600 text-white"
                  : "bg-rose-600 text-white"
              }`}
            >
              Switch to {policy?.mode === "ENFORCE" ? "MONITOR (Safe)" : "ENFORCE"}
            </button>

            <button
              type="button"
              disabled={!isAdmin}
              onClick={() =>
                patchPolicy(
                  { killSwitchEnabled: !policy?.killSwitchEnabled },
                  `Kill switch ${policy?.killSwitchEnabled ? "DISABLED" : "ENABLED"}.`
                )
              }
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold cursor-pointer disabled:opacity-50 ${
                policy?.killSwitchEnabled
                  ? "bg-emerald-600 text-white"
                  : "bg-amber-600 text-white"
              }`}
            >
              <PowerOff className="w-3.5 h-3.5" />
              <span>
                {policy?.killSwitchEnabled ? "Disable Kill Switch" : "Enable Emergency Kill Switch"}
              </span>
            </button>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
            <label className="space-y-1">
              <span className="text-[11px] text-slate-500">Log Threshold</span>
              <input
                type="number"
                disabled={!isAdmin}
                value={thresholdsDraft.logThreshold}
                onChange={(e) =>
                  setThresholdsDraft((p) => ({ ...p, logThreshold: Number(e.target.value) }))
                }
                className="w-full px-2 py-1.5 rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[11px] text-slate-500">Challenge</span>
              <input
                type="number"
                disabled={!isAdmin}
                value={thresholdsDraft.challengeThreshold}
                onChange={(e) =>
                  setThresholdsDraft((p) => ({ ...p, challengeThreshold: Number(e.target.value) }))
                }
                className="w-full px-2 py-1.5 rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[11px] text-slate-500">Tarpit</span>
              <input
                type="number"
                disabled={!isAdmin}
                value={thresholdsDraft.tarpitThreshold}
                onChange={(e) =>
                  setThresholdsDraft((p) => ({ ...p, tarpitThreshold: Number(e.target.value) }))
                }
                className="w-full px-2 py-1.5 rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[11px] text-slate-500">Rate Limit</span>
              <input
                type="number"
                disabled={!isAdmin}
                value={thresholdsDraft.rateLimitThreshold}
                onChange={(e) =>
                  setThresholdsDraft((p) => ({ ...p, rateLimitThreshold: Number(e.target.value) }))
                }
                className="w-full px-2 py-1.5 rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[11px] text-slate-500">Temp Block</span>
              <input
                type="number"
                disabled={!isAdmin}
                value={thresholdsDraft.tempBlockThreshold}
                onChange={(e) =>
                  setThresholdsDraft((p) => ({ ...p, tempBlockThreshold: Number(e.target.value) }))
                }
                className="w-full px-2 py-1.5 rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[11px] text-slate-500">Perm Recommend</span>
              <input
                type="number"
                disabled={!isAdmin}
                value={thresholdsDraft.permRecommendThreshold}
                onChange={(e) =>
                  setThresholdsDraft((p) => ({ ...p, permRecommendThreshold: Number(e.target.value) }))
                }
                className="w-full px-2 py-1.5 rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[11px] text-slate-500">Retention (days)</span>
              <input
                type="number"
                min={1}
                max={365}
                disabled={!isAdmin}
                value={retentionDays}
                onChange={(e) => setRetentionDays(Number(e.target.value))}
                className="w-full px-2 py-1.5 rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[11px] text-slate-500">Tarpit Max (ms)</span>
              <input
                type="number"
                min={100}
                max={3000}
                disabled={!isAdmin}
                value={tarpitDelayMs}
                onChange={(e) => setTarpitDelayMs(Number(e.target.value))}
                className="w-full px-2 py-1.5 rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
              />
            </label>
          </div>

          {isAdmin && (
            <button
              type="button"
              onClick={() =>
                patchPolicy(
                  {
                    retentionDays,
                    maxBlockDurationHours: maxBlockHours,
                    tarpitDelayMs,
                    tarpitMaxConcurrency,
                    thresholds: thresholdsDraft,
                  },
                  "Firewall thresholds & retention settings updated."
                )
              }
              className="px-3.5 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold cursor-pointer"
            >
              Save Policy & Thresholds (Requires Sudo)
            </button>
          )}
        </div>

        {/* Right: Manual Block/Unblock + Tenant Allowlist */}
        <div className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-5">
          <div>
            <h2 className="text-sm font-bold text-slate-900 dark:text-white flex items-center gap-2 mb-3">
              <ShieldOff className="w-4 h-4 text-rose-500" />
              <span>Manual Block / Unblock IP (Admin Only)</span>
            </h2>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-xs">
              <input
                type="text"
                disabled={!isAdmin}
                value={manualIp}
                onChange={(e) => setManualIp(e.target.value)}
                placeholder="Public IP (e.g. 203.0.113.45)"
                className="px-2.5 py-1.5 rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
              />
              <input
                type="text"
                disabled={!isAdmin}
                value={manualReason}
                onChange={(e) => setManualReason(e.target.value)}
                placeholder="Mandatory audit reason..."
                className="px-2.5 py-1.5 rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
              />
              <input
                type="number"
                min={1}
                max={policy?.maxBlockDurationHours ?? 24}
                disabled={!isAdmin}
                value={manualHours}
                onChange={(e) => setManualHours(Number(e.target.value))}
                placeholder="Hours"
                className="px-2.5 py-1.5 rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
              />
            </div>
            {isAdmin && (
              <div className="flex gap-2 mt-2">
                <button
                  type="button"
                  onClick={() =>
                    runManualControl(
                      {
                        action: "MANUAL_BLOCK",
                        ipAddress: manualIp,
                        reason: manualReason,
                        durationHours: manualHours,
                      },
                      `Manually blocked ${manualIp} for ${manualHours}h.`
                    )
                  }
                  className="px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-xs font-semibold cursor-pointer"
                >
                  Block IP
                </button>
                <button
                  type="button"
                  onClick={() =>
                    runManualControl(
                      {
                        action: "UNBLOCK",
                        ipAddress: manualIp,
                        reason: manualReason || "Admin manual unblock",
                      },
                      `Unblocked ${manualIp} and reset score.`
                    )
                  }
                  className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-semibold cursor-pointer"
                >
                  Unblock IP
                </button>
              </div>
            )}
          </div>

          <div className="border-t border-slate-200 dark:border-slate-800 pt-4">
            <h3 className="text-xs font-bold text-slate-800 dark:text-slate-200 mb-2">
              Protected Allowlist (Never Blocked or Delayed)
            </h3>
            {isAdmin && (
              <div className="flex gap-2 mb-3 text-xs">
                <input
                  type="text"
                  value={allowIp}
                  onChange={(e) => setAllowIp(e.target.value)}
                  placeholder="My Office / Trusted IP"
                  className="flex-1 px-2.5 py-1.5 rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
                />
                <input
                  type="text"
                  value={allowReason}
                  onChange={(e) => setAllowReason(e.target.value)}
                  placeholder="Reason (e.g. Admin office IP)"
                  className="flex-1 px-2.5 py-1.5 rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
                />
                <button
                  type="button"
                  onClick={() =>
                    runManualControl(
                      {
                        action: "ADD_ALLOWLIST",
                        ipAddress: allowIp,
                        reason: allowReason || "Trusted operator IP",
                      },
                      `Added ${allowIp} to protected allowlist.`
                    )
                  }
                  className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white font-semibold cursor-pointer"
                >
                  Add
                </button>
              </div>
            )}

            <div className="space-y-1.5 max-h-36 overflow-y-auto text-xs">
              {allowlistEntries.length === 0 ? (
                <p className="text-slate-500 italic">No explicit allowlist IPs added yet (RFC1918 private & loopback ranges are always auto-safeguarded).</p>
              ) : (
                allowlistEntries.map((entry) => (
                  <div
                    key={entry.id}
                    className="p-2 rounded bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex items-center justify-between"
                  >
                    <div>
                      <span className="font-mono font-bold text-slate-900 dark:text-white">
                        {entry.ipAddress}
                      </span>
                      <span className="ml-2 text-slate-500">{entry.reason}</span>
                    </div>
                    {isAdmin && (
                      <button
                        type="button"
                        onClick={() =>
                          runManualControl(
                            { action: "REMOVE_ALLOWLIST", entryId: entry.id },
                            `Removed ${entry.ipAddress} from allowlist.`
                          )
                        }
                        className="text-rose-500 hover:text-rose-600 cursor-pointer"
                        aria-label={`Remove ${entry.ipAddress}`}
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Per-IP Forensic Timeline Modal */}
      {selectedTimelineIp && timeline && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-xs">
          <div className="w-full max-w-3xl max-h-[90vh] overflow-y-auto bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl shadow-2xl p-6 space-y-5">
            <div className="flex items-start justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-3">
              <div>
                <h3 className="text-base font-bold text-slate-900 dark:text-white font-mono">
                  IP Forensic Timeline: {timeline.ipAddress}
                </h3>
                <p className="text-xs text-slate-500 mt-0.5">
                  {[timeline.geoCountry, timeline.asn, timeline.asOrg].filter(Boolean).join(" · ") ||
                    "GeoIP/ASN not cached"}{" "}
                  · Current Score: <strong>{timeline.summary.currentScore}</strong>
                </p>
              </div>
              <button
                type="button"
                onClick={() => setSelectedTimelineIp(null)}
                className="p-1 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
              >
                <X className="w-4 h-4 text-slate-500" />
              </button>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
              <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                <span className="text-slate-500 block">Challenges</span>
                <strong className="text-sm text-slate-900 dark:text-white">
                  {timeline.summary.challengesIssued} ({timeline.summary.challengesPassed}✓ /{" "}
                  {timeline.summary.challengesFailed}✗)
                </strong>
              </div>
              <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                <span className="text-slate-500 block">Tarpit Wasted</span>
                <strong className="text-sm text-slate-900 dark:text-white">
                  {timeline.summary.tarpitSecondsWasted}s ({timeline.summary.tarpitHits}x)
                </strong>
              </div>
              <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                <span className="text-slate-500 block">Temp Blocks</span>
                <strong className="text-sm text-slate-900 dark:text-white">
                  {timeline.summary.tempBlocksCount}
                </strong>
              </div>
              <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                <span className="text-slate-500 block">Status / Expiry</span>
                <strong className="text-xs text-slate-900 dark:text-white">
                  {timeline.isAllowlisted
                    ? "ALLOWLISTED"
                    : timeline.summary.permanentBlockStatus === "APPROVED"
                    ? "PERM BLOCKED"
                    : timeline.summary.activeBlockedUntil
                    ? `Expires ${formatRelativeTime(timeline.summary.activeBlockedUntil)}`
                    : "Active monitoring"}
                </strong>
              </div>
            </div>

            {timeline.linkedAlerts.length > 0 && (
              <div className="space-y-1.5">
                <h4 className="text-xs font-bold uppercase tracking-wider text-slate-500">
                  Linked SOC Incidents ({timeline.linkedAlerts.length})
                </h4>
                <div className="flex flex-wrap gap-2">
                  {timeline.linkedAlerts.map((al) => (
                    <Link
                      key={al.id}
                      href={`/alerts?alertId=${encodeURIComponent(al.id)}`}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-rose-500/10 border border-rose-500/20 text-xs text-rose-700 dark:text-rose-300 font-semibold hover:underline"
                    >
                      <span>{al.severity}: {al.title}</span>
                      <ExternalLink className="w-3 h-3" />
                    </Link>
                  ))}
                </div>
              </div>
            )}

            <div className="space-y-2 max-h-80 overflow-y-auto pr-1">
              {timeline.timeline.map((ev) => (
                <div
                  key={ev.id}
                  className="p-3 rounded-lg bg-slate-50 dark:bg-slate-950/70 border border-slate-200 dark:border-slate-800 text-xs space-y-1"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-bold text-slate-900 dark:text-white">
                      [{ev.kind}] {ev.title}
                    </span>
                    <span className="text-[11px] text-slate-500">
                      {formatRelativeTime(ev.timestamp)}
                    </span>
                  </div>
                  <p className="text-slate-600 dark:text-slate-400">{ev.detail}</p>
                  {ev.expiresAt && (
                    <p className="text-[11px] text-amber-600 dark:text-amber-400">
                      Expires: {new Date(ev.expiresAt).toLocaleString()}
                    </p>
                  )}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      <ReauthModal
        isOpen={reauthOpen}
        onClose={() => {
          setReauthOpen(false);
          setPendingAdminAction(null);
        }}
        onSuccess={async () => {
          setReauthOpen(false);
          if (pendingAdminAction) {
            const fn = pendingAdminAction;
            setPendingAdminAction(null);
            await fn();
          }
        }}
        actionTitle="Adaptive Firewall Security Controls"
      />
    </div>
  );
}
