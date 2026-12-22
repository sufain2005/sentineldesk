"use client";

import React, { useState, useEffect, useCallback } from "react";
import { GitMerge, Play, Plus, Lock, CheckCircle2, AlertTriangle } from "lucide-react";
import { StatusBanner } from "@/components/StatusBanner";
import { ReauthModal } from "@/components/ReauthModal";
import { useOrganisation } from "@/components/OrganisationProvider";

interface CorrelationRule {
  id: string;
  name: string;
  description: string;
  ruleType: "THRESHOLD" | "DISTINCT_COUNT" | "SEQUENCE";
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  mitreTechnique?: string | null;
  mitreTactic?: string | null;
  enabled: boolean;
  isBuiltin: boolean;
  autoProposeAction?: string | null;
  autoRun: boolean;
  falsePositiveCount: number;
  triggeredCount: number;
  definition: {
    groupBy: "sourceIp" | "account";
    windowSec: number;
    threshold?: number;
    steps: Array<{ eventTypes: string[]; minCount?: number }>;
    exceptIps?: string[];
  };
}

export default function RulesPage() {
  const { currentOrg, currentUser } = useOrganisation();
  const [rules, setRules] = useState<CorrelationRule[]>([]);
  const [loading, setLoading] = useState(true);
  const [feedback, setFeedback] = useState<{ type: "ok" | "err"; text: string } | null>(null);
  const [dryRunResult, setDryRunResult] = useState<{
    ruleName: string;
    scannedEvents: number;
    wouldAlertCount: number;
    matches: Array<{ entity: string; matchedCount: number; reason: string }>;
  } | null>(null);

  // Rule builder form state
  const [name, setName] = useState("");
  const [ruleType, setRuleType] = useState<"THRESHOLD" | "DISTINCT_COUNT" | "SEQUENCE">("SEQUENCE");
  const [groupBy, setGroupBy] = useState<"sourceIp" | "account">("sourceIp");
  const [windowSec, setWindowSec] = useState(900);
  const [step1Event, setStep1Event] = useState("http.scan.probe");
  const [step2Event, setStep2Event] = useState("INJECTION_SIGNAL");
  const [mitre, setMitre] = useState("T1595 -> T1190");

  const [reauthOpen, setReauthOpen] = useState(false);
  const [pendingAction, setPendingAction] = useState<(() => Promise<void>) | null>(null);

  const loadRules = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch("/api/rules");
      if (res.ok) {
        const d = await res.json();
        setRules(d.rules || []);
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadRules();
  }, [loadRules]);

  const requireAdminAction = (fn: () => Promise<void>) => {
    if (currentUser.role !== "ADMIN") {
      setFeedback({
        type: "err",
        text: `Restricted: Only ADMIN users can create or edit correlation rules (current role: ${currentUser.role}).`,
      });
      return;
    }
    setPendingAction(() => fn);
    setReauthOpen(true);
  };

  const handleToggleRule = (rule: CorrelationRule) => {
    requireAdminAction(async () => {
      const res = await fetch("/api/rules", {
        method: "PATCH",
        headers: { "Content-Type": "application/json", "x-sentinel-csrf": "1" },
        body: JSON.stringify({ ruleId: rule.id, enabled: !rule.enabled }),
      });
      if (res.ok) {
        setFeedback({ type: "ok", text: `Rule '${rule.name}' ${!rule.enabled ? "enabled" : "disabled"} and audit logged.` });
        await loadRules();
      }
    });
  };

  const handleDryRun = async (rule: CorrelationRule) => {
    setFeedback(null);
    const res = await fetch("/api/rules/dry-run", {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-sentinel-csrf": "1" },
      body: JSON.stringify({
        name: rule.name,
        ruleType: rule.ruleType,
        definition: rule.definition,
        severity: rule.severity,
        mitreTechnique: rule.mitreTechnique,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      setFeedback({ type: "err", text: data.error || "Dry run failed." });
      return;
    }
    setDryRunResult({
      ruleName: rule.name,
      scannedEvents: data.scannedEvents,
      wouldAlertCount: data.wouldAlertCount,
      matches: data.matches || [],
    });
  };

  const handleCreateRule = (e: React.FormEvent) => {
    e.preventDefault();
    const steps =
      ruleType === "SEQUENCE"
        ? [{ eventTypes: [step1Event.trim()], minCount: 1 }, { eventTypes: [step2Event.trim()], minCount: 1 }]
        : [{ eventTypes: [step1Event.trim()], minCount: 3 }];

    requireAdminAction(async () => {
      const res = await fetch("/api/rules", {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-sentinel-csrf": "1" },
        body: JSON.stringify({
          name,
          description: `Custom ${ruleType} rule monitoring ${step1Event}`,
          ruleType,
          severity: "HIGH",
          mitreTechnique: mitre,
          mitreTactic: "Initial Access",
          definition: {
            groupBy,
            windowSec: Number(windowSec),
            ...(ruleType !== "SEQUENCE" ? { threshold: 5 } : {}),
            steps,
          },
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setFeedback({ type: "err", text: data.error || "Rule creation failed." });
        return;
      }
      setName("");
      setFeedback({ type: "ok", text: `Custom rule '${data.rule.name}' saved and audit logged.` });
      await loadRules();
    });
  };

  return (
    <div className="space-y-6">
      <StatusBanner statusText="Multi-Step Correlation Engine, Sequence Rules & Safe Dry Run" />

      <div className="border-b border-slate-200 dark:border-slate-800 pb-3">
        <div className="flex items-center gap-2">
          <GitMerge className="w-5 h-5 text-indigo-500" />
          <h2 className="text-2xl font-bold text-slate-900 dark:text-white">
            Correlation Engine &amp; Rule Builder
          </h2>
        </div>
        <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
          Build threshold, distinct-count, and ordered sequence rules for <strong>{currentOrg.name}</strong> with false-positive tracking and zero-alert dry runs.
        </p>
      </div>

      {feedback && (
        <div
          className={`p-3.5 rounded-xl border text-xs flex items-center gap-2 ${
            feedback.type === "ok"
              ? "bg-emerald-50 dark:bg-emerald-950/30 border-emerald-200 dark:border-emerald-800 text-emerald-800 dark:text-emerald-200"
              : "bg-amber-50 dark:bg-amber-950/30 border-amber-200 dark:border-amber-800 text-amber-800 dark:text-amber-200"
          }`}
        >
          {feedback.type === "ok" ? <CheckCircle2 className="w-4 h-4" /> : <AlertTriangle className="w-4 h-4" />}
          <span>{feedback.text}</span>
        </div>
      )}

      {dryRunResult && (
        <div className="p-4 rounded-xl bg-indigo-50 dark:bg-indigo-950/30 border border-indigo-200 dark:border-indigo-800 text-xs space-y-2">
          <p className="font-bold text-indigo-900 dark:text-indigo-200">
            Dry Run Replay ({dryRunResult.ruleName}) — Scanned {dryRunResult.scannedEvents} events · Would trigger {dryRunResult.wouldAlertCount} alert(s) (No alerts created)
          </p>
          {dryRunResult.matches.map((m, idx) => (
            <div key={idx} className="font-mono text-[11px] text-slate-700 dark:text-slate-300">
              • Entity: <strong>{m.entity}</strong> — {m.reason}
            </div>
          ))}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Rule List */}
        <div className="lg:col-span-2 space-y-3">
          {loading ? (
            <p className="text-xs text-slate-400">Loading correlation rules...</p>
          ) : (
            rules.map((r) => (
              <div
                key={r.id}
                className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 space-y-2 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-bold text-sm text-slate-900 dark:text-white">{r.name}</span>
                    <span className="px-2 py-0.5 rounded bg-indigo-500/10 text-indigo-500 font-mono text-[10px]">
                      {r.ruleType}
                    </span>
                    {r.mitreTechnique && (
                      <span className="px-2 py-0.5 rounded bg-purple-500/10 text-purple-500 font-mono text-[10px]">
                        {r.mitreTechnique}
                      </span>
                    )}
                    {r.isBuiltin && (
                      <span className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-[10px]">
                        BUILT-IN
                      </span>
                    )}
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => handleDryRun(r)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 font-semibold"
                    >
                      <Play className="w-3 h-3 text-indigo-500" /> Dry Run (24h)
                    </button>
                    <button
                      type="button"
                      onClick={() => handleToggleRule(r)}
                      className={`px-2.5 py-1 rounded font-semibold ${
                        r.enabled
                          ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
                          : "bg-slate-200 dark:bg-slate-800 text-slate-500"
                      }`}
                    >
                      {r.enabled ? "Enabled" : "Disabled"}
                    </button>
                  </div>
                </div>
                <p className="text-slate-600 dark:text-slate-400">{r.description}</p>
                <p className="font-mono text-[11px] text-slate-500">
                  Group: {r.definition.groupBy} · Window: {r.definition.windowSec}s · Triggered: {r.triggeredCount} · False Positives: {r.falsePositiveCount}
                </p>
              </div>
            ))
          )}
        </div>

        {/* Custom Rule Builder (Admin Only) */}
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4 text-xs h-fit">
          <div className="flex items-center justify-between">
            <h3 className="font-bold text-sm text-slate-900 dark:text-white">Create Correlation Rule</h3>
            <span className="text-[10px] font-semibold px-2 py-0.5 rounded bg-indigo-500/10 text-indigo-500 flex items-center gap-1">
              <Lock className="w-2.5 h-2.5" /> ADMIN ONLY
            </span>
          </div>
          <form onSubmit={handleCreateRule} className="space-y-3">
            <input
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Rule Name"
              className="w-full px-2.5 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950"
            />
            <div className="grid grid-cols-2 gap-2">
              <select
                value={ruleType}
                onChange={(e) => setRuleType(e.target.value as CorrelationRule["ruleType"])}
                className="px-2.5 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950"
              >
                <option value="SEQUENCE">SEQUENCE (Ordered)</option>
                <option value="THRESHOLD">THRESHOLD</option>
                <option value="DISTINCT_COUNT">DISTINCT_COUNT</option>
              </select>
              <select
                value={groupBy}
                onChange={(e) => setGroupBy(e.target.value as "sourceIp" | "account")}
                className="px-2.5 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950"
              >
                <option value="sourceIp">Group by IP</option>
                <option value="account">Group by Account</option>
              </select>
            </div>
            <label className="block space-y-1">
              <span className="text-slate-500">Window (seconds, max 3600)</span>
              <input
                type="number"
                min={30}
                max={3600}
                value={windowSec}
                onChange={(e) => setWindowSec(Number(e.target.value))}
                className="w-full px-2.5 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950"
              />
            </label>
            <input
              type="text"
              required
              value={step1Event}
              onChange={(e) => setStep1Event(e.target.value)}
              placeholder="Step 1 eventType (e.g. auth.login.failed)"
              className="w-full px-2.5 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 font-mono"
            />
            {ruleType === "SEQUENCE" && (
              <input
                type="text"
                required
                value={step2Event}
                onChange={(e) => setStep2Event(e.target.value)}
                placeholder="Step 2 eventType (e.g. auth.login.success)"
                className="w-full px-2.5 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 font-mono"
              />
            )}
            <input
              type="text"
              value={mitre}
              onChange={(e) => setMitre(e.target.value)}
              placeholder="MITRE Tag (e.g. T1078)"
              className="w-full px-2.5 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 font-mono"
            />
            <button
              type="submit"
              className="w-full inline-flex items-center justify-center gap-1.5 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-semibold"
            >
              <Plus className="w-3.5 h-3.5" /> Create Rule
            </button>
          </form>
        </div>
      </div>

      <ReauthModal
        isOpen={reauthOpen}
        onClose={() => {
          setReauthOpen(false);
          setPendingAction(null);
        }}
        onSuccess={async () => {
          if (pendingAction) await pendingAction();
          setPendingAction(null);
        }}
        actionTitle="Modify Correlation Rules"
      />
    </div>
  );
}
