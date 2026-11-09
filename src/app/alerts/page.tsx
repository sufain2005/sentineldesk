import React from "react";
import Link from "next/link";
import { AlertTriangle, ShieldCheck, ArrowLeft, ArrowRight, CheckCircle2 } from "lucide-react";
import { StatusBanner } from "@/components/StatusBanner";
import { SAMPLE_ALERTS } from "@/data/sampleData";
import { SeverityBadge } from "@/components/SeverityBadge";
import { formatRelativeTime } from "@/lib/utils";

export const metadata = {
  title: "Incident Alerts | Sentinel Desk",
  description: "Security incident triage, investigation notes, and status management.",
};

export default function AlertsPage() {
  return (
    <div className="space-y-6">
      <StatusBanner
        currentStage={1}
        stageName="Stage 1: Alerts Queue Preview"
      />

      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-slate-800/80">
        <div>
          <div className="flex items-center gap-2">
            <span className="p-1.5 rounded-lg bg-amber-500/10 text-amber-400 border border-amber-500/20">
              <AlertTriangle className="w-4 h-4" />
            </span>
            <h2 className="text-2xl font-bold tracking-tight text-white">
              Incident Alert Queue
            </h2>
          </div>
          <p className="text-sm text-slate-400 mt-1">
            Aggregated threat detections and triage cases. (Scheduled for Stage 5 &amp; 6 integration)
          </p>
        </div>

        <Link
          href="/events"
          className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-xs text-slate-300 font-medium transition"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          <span>Back to Events Feed</span>
        </Link>
      </div>

      {/* Roadmap Notice Box */}
      <div className="rounded-xl border border-indigo-900/50 bg-indigo-950/20 p-5">
        <h3 className="text-sm font-semibold text-indigo-300 flex items-center gap-2">
          <span>Alert Workflow Roadmap</span>
        </h3>
        <p className="text-xs text-slate-300 mt-2 leading-relaxed">
          Alert generation will be powered by the <strong>Sliding Window Detection Engine (Stage 5)</strong>, which detects 5 failed logins within 5 minutes. Full triage workflows (assigning analysts, writing investigation notes, status transitions, and audit logs) will be enabled in <strong>Stage 6</strong>.
        </p>
      </div>

      {/* Sample Alerts List */}
      <div className="space-y-3">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
          Synthetic Alert Preview ({SAMPLE_ALERTS.length} records)
        </h3>

        {SAMPLE_ALERTS.map((alert) => (
          <div
            key={alert.id}
            className="p-4 rounded-xl bg-slate-900/70 border border-slate-800 space-y-3 shadow-md"
          >
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="font-mono text-xs text-slate-400">{alert.id}</span>
                <SeverityBadge severity={alert.severity} />
                <span
                  className={`text-[10px] font-bold uppercase px-2 py-0.5 rounded ${
                    alert.status === "OPEN"
                      ? "bg-rose-500/15 text-rose-300"
                      : alert.status === "INVESTIGATING"
                      ? "bg-amber-500/15 text-amber-300"
                      : "bg-emerald-500/15 text-emerald-300"
                  }`}
                >
                  Status: {alert.status}
                </span>
              </div>
              <span className="text-xs text-slate-500 font-mono">
                Detected {formatRelativeTime(alert.createdAt)}
              </span>
            </div>

            <div>
              <h4 className="text-sm font-semibold text-slate-100">{alert.title}</h4>
              <p className="text-xs text-slate-400 mt-1 leading-relaxed">{alert.description}</p>
            </div>

            <div className="pt-2 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400 font-mono">
              <span>Account: {alert.account}</span>
              <span>Source: {alert.source}</span>
              <span>Rule: {alert.detectionRule}</span>
              <span>
                Assignee: {alert.assignedTo || "Unassigned"}
              </span>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
