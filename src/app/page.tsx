import React from "react";
import Link from "next/link";
import {
  ShieldAlert,
  Radio,
  Layers,
  AlertTriangle,
  ArrowRight,
  TrendingUp,
  Flame,
  CheckCircle2,
  Clock,
  Sparkles,
  ExternalLink,
} from "lucide-react";
import { SAMPLE_SUMMARY, SAMPLE_ALERTS, SAMPLE_EVENTS } from "@/data/sampleData";
import { MetricCard } from "@/components/MetricCard";
import { SeverityBadge } from "@/components/SeverityBadge";
import { StatusBanner } from "@/components/StatusBanner";
import { formatDateTime, formatRelativeTime } from "@/lib/utils";

export default function DashboardPage() {
  const summary = SAMPLE_SUMMARY;
  const recentAlerts = SAMPLE_ALERTS.slice(0, 3);
  const recentEvents = SAMPLE_EVENTS.slice(0, 5);

  return (
    <div className="space-y-6">
      {/* Explicit Prototype & Sample Data Banner */}
      <StatusBanner
        currentStage={1}
        stageName="Stage 1: Core Dashboard & Events UI"
      />

      {/* Page Title & Context Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-slate-800/80">
        <div>
          <h2 className="text-2xl font-bold tracking-tight text-white flex items-center gap-2">
            Security Operations Dashboard
          </h2>
          <p className="text-sm text-slate-400 mt-1">
            Real-time telemetry overview, critical incident detection, and active threat posture.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <Link
            href="/events"
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold shadow-md shadow-indigo-600/20 transition"
          >
            <Radio className="w-4 h-4" />
            <span>Explore Events Stream</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </Link>
        </div>
      </div>

      {/* Summary Cards Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          title="Total Events Ingested"
          value={summary.totalEventsCount.toLocaleString()}
          subtext="Telemetry ingested across 5 active sources"
          icon={Radio}
          variant="info"
          badgeText="+12.4% 24h"
        />

        <MetricCard
          title="Open Incidents"
          value={summary.openAlertsCount}
          subtext="2 active triage, 2 pending investigation"
          icon={AlertTriangle}
          variant="warning"
          badgeText="Requires Action"
        />

        <MetricCard
          title="Critical Alerts"
          value={summary.criticalIncidentsCount}
          subtext="Immediate triage needed (P0/P1)"
          icon={ShieldAlert}
          variant="critical"
          badgeText="Active Alert"
        />

        <MetricCard
          title="Monitored Sources"
          value={summary.activeSourcesCount}
          subtext="Auth, CloudTrail, Okta, Bastion, API Gateway"
          icon={Layers}
          variant="success"
          badgeText="100% Healthy"
        />
      </div>

      {/* Severity Distribution & Quick Insights */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Severity Distribution Bar */}
        <div className="lg:col-span-2 rounded-xl bg-slate-900/70 border border-slate-800 p-5 shadow-lg">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
                Event Severity Distribution
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Breakdown of synthetic events categorized by impact level
              </p>
            </div>
            <span className="text-xs text-slate-500 font-mono">Sample Telemetry</span>
          </div>

          {/* Visual Percentage Bar */}
          <div className="h-4 w-full rounded-full bg-slate-800 overflow-hidden flex shadow-inner">
            <div
              style={{ width: "2%" }}
              className="bg-rose-500 hover:opacity-90 transition-all"
              title="Critical: 18 (0.1%)"
            />
            <div
              style={{ width: "4%" }}
              className="bg-orange-500 hover:opacity-90 transition-all"
              title="High: 142 (1.0%)"
            />
            <div
              style={{ width: "14%" }}
              className="bg-amber-500 hover:opacity-90 transition-all"
              title="Medium: 890 (6.0%)"
            />
            <div
              style={{ width: "25%" }}
              className="bg-sky-500 hover:opacity-90 transition-all"
              title="Low: 4,120 (27.8%)"
            />
            <div
              style={{ width: "55%" }}
              className="bg-slate-500 hover:opacity-90 transition-all"
              title="Info: 9,650 (65.1%)"
            />
          </div>

          {/* Legend Badges */}
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 mt-5 pt-4 border-t border-slate-800/80 text-xs">
            <div className="flex items-center gap-2">
              <span className="w-2.5 h-2.5 rounded-full bg-rose-500" />
              <span className="text-slate-400">Critical:</span>
              <span className="font-semibold text-slate-200">18</span>
            </div>
            <div className="flex items-center gap-2">
              <span className="w-2.5 h-2.5 rounded-full bg-orange-500" />
              <span className="text-slate-400">High:</span>
              <span className="font-semibold text-slate-200">142</span>
            </div>
            <div className="flex items-center gap-2">
              <span className="w-2.5 h-2.5 rounded-full bg-amber-500" />
              <span className="text-slate-400">Medium:</span>
              <span className="font-semibold text-slate-200">890</span>
            </div>
            <div className="flex items-center gap-2">
              <span className="w-2.5 h-2.5 rounded-full bg-sky-500" />
              <span className="text-slate-400">Low:</span>
              <span className="font-semibold text-slate-200">4,120</span>
            </div>
            <div className="flex items-center gap-2">
              <span className="w-2.5 h-2.5 rounded-full bg-slate-400" />
              <span className="text-slate-400">Info:</span>
              <span className="font-semibold text-slate-200">9,650</span>
            </div>
          </div>
        </div>

        {/* Rule Engine Blueprint Preview (Stage 5 context) */}
        <div className="rounded-xl bg-slate-900/70 border border-slate-800 p-5 shadow-lg flex flex-col justify-between">
          <div>
            <div className="flex items-center gap-2 text-indigo-400 mb-2">
              <Sparkles className="w-4 h-4" />
              <h3 className="text-xs font-bold uppercase tracking-wider text-indigo-300">
                Target Detection Pipeline
              </h3>
            </div>
            <h4 className="text-sm font-semibold text-white">
              Brute-Force Rate Limiter (Stage 5)
            </h4>
            <p className="text-xs text-slate-400 mt-2 leading-relaxed">
              Sentinel Desk’s detection engine monitors ingested logs for <strong>5 failed login attempts</strong> within a <strong>5-minute sliding window</strong> for the same account and event source.
            </p>
          </div>

          <div className="mt-4 pt-3 border-t border-slate-800 text-[11px] text-slate-500 font-mono">
            <span>RULE: FAILED_LOGINS &gt;= 5 / 300s</span>
          </div>
        </div>
      </div>

      {/* Two Column Layout: Active Incidents & Ingestion Feed Preview */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Active Alerts Preview */}
        <div className="rounded-xl bg-slate-900/70 border border-slate-800 p-5 shadow-lg">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
                Active Security Alerts
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Incidents requiring analyst triage (Sample Preview)
              </p>
            </div>
            <Link
              href="/alerts"
              className="text-xs text-indigo-400 hover:text-indigo-300 transition flex items-center gap-1 font-medium"
            >
              <span>Alert Queue</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          </div>

          <div className="space-y-3">
            {recentAlerts.map((alert) => (
              <div
                key={alert.id}
                className="p-3.5 rounded-lg bg-slate-950/60 border border-slate-800/80 hover:border-slate-700 transition"
              >
                <div className="flex items-start justify-between gap-3">
                  <div>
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
                        {alert.status}
                      </span>
                    </div>
                    <h4 className="text-xs sm:text-sm font-semibold text-slate-200 mt-1.5">
                      {alert.title}
                    </h4>
                    <p className="text-xs text-slate-400 mt-1 line-clamp-2">
                      {alert.description}
                    </p>
                  </div>
                </div>

                <div className="mt-3 pt-2 border-t border-slate-800/60 flex items-center justify-between text-[11px] text-slate-500 font-mono">
                  <span>Account: {alert.account}</span>
                  <span>{formatRelativeTime(alert.createdAt)}</span>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Recent Ingested Events Preview */}
        <div className="rounded-xl bg-slate-900/70 border border-slate-800 p-5 shadow-lg">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
                Latest Telemetry Stream
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Raw events streamed from monitored services (Sample Data)
              </p>
            </div>
            <Link
              href="/events"
              className="text-xs text-indigo-400 hover:text-indigo-300 transition flex items-center gap-1 font-medium"
            >
              <span>View All Events</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          </div>

          <div className="space-y-2.5">
            {recentEvents.map((event) => (
              <div
                key={event.id}
                className="p-3 rounded-lg bg-slate-950/60 border border-slate-800/80 flex items-center justify-between gap-3 text-xs"
              >
                <div className="flex items-center gap-2.5 min-w-0">
                  <SeverityBadge severity={event.severity} />
                  <div className="min-w-0">
                    <p className="font-mono text-indigo-300 truncate">
                      {event.eventType}
                    </p>
                    <p className="text-[11px] text-slate-400 font-sans truncate">
                      Target: <span className="font-mono text-slate-300">{event.account}</span>
                    </p>
                  </div>
                </div>

                <div className="text-right shrink-0 font-mono text-[11px] text-slate-500">
                  <div>{event.sourceIp}</div>
                  <div>{formatRelativeTime(event.timestamp)}</div>
                </div>
              </div>
            ))}
          </div>

          <div className="mt-4 pt-3 border-t border-slate-800/80 text-center">
            <Link
              href="/events"
              className="text-xs text-slate-400 hover:text-slate-200 transition inline-flex items-center gap-1 font-medium"
            >
              <span>Filter and inspect all security events in detail</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
}
