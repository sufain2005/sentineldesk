"use client";

import React, { useState, useEffect } from "react";
import Link from "next/link";
import {
  ShieldAlert,
  Radio,
  Layers,
  AlertTriangle,
  ArrowRight,
  Sparkles,
  Building2,
} from "lucide-react";
import { MetricCard } from "@/components/MetricCard";
import { SeverityBadge } from "@/components/SeverityBadge";
import { StatusBanner } from "@/components/StatusBanner";
import { formatRelativeTime } from "@/lib/utils";
import { useOrganisation } from "@/components/OrganisationProvider";
import { DashboardSummary, SecurityAlert, SecurityEvent } from "@/types/security";

export default function DashboardPage() {
  const { currentOrg, currentUser } = useOrganisation();
  const [loading, setLoading] = useState(true);
  const [data, setData] = useState<{
    summary: DashboardSummary | null;
    recentAlerts: SecurityAlert[];
    recentEvents: SecurityEvent[];
    isLiveDatabase: boolean;
  }>({
    summary: null,
    recentAlerts: [],
    recentEvents: [],
    isLiveDatabase: false,
  });

  useEffect(() => {
    let isMounted = true;
    async function loadDashboard() {
      setLoading(true);
      try {
        const res = await fetch(
          `/api/dashboard?orgId=${encodeURIComponent(currentOrg.id)}&userId=${encodeURIComponent(
            currentUser.id
          )}`
        );
        if (res.ok) {
          const json = await res.json();
          if (isMounted) {
            setData({
              summary: json.summary,
              recentAlerts: json.recentAlerts || [],
              recentEvents: json.recentEvents || [],
              isLiveDatabase: json.isLiveDatabase,
            });
          }
        }
      } catch (err) {
        console.error("Failed to load tenant dashboard", err);
      } finally {
        if (isMounted) setLoading(false);
      }
    }

    loadDashboard();
    return () => {
      isMounted = false;
    };
  }, [currentOrg.id, currentUser.id]);

  const summary = data.summary;

  return (
    <div className="space-y-6">
      {/* Security Environment Banner */}
      <StatusBanner statusText="Brute-Force Alert Detection Engine Active" />

      {/* Page Title & Context Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-slate-200 dark:border-slate-800/80">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
              Security Operations Dashboard
            </h2>
            <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-indigo-100 text-indigo-800 dark:bg-indigo-500/20 dark:text-indigo-300 border border-indigo-200 dark:border-indigo-500/30">
              <Building2 className="w-3 h-3" />
              {currentOrg.name}
            </span>
            <span
              className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-bold tracking-wider ${
                currentUser.role === "ADMIN"
                  ? "bg-purple-100 text-purple-700 dark:bg-purple-900/40 dark:text-purple-300 border border-purple-200 dark:border-purple-800"
                  : "bg-blue-100 text-blue-700 dark:bg-blue-900/40 dark:text-blue-300 border border-blue-200 dark:border-blue-800"
              }`}
            >
              {currentUser.role}
            </span>
          </div>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Real-time telemetry and threat posture strictly scoped to customer organisation <code>{currentOrg.id}</code>.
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
          value={summary ? summary.totalEventsCount.toLocaleString() : "..."}
          subtext={`Scoped to ${currentOrg.slug}`}
          icon={Radio}
          variant="info"
          badgeText="Customer Isolated"
        />

        <MetricCard
          title="Open Incidents"
          value={summary ? summary.openAlertsCount : 0}
          subtext="Active triage cases"
          icon={AlertTriangle}
          variant="warning"
          badgeText="Requires Action"
        />

        <MetricCard
          title="Critical Alerts"
          value={summary ? summary.criticalIncidentsCount : 0}
          subtext="P0/P1 incidents for this org"
          icon={ShieldAlert}
          variant="critical"
          badgeText="Active Alert"
        />

        <MetricCard
          title="Monitored Sources"
          value={summary ? summary.activeSourcesCount : 0}
          subtext={`Connected to ${currentOrg.slug}`}
          icon={Layers}
          variant="success"
          badgeText="100% Healthy"
        />
      </div>

      {/* Severity Distribution & Quick Insights */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Severity Distribution Bar */}
        <div className="lg:col-span-2 rounded-xl bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 p-5 shadow-sm dark:shadow-lg">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-800 dark:text-slate-300">
                Event Severity Distribution
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Breakdown of {currentOrg.name} security telemetry
              </p>
            </div>
            <span className="text-xs text-slate-500 font-mono">
              {data.isLiveDatabase ? "Live Postgres" : "Tenant Scoped"}
            </span>
          </div>

          {/* Visual Percentage Bar */}
          <div className="h-4 w-full rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden flex shadow-inner">
            <div
              style={{ width: "3%" }}
              className="bg-rose-500 hover:opacity-90 transition-all"
              title="Critical Events"
            />
            <div
              style={{ width: "5%" }}
              className="bg-orange-500 hover:opacity-90 transition-all"
              title="High Events"
            />
            <div
              style={{ width: "15%" }}
              className="bg-amber-500 hover:opacity-90 transition-all"
              title="Medium Events"
            />
            <div
              style={{ width: "27%" }}
              className="bg-sky-500 hover:opacity-90 transition-all"
              title="Low Events"
            />
            <div
              style={{ width: "50%" }}
              className="bg-slate-400 dark:bg-slate-500 hover:opacity-90 transition-all"
              title="Info Events"
            />
          </div>

          {/* Legend Badges */}
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 mt-5 pt-4 border-t border-slate-100 dark:border-slate-800/80 text-xs">
            <div className="flex items-center gap-2">
              <span className="w-2.5 h-2.5 rounded-full bg-rose-500" />
              <span className="text-slate-600 dark:text-slate-400">Critical:</span>
              <span className="font-semibold text-slate-900 dark:text-slate-200">
                {summary?.severityBreakdown.critical ?? 0}
              </span>
            </div>
            <div className="flex items-center gap-2">
              <span className="w-2.5 h-2.5 rounded-full bg-orange-500" />
              <span className="text-slate-600 dark:text-slate-400">High:</span>
              <span className="font-semibold text-slate-900 dark:text-slate-200">
                {summary?.severityBreakdown.high ?? 0}
              </span>
            </div>
            <div className="flex items-center gap-2">
              <span className="w-2.5 h-2.5 rounded-full bg-amber-500" />
              <span className="text-slate-600 dark:text-slate-400">Medium:</span>
              <span className="font-semibold text-slate-900 dark:text-slate-200">
                {summary?.severityBreakdown.medium ?? 0}
              </span>
            </div>
            <div className="flex items-center gap-2">
              <span className="w-2.5 h-2.5 rounded-full bg-sky-500" />
              <span className="text-slate-600 dark:text-slate-400">Low:</span>
              <span className="font-semibold text-slate-900 dark:text-slate-200">
                {summary?.severityBreakdown.low ?? 0}
              </span>
            </div>
            <div className="flex items-center gap-2">
              <span className="w-2.5 h-2.5 rounded-full bg-slate-400" />
              <span className="text-slate-600 dark:text-slate-400">Info:</span>
              <span className="font-semibold text-slate-900 dark:text-slate-200">
                {summary?.severityBreakdown.info ?? 0}
              </span>
            </div>
          </div>
        </div>

        {/* Rule Engine Blueprint Preview */}
        <div className="rounded-xl bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 p-5 shadow-sm dark:shadow-lg flex flex-col justify-between">
          <div>
            <div className="flex items-center gap-2 text-indigo-600 dark:text-indigo-400 mb-2">
              <Sparkles className="w-4 h-4" />
              <h3 className="text-xs font-bold uppercase tracking-wider text-indigo-700 dark:text-indigo-300">
                Tenant Detection Boundary
              </h3>
            </div>
            <h4 className="text-sm font-semibold text-slate-900 dark:text-white">
              Per-Organisation Rule Engine
            </h4>
            <p className="text-xs text-slate-600 dark:text-slate-400 mt-2 leading-relaxed">
              Detection windows are partitioned by <code>(organisationId, account, eventSource)</code>. Failed logins in Company A will never trigger alerts in Company B.
            </p>
          </div>

          <div className="mt-4 pt-3 border-t border-slate-100 dark:border-slate-800 text-[11px] text-slate-500 font-mono">
            <span>PARTITION BY: organisationId, account</span>
          </div>
        </div>
      </div>

      {/* Two Column Layout: Active Incidents & Ingestion Feed Preview */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Active Alerts Preview */}
        <div className="rounded-xl bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 p-5 shadow-sm dark:shadow-lg">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-800 dark:text-slate-300">
                Active Security Alerts
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Incidents for {currentOrg.name} ({data.recentAlerts.length} active)
              </p>
            </div>
            <Link
              href="/alerts"
              className="text-xs text-indigo-600 dark:text-indigo-400 hover:text-indigo-700 dark:hover:text-indigo-300 transition flex items-center gap-1 font-medium"
            >
              <span>Alert Queue</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          </div>

          <div className="space-y-3">
            {data.recentAlerts.length === 0 ? (
              <div className="py-8 text-center text-xs text-slate-500">
                No active alerts recorded for {currentOrg.name}.
              </div>
            ) : (
              data.recentAlerts.map((alert) => (
                <div
                  key={alert.id}
                  className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800/80 hover:border-slate-300 dark:hover:border-slate-700 transition"
                >
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-xs text-slate-500 dark:text-slate-400">{alert.id}</span>
                        <SeverityBadge severity={alert.severity} />
                        <span
                          className={`text-[10px] font-bold uppercase px-2 py-0.5 rounded ${
                            alert.status === "OPEN"
                              ? "bg-rose-500/15 text-rose-700 dark:text-rose-300"
                              : alert.status === "INVESTIGATING"
                              ? "bg-amber-500/15 text-amber-700 dark:text-amber-300"
                              : "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                          }`}
                        >
                          {alert.status}
                        </span>
                      </div>
                      <h4 className="text-xs sm:text-sm font-semibold text-slate-900 dark:text-slate-200 mt-1.5">
                        {alert.title}
                      </h4>
                      <p className="text-xs text-slate-600 dark:text-slate-400 mt-1 line-clamp-2">
                        {alert.description}
                      </p>
                    </div>
                  </div>

                  <div className="mt-3 pt-2 border-t border-slate-200 dark:border-slate-800/60 flex items-center justify-between text-[11px] text-slate-500 font-mono">
                    <span>Target: {alert.account}</span>
                    <span>{formatRelativeTime(alert.createdAt)}</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Recent Ingested Events Preview */}
        <div className="rounded-xl bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 p-5 shadow-sm dark:shadow-lg">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-800 dark:text-slate-300">
                Latest Telemetry Stream
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Ingested from {currentOrg.name}&apos;s connected applications
              </p>
            </div>
            <Link
              href="/events"
              className="text-xs text-indigo-600 dark:text-indigo-400 hover:text-indigo-700 dark:hover:text-indigo-300 transition flex items-center gap-1 font-medium"
            >
              <span>View All Events</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          </div>

          <div className="space-y-2.5">
            {data.recentEvents.map((event) => (
              <div
                key={event.id}
                className="p-3 rounded-lg bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800/80 flex items-center justify-between gap-3 text-xs"
              >
                <div className="flex items-center gap-2.5 min-w-0">
                  <SeverityBadge severity={event.severity} />
                  <div className="min-w-0">
                    <p className="font-mono text-indigo-600 dark:text-indigo-300 truncate font-semibold">
                      {event.eventType}
                    </p>
                    <p className="text-[11px] text-slate-600 dark:text-slate-400 font-sans truncate">
                      Target: <span className="font-mono text-slate-800 dark:text-slate-300">{event.account}</span>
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

          <div className="mt-4 pt-3 border-t border-slate-100 dark:border-slate-800/80 text-center">
            <Link
              href="/events"
              className="text-xs text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200 transition inline-flex items-center gap-1 font-medium"
            >
              <span>Filter and inspect all {currentOrg.slug} events</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
}
