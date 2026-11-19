"use client";

import React from "react";
import { ShieldCheck, Building2, Database } from "lucide-react";
import { useOrganisation } from "@/components/OrganisationProvider";

interface StatusBannerProps {
  currentStage?: number;
  stageName?: string;
  statusText?: string;
}

export function StatusBanner({
  stageName,
  statusText,
}: StatusBannerProps) {
  const { currentOrg } = useOrganisation();
  const displayStatus = statusText || (stageName ? stageName.replace(/Stage\s*\d+:\s*/gi, "") : "Active SOC Telemetry Stream");

  return (
    <div
      role="region"
      aria-label="Application environment status"
      className="bg-indigo-500/10 border-l-4 border-indigo-500 rounded-r-lg p-4 mb-6 shadow-xs border border-indigo-200/50 dark:border-indigo-500/20"
    >
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3">
        <div className="flex items-start sm:items-center gap-3">
          <div className="p-2 rounded-md bg-indigo-500/20 text-indigo-600 dark:text-indigo-400 shrink-0">
            <ShieldCheck className="w-5 h-5" aria-hidden="true" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs font-bold tracking-wider uppercase px-2 py-0.5 rounded bg-indigo-500/20 text-indigo-700 dark:text-indigo-300">
                Tenant Scoped Environment
              </span>
              <span className="text-xs text-slate-500 dark:text-slate-400 font-mono">
                {displayStatus}
              </span>
            </div>
            <p className="text-xs sm:text-sm text-slate-700 dark:text-slate-300 mt-1">
              Currently scoped to customer: <strong>{currentOrg.name}</strong> (<code>{currentOrg.id}</code>). All queries, metrics, and incident alerts are strictly isolated by organisation ID.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <div className="flex items-center gap-1.5 text-slate-600 dark:text-slate-400 bg-white dark:bg-slate-900/60 px-3 py-1.5 rounded border border-slate-200 dark:border-slate-800 shrink-0 shadow-2xs">
            <Building2 className="w-3.5 h-3.5 text-indigo-500" />
            <span>Isolation: Strict (OWASP A01)</span>
          </div>
          <div className="flex items-center gap-1.5 text-slate-600 dark:text-slate-400 bg-white dark:bg-slate-900/60 px-3 py-1.5 rounded border border-slate-200 dark:border-slate-800 shrink-0 shadow-2xs">
            <Database className="w-3.5 h-3.5 text-emerald-500" />
            <span>Telemetry Pipeline Live</span>
          </div>
        </div>
      </div>
    </div>
  );
}
