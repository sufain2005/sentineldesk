import React from "react";
import { SAMPLE_EVENTS } from "@/data/sampleData";
import { EventsTable } from "@/components/EventsTable";
import { StatusBanner } from "@/components/StatusBanner";
import { Radio, RefreshCw, Terminal, Download, ShieldCheck } from "lucide-react";

export const metadata = {
  title: "Security Events | Sentinel Desk",
  description: "Browse, filter, and inspect incoming security telemetry logs.",
};

export default function EventsPage() {
  return (
    <div className="space-y-6">
      {/* Sample Data Notice */}
      <StatusBanner
        currentStage={1}
        stageName="Stage 1: Events Explorer & Telemetry Feed"
      />

      {/* Header and Telemetry Stream Status */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-slate-800/80">
        <div>
          <div className="flex items-center gap-2">
            <span className="p-1.5 rounded-lg bg-indigo-500/10 text-indigo-400 border border-indigo-500/20">
              <Radio className="w-4 h-4" />
            </span>
            <h2 className="text-2xl font-bold tracking-tight text-white">
              Security Events Stream
            </h2>
          </div>
          <p className="text-sm text-slate-400 mt-1">
            Query, filter, and analyze real-time security events captured across all registered event sources.
          </p>
        </div>

        <div className="flex items-center gap-3 text-xs">
          <div className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-slate-400 font-mono">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
            <span>Ingestion Rate: 42 eps</span>
          </div>
        </div>
      </div>

      {/* Interactive Events Table with Loading / Empty / Error demonstration controls */}
      <EventsTable initialEvents={SAMPLE_EVENTS} />
    </div>
  );
}
