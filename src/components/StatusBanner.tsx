import React from "react";
import { AlertTriangle, Database, Info } from "lucide-react";

interface StatusBannerProps {
  currentStage?: number;
  stageName?: string;
}

export function StatusBanner({
  currentStage = 1,
  stageName = "Stage 1: Responsive Dashboard & Events UI",
}: StatusBannerProps) {
  return (
    <div
      role="region"
      aria-label="Application environment status"
      className="bg-amber-500/10 border-l-4 border-amber-500 rounded-r-lg p-4 mb-6 shadow-sm"
    >
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3">
        <div className="flex items-start sm:items-center gap-3">
          <div className="p-2 rounded-md bg-amber-500/20 text-amber-400 shrink-0">
            <AlertTriangle className="w-5 h-5" aria-hidden="true" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="text-xs font-bold tracking-wider uppercase px-2 py-0.5 rounded bg-amber-500/20 text-amber-300">
                Synthetic Demo Environment
              </span>
              <span className="text-xs text-slate-400 font-mono">
                {stageName}
              </span>
            </div>
            <p className="text-xs sm:text-sm text-slate-300 mt-0.5">
              Currently presenting clearly labelled <strong>sample security data</strong>. Real PostgreSQL persistence and live event ingestion will be connected in Stages 2 &amp; 4.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 text-xs text-slate-400 bg-slate-900/60 px-3 py-1.5 rounded border border-slate-800 shrink-0">
          <Database className="w-3.5 h-3.5 text-amber-400" />
          <span>Storage: In-Memory Sample</span>
        </div>
      </div>
    </div>
  );
}
