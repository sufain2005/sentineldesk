"use client";

import React, { useState, useEffect } from "react";
import { Clock, ShieldCheck } from "lucide-react";
import { ThemeToggle } from "@/components/ThemeToggle";

export function Header() {
  const [utcTime, setUtcTime] = useState<string>("");

  useEffect(() => {
    const updateTime = () => {
      const now = new Date();
      setUtcTime(now.toUTCString().replace("GMT", "UTC"));
    };
    updateTime();
    const interval = setInterval(updateTime, 1000);
    return () => clearInterval(interval);
  }, []);

  return (
    <header className="sticky top-0 z-30 h-16 bg-white/85 dark:bg-slate-950/80 backdrop-blur-md border-b border-slate-200 dark:border-slate-800/80 px-4 sm:px-6 flex items-center justify-between transition-colors">
      <div className="flex items-center gap-3 pl-12 lg:pl-0">
        <div className="flex items-center gap-2">
          <span className="w-2.5 h-2.5 rounded-full bg-emerald-500 animate-pulse" />
          <span className="text-xs font-semibold tracking-wider uppercase text-slate-800 dark:text-slate-300">
            Sentinel SOC Engine
          </span>
        </div>
        <span className="hidden md:inline text-slate-300 dark:text-slate-600">|</span>
        <span className="hidden md:inline text-xs text-slate-500 dark:text-slate-400">
          Portfolio Security Monitoring Workspace
        </span>
      </div>

      <div className="flex items-center gap-2 sm:gap-3 text-xs">
        {/* UTC Clock for Security Analysts */}
        <div className="hidden sm:flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 font-mono">
          <Clock className="w-3.5 h-3.5 text-indigo-500 dark:text-indigo-400" />
          <span>{utcTime || "UTC CLOCK"}</span>
        </div>

        {/* Security Health Indicator */}
        <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-indigo-50 dark:bg-indigo-500/10 border border-indigo-200 dark:border-indigo-500/20 text-indigo-700 dark:text-indigo-300 font-medium">
          <ShieldCheck className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
          <span className="hidden sm:inline">Defenses Active</span>
          <span className="sm:hidden">Active</span>
        </div>

        {/* Theme Toggle Button (Light / Dark) */}
        <ThemeToggle />
      </div>
    </header>
  );
}
