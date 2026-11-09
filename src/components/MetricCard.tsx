import React from "react";
import { LucideIcon } from "lucide-react";
import { cn } from "@/lib/utils";

interface MetricCardProps {
  title: string;
  value: string | number;
  subtext: string;
  icon: LucideIcon;
  variant?: "default" | "critical" | "warning" | "success" | "info";
  badgeText?: string;
}

export function MetricCard({
  title,
  value,
  subtext,
  icon: Icon,
  variant = "default",
  badgeText,
}: MetricCardProps) {
  const variantStyles = {
    default: {
      border: "border-slate-800",
      iconBg: "bg-slate-800/60 text-slate-300",
      accent: "text-slate-100",
    },
    critical: {
      border: "border-rose-900/40 hover:border-rose-700/60",
      iconBg: "bg-rose-500/15 text-rose-400",
      accent: "text-rose-400",
    },
    warning: {
      border: "border-amber-900/40 hover:border-amber-700/60",
      iconBg: "bg-amber-500/15 text-amber-400",
      accent: "text-amber-400",
    },
    success: {
      border: "border-emerald-900/40 hover:border-emerald-700/60",
      iconBg: "bg-emerald-500/15 text-emerald-400",
      accent: "text-emerald-400",
    },
    info: {
      border: "border-sky-900/40 hover:border-sky-700/60",
      iconBg: "bg-sky-500/15 text-sky-400",
      accent: "text-sky-400",
    },
  };

  const current = variantStyles[variant];

  return (
    <div
      className={cn(
        "relative rounded-xl bg-slate-900/70 backdrop-blur-sm p-5 border transition-all duration-200 shadow-lg shadow-black/20 flex flex-col justify-between",
        current.border
      )}
    >
      <div className="flex items-start justify-between">
        <div>
          <p className="text-xs font-medium uppercase tracking-wider text-slate-400">{title}</p>
          <div className="mt-2 flex items-baseline gap-2">
            <span className={cn("text-2xl sm:text-3xl font-bold tracking-tight", current.accent)}>
              {value}
            </span>
            {badgeText && (
              <span className="text-[11px] font-semibold px-2 py-0.5 rounded-full bg-slate-800 text-slate-300 border border-slate-700">
                {badgeText}
              </span>
            )}
          </div>
        </div>
        <div className={cn("p-2.5 rounded-lg", current.iconBg)} aria-hidden="true">
          <Icon className="w-5 h-5" />
        </div>
      </div>

      <div className="mt-4 pt-3 border-t border-slate-800/80 flex items-center justify-between text-xs text-slate-400">
        <span>{subtext}</span>
      </div>
    </div>
  );
}
