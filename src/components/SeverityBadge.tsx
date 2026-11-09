import React from "react";
import { Severity } from "@/types/security";
import { cn } from "@/lib/utils";

interface SeverityBadgeProps {
  severity: Severity;
  className?: string;
}

export function SeverityBadge({ severity, className }: SeverityBadgeProps) {
  const configs: Record<Severity, { bg: string; text: string; border: string; dot: string; label: string }> = {
    CRITICAL: {
      bg: "bg-rose-500/10",
      text: "text-rose-400",
      border: "border-rose-500/30",
      dot: "bg-rose-500",
      label: "CRITICAL",
    },
    HIGH: {
      bg: "bg-orange-500/10",
      text: "text-orange-400",
      border: "border-orange-500/30",
      dot: "bg-orange-500",
      label: "HIGH",
    },
    MEDIUM: {
      bg: "bg-amber-500/10",
      text: "text-amber-400",
      border: "border-amber-500/30",
      dot: "bg-amber-500",
      label: "MEDIUM",
    },
    LOW: {
      bg: "bg-sky-500/10",
      text: "text-sky-400",
      border: "border-sky-500/30",
      dot: "bg-sky-400",
      label: "LOW",
    },
    INFO: {
      bg: "bg-slate-500/10",
      text: "text-slate-400",
      border: "border-slate-500/30",
      dot: "bg-slate-400",
      label: "INFO",
    },
  };

  const config = configs[severity] || configs.INFO;

  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold uppercase tracking-wider border",
        config.bg,
        config.text,
        config.border,
        className
      )}
      aria-label={`Severity level: ${config.label}`}
    >
      <span className={cn("w-1.5 h-1.5 rounded-full animate-pulse", config.dot)} aria-hidden="true" />
      {config.label}
    </span>
  );
}
