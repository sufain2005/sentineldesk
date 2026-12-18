import { Detector, DetectorEvent, DetectorContext, registerDetector } from "./types";
import { upsertDetectorAlert } from "./alert-helper";
import { SecurityAlert } from "@/types/security";

export const INJECTION_RULE_ID = "RULE_INJECTION_PROBING_SIGNAL";

interface PatternCheck {
  category: "SQLi" | "XSS" | "PATH_TRAVERSAL" | "SSRF";
  regex: RegExp;
}

const INJECTION_PATTERNS: PatternCheck[] = [
  {
    category: "SQLi",
    regex: /(\bunion\s+select\b|\bor\s+1\s*=\s*1\b|'\s*or\s*'1'\s*=\s*'1|--\s*$|;\s*drop\s+table\b|\bsleep\s*\(\s*\d+\s*\))/i,
  },
  {
    category: "XSS",
    regex: /(<\s*script\b|javascript:|onerror\s*=|onload\s*=|<\s*iframe\b)/i,
  },
  {
    category: "PATH_TRAVERSAL",
    regex: /(\.\.\/|\.\.\\|%2e%2e%2f|%2e%2e\/|\.\.%2f|\/etc\/passwd\b)/i,
  },
  {
    category: "SSRF",
    regex: /(https?:\/\/(?:127\.0\.0\.1|localhost|169\.254\.169\.254|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+)|file:\/\/)/i,
  },
];

export function detectInjectionSignals(input: string): string[] {
  if (!input) return [];
  let decoded = input;
  try {
    decoded = decodeURIComponent(input);
  } catch {
    // Keep raw string if malformed URI encoding
  }
  const combined = `${input} ${decoded}`;
  const matched: string[] = [];
  for (const check of INJECTION_PATTERNS) {
    if (check.regex.test(combined)) {
      matched.push(check.category);
    }
  }
  return matched;
}

/**
 * Injection Probing Detector (Signal Only — never blocks)
 * Inspects path and query strings for SQLi, XSS, path traversal, and SSRF patterns.
 * MITRE ATT&CK: T1190 (Exploit Public-Facing Application)
 */
export const injectionProbingDetector: Detector = {
  id: INJECTION_RULE_ID,
  name: "Web Injection & SSRF Probing",
  mitreTechnique: "T1190",
  tactic: "Initial Access",
  severity: "HIGH",

  async evaluate(event: DetectorEvent, ctx: DetectorContext): Promise<SecurityAlert | null> {
    const rawPath =
      event.path ||
      (typeof event.metadata?.path === "string" ? event.metadata.path : "") ||
      "";
    const rawQuery =
      typeof event.metadata?.query === "string" ? event.metadata.query : "";
    const target = [rawPath, rawQuery].filter(Boolean).join("?");

    const signals = detectInjectionSignals(target);
    if (signals.length === 0) {
      return null;
    }

    const { alert } = await upsertDetectorAlert({
      organisationId: ctx.organisationId,
      eventSourceId: ctx.eventSourceId,
      sourceName: ctx.sourceName,
      groupKey: `injection:${event.sourceIp}`,
      account: `ip:${event.sourceIp}`,
      title: `Injection Probing Signal (${signals.join(", ")})`,
      description: `Detected ${signals.join(", ")} probing pattern(s) from IP ${event.sourceIp} targeting path '${rawPath.slice(0, 120)}'. Signal only.`,
      severity: this.severity,
      detectionRule: this.id,
      mitreTechnique: this.mitreTechnique,
      mitreTactic: this.tactic,
      eventId: event.id,
    });

    return alert;
  },
};

registerDetector(injectionProbingDetector);
