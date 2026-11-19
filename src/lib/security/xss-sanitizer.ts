/**
 * Untrusted Log Sanitization & XSS Defense (Stage 8)
 *
 * Essential Check: "Script-like content displays safely"
 *
 * Security Context:
 * In a Security Operations Center, event telemetry originates from untrusted sources
 * (compromised workstations, external attackers, malicious web crawlers).
 * Attackers deliberately craft payloads such as:
 * - `<script>alert('pwned')</script>` inside HTTP User-Agent
 * - `<img src=x onerror=alert(1)>` in account usernames
 * - `"><svg onload=alert(1)>` in location fields
 * - `javascript:fetch('/api/keys')` in deep links
 *
 * Defense-in-Depth Architecture:
 * 1. Server-Side Entity Encoding: Converts raw script tags into HTML entities (&lt;script&gt;).
 * 2. Neutralization of JavaScript Schemes: Disallows `javascript:`, `data:`, `vbscript:`.
 * 3. React JSX Escaping: React auto-escapes interpolated strings in `{event.account}`.
 * 4. CSV Formula Injection Defense: Prepends single quote `'` to fields starting with `=, +, -, @`
 *    to prevent spreadsheet execution on CSV export.
 */

const HTML_ENTITY_MAP: Record<string, string> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#x27;",
  "/": "&#x2F;",
  "`": "&#x60;",
};

const DANGEROUS_SCRIPT_PATTERNS = [
  /<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi,
  /<iframe\b[^<]*(?:(?!<\/iframe>)<[^<]*)*<\/iframe>/gi,
  /javascript\s*:/gi,
  /data\s*:\s*text\/html/gi,
  /vbscript\s*:/gi,
  /on\w+\s*=/gi, // onerror=, onload=, onclick=
];

/**
 * Escapes characters with HTML entities to neutralize script execution.
 */
export function escapeHtml(unsafe: string): string {
  if (!unsafe || typeof unsafe !== "string") return "";
  return unsafe.replace(/[&<>"'`/]/g, (match) => HTML_ENTITY_MAP[match] || match);
}

/**
 * Detects whether a string contains script-like or active executable syntax.
 */
export function containsScriptLikeContent(text: string): boolean {
  if (!text || typeof text !== "string") return false;
  return DANGEROUS_SCRIPT_PATTERNS.some((pattern) => {
    pattern.lastIndex = 0;
    return pattern.test(text);
  });
}

/**
 * Defends against CSV Formula Injection (Spreadsheet Execution)
 * When exported to Excel or Google Sheets, fields starting with `=, +, -, @`
 * can execute arbitrary commands on the analyst's machine.
 */
export function sanitizeCsvField(field: unknown): string {
  if (field === null || field === undefined) return "";
  const str = String(field);

  // If starts with dangerous spreadsheet formula triggers, prepend a single quote
  if (/^[=+\-@\t\r]/.test(str)) {
    return `'${str}`;
  }

  // Escape internal quotes for CSV specification
  if (str.includes('"') || str.includes(",") || str.includes("\n")) {
    return `"${str.replace(/"/g, '""')}"`;
  }

  return str;
}

/**
 * Safely prepares an untrusted security log string for display and export.
 */
export function sanitizeLogText(input: unknown): {
  raw: string;
  safeDisplay: string;
  isMaliciousScript: boolean;
} {
  const raw = String(input ?? "");
  const isMaliciousScript = containsScriptLikeContent(raw);
  const safeDisplay = escapeHtml(raw);

  return {
    raw,
    safeDisplay,
    isMaliciousScript,
  };
}
