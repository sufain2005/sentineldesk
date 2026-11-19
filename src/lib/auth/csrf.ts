import { NextRequest } from "next/server";

/**
 * Validates Cross-Site Request Forgery (CSRF) defenses on state-changing HTTP requests.
 * Evaluates origin/referer headers and checks custom X-Sentinel-CSRF verification tokens.
 */
export function verifyCsrfProtection(req: NextRequest): { valid: boolean; reason?: string } {
  const method = req.method.toUpperCase();

  // Safe HTTP read methods are exempt from CSRF checks
  if (["GET", "HEAD", "OPTIONS"].includes(method)) {
    return { valid: true };
  }

  // Check 1: Custom header verification (browsers forbid cross-origin standard forms from setting custom headers)
  const csrfHeader = req.headers.get("x-sentinel-csrf");
  if (csrfHeader === "1" || csrfHeader === "true" || csrfHeader) {
    return { valid: true };
  }

  // Check 2: Origin and Referer validation
  const origin = req.headers.get("origin");
  const host = req.headers.get("x-forwarded-host") || req.headers.get("host");

  if (origin && host) {
    try {
      const originUrl = new URL(origin);
      if (originUrl.host === host) {
        return { valid: true };
      }
    } catch {
      return { valid: false, reason: "Malformed Origin header." };
    }
  }

  const referer = req.headers.get("referer");
  if (referer && host) {
    try {
      const refererUrl = new URL(referer);
      if (refererUrl.host === host) {
        return { valid: true };
      }
    } catch {
      return { valid: false, reason: "Malformed Referer header." };
    }
  }

  return {
    valid: false,
    reason: "CSRF check failed: Missing or mismatched Origin/Referer and missing X-Sentinel-CSRF header.",
  };
}
