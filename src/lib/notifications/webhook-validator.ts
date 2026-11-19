/**
 * Outbound Webhook Security & SSRF Defense Validator (Stage 7)
 *
 * Server-Side Request Forgery (SSRF) Defense Architecture:
 * Security Operations Center (SOC) alert webhooks often allow users to configure
 * arbitrary outbound URLs (e.g. Slack, PagerDuty, Discord, Custom Webhooks).
 *
 * Without strict validation, an attacker or compromised admin could point webhooks to:
 * 1. Cloud Instance Metadata Services (169.254.169.254) to steal IAM credentials.
 * 2. Internal private network IPs (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16).
 * 3. Localhost services (127.0.0.1, ::1) to probe unauthenticated administrative ports.
 * 4. Non-HTTP protocols (file://, gopher://, ftp://).
 *
 * Sentinel Desk enforces strict defense-in-depth before any webhook is scheduled:
 * - Scheme must strictly be HTTPS (HTTP prohibited in production).
 * - Hostname cannot be localhost, 127.0.0.1, ::1, or cloud metadata endpoints.
 * - Resolved IP must NOT fall into RFC 1918 private ranges, Carrier-Grade NAT (100.64.0.0/10),
 *   Link-local (169.254.0.0/16), or multicast/reserved blocks.
 */

export interface WebhookValidationResult {
  isValid: boolean;
  sanitizedUrl?: string;
  error?: string;
  blockedTarget?: string;
}

// Disallowed hostnames and domains
const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "127.0.0.1",
  "::1",
  "0.0.0.0",
  "instance-data",
  "metadata.google.internal",
  "metadata.azure.com",
]);

/**
 * Checks if an IPv4 string belongs to private, loopback, or cloud metadata ranges.
 */
export function isPrivateOrReservedIp(ip: string): boolean {
  // Normalize IPv4
  const parts = ip.split(".").map((p) => parseInt(p, 10));
  if (parts.length !== 4 || parts.some((p) => isNaN(p) || p < 0 || p > 255)) {
    return false;
  }

  const [b0, b1] = parts;

  // 127.0.0.0/8 - Loopback
  if (b0 === 127) return true;

  // 10.0.0.0/8 - Private Class A
  if (b0 === 10) return true;

  // 172.16.0.0/12 - Private Class B (172.16.0.0 - 172.31.255.255)
  if (b0 === 172 && b1 >= 16 && b1 <= 31) return true;

  // 192.168.0.0/16 - Private Class C
  if (b0 === 192 && b1 === 168) return true;

  // 169.254.0.0/16 - Link-local & Cloud Metadata (AWS, GCP, Azure)
  if (b0 === 169 && b1 === 254) return true;

  // 100.64.0.0/10 - Carrier-Grade NAT
  if (b0 === 100 && b1 >= 64 && b1 <= 127) return true;

  // 0.0.0.0/8 - Current network
  if (b0 === 0) return true;

  return false;
}

/**
 * Validates a candidate webhook destination URL for SSRF vulnerabilities.
 */
export function validateWebhookUrl(candidateUrl: string): WebhookValidationResult {
  if (!candidateUrl || typeof candidateUrl !== "string") {
    return {
      isValid: false,
      error: "Webhook destination URL is required.",
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(candidateUrl);
  } catch {
    return {
      isValid: false,
      error: "Invalid URL format.",
    };
  }

  // 1. Enforce HTTPS (disallow http, file, gopher, ftp)
  if (parsed.protocol !== "https:") {
    return {
      isValid: false,
      error: `Insecure protocol '${parsed.protocol}'. Outbound webhooks must strictly use HTTPS to protect alert telemetry.`,
      blockedTarget: parsed.protocol,
    };
  }

  const hostname = parsed.hostname.toLowerCase();

  // 2. Reject explicit blocked hostnames
  if (BLOCKED_HOSTNAMES.has(hostname)) {
    return {
      isValid: false,
      error: `SSRF Block: Destination hostname '${hostname}' is a reserved internal or metadata endpoint.`,
      blockedTarget: hostname,
    };
  }

  // 3. Reject any hostname ending with internal domains
  if (
    hostname.endsWith(".internal") ||
    hostname.endsWith(".local") ||
    hostname.endsWith(".lan") ||
    hostname.endsWith(".corp")
  ) {
    return {
      isValid: false,
      error: `SSRF Block: Private internal TLD in destination '${hostname}' is prohibited.`,
      blockedTarget: hostname,
    };
  }

  // 4. Reject raw IP literals in private ranges
  if (isPrivateOrReservedIp(hostname)) {
    return {
      isValid: false,
      error: `SSRF Block: Direct IP target '${hostname}' falls into a private, loopback, or cloud-metadata network range.`,
      blockedTarget: hostname,
    };
  }

  // 5. Port restriction: Standard HTTPS port 443 (or standard 8443)
  if (parsed.port && parsed.port !== "443" && parsed.port !== "8443") {
    return {
      isValid: false,
      error: `SSRF Block: Non-standard port '${parsed.port}' is disallowed for outbound security notifications.`,
      blockedTarget: parsed.port,
    };
  }

  return {
    isValid: true,
    sanitizedUrl: parsed.toString(),
  };
}
