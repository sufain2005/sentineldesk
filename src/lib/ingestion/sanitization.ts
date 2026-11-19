const SENSITIVE_KEY_PATTERNS = [
  /pass(word)?/i,
  /secret/i,
  /token/i,
  /auth(orization)?/i,
  /cookie/i,
  /api[_-]?key/i,
  /credential/i,
  /private[_-]?key/i,
  /credit[_-]?card/i,
  /cvv/i,
  /ssn/i,
  /bearer/i,
];

// Regex for common credentials embedded in strings
const JWT_REGEX = /eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}/g;
const SECRET_KEY_REGEX = /sk_(live|test)_[0-9a-zA-Z]{24,}/g;
const CREDIT_CARD_REGEX = /\b(?:\d{4}[ -]?){3}\d{4}\b/g;

/**
 * Redacts secrets from string values (JWTs, API keys, card numbers).
 */
export function sanitizeStringValue(str: string): string {
  let result = str;
  result = result.replace(JWT_REGEX, "[REDACTED_JWT_TOKEN]");
  result = result.replace(SECRET_KEY_REGEX, "[REDACTED_SECRET_KEY]");
  result = result.replace(CREDIT_CARD_REGEX, "[REDACTED_PAYMENT_PAN]");
  return result;
}

/**
 * Recursively traverses a metadata object or array, stripping and redacting sensitive attributes.
 */
export function sanitizeMetadata(input: unknown, depth = 0): unknown {
  if (depth > 6) return "[MAX_DEPTH_REACHED]";
  if (input === null || input === undefined) return input;

  if (typeof input === "string") {
    return sanitizeStringValue(input);
  }

  if (typeof input === "number" || typeof input === "boolean") {
    return input;
  }

  if (Array.isArray(input)) {
    return input.map((item) => sanitizeMetadata(item, depth + 1));
  }

  if (typeof input === "object") {
    const sanitizedObj: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(input as Record<string, unknown>)) {
      const isSensitiveKey = SENSITIVE_KEY_PATTERNS.some((pattern) =>
        pattern.test(key)
      );

      if (isSensitiveKey) {
        sanitizedObj[key] = "[REDACTED_SECRET]";
      } else {
        sanitizedObj[key] = sanitizeMetadata(value, depth + 1);
      }
    }
    return sanitizedObj;
  }

  return String(input);
}
