interface SourceQuotaRecord {
  count: number;
  windowStartMs: number;
}

const QUOTA_LIMIT = 120; // 120 events per minute per source
const QUOTA_WINDOW_MS = 60 * 1000; // 1 minute

const quotasMap = new Map<string, SourceQuotaRecord>();

export function checkSourceIngestionQuota(sourceId: string): {
  allowed: boolean;
  limit: number;
  remaining: number;
  resetSeconds: number;
} {
  const now = Date.now();
  let record = quotasMap.get(sourceId);

  if (!record || now - record.windowStartMs > QUOTA_WINDOW_MS) {
    record = {
      count: 1,
      windowStartMs: now,
    };
    quotasMap.set(sourceId, record);
    return {
      allowed: true,
      limit: QUOTA_LIMIT,
      remaining: QUOTA_LIMIT - 1,
      resetSeconds: 60,
    };
  }

  record.count += 1;
  const elapsed = now - record.windowStartMs;
  const resetSeconds = Math.max(1, Math.ceil((QUOTA_WINDOW_MS - elapsed) / 1000));
  const remaining = Math.max(0, QUOTA_LIMIT - record.count);

  quotasMap.set(sourceId, record);

  return {
    allowed: record.count <= QUOTA_LIMIT,
    limit: QUOTA_LIMIT,
    remaining,
    resetSeconds,
  };
}
