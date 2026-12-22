export type EventOutcome = "ALLOWED" | "BLOCKED" | "ALERTED";

export interface SentinelEventInput {
  type: string;
  outcome: EventOutcome;
  ip: string;
  userAgent?: string;
  path?: string;
  method?: string;
  statusCode?: number;
  userId?: string;
  occurredAt?: string | Date;
  meta?: Record<string, unknown>;
}

export interface SentinelClientConfig {
  sentinelUrl?: string;
  apiKey?: string;
  timeoutMs?: number;
  maxRetries?: number;
  batchSize?: number;
  hashUserId?: boolean;
  blocklistCacheTtlMs?: number;
}

function maskOrHashUserId(userId?: string, hashIt = true): string {
  if (!userId) return "anonymous";
  const clean = userId.trim();
  if (!clean) return "anonymous";
  if (!hashIt) {
    return clean.length > 4 ? `${clean.slice(0, 2)}***${clean.slice(-2)}` : "***";
  }
  // Use Web Crypto / subtle if available or simple FNV-1a deterministic hash (zero Node-only imports for Edge compatibility)
  let h1 = 0x811c9dc5;
  for (let i = 0; i < clean.length; i++) {
    h1 ^= clean.charCodeAt(i);
    h1 = Math.imul(h1, 0x01000193);
  }
  return `usr_${(h1 >>> 0).toString(16).padStart(8, "0")}`;
}

function inferSeverity(event: SentinelEventInput): "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO" {
  if (event.outcome === "ALERTED") return "HIGH";
  if (event.statusCode && event.statusCode >= 500) return "HIGH";
  if (event.type === "auth.login.failed" || event.outcome === "BLOCKED") return "MEDIUM";
  if (event.statusCode === 404 || event.statusCode === 403 || event.statusCode === 401) return "LOW";
  return "INFO";
}

function randomId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return `evt_${Date.now()}_${Math.random().toString(36).slice(2, 10)}`;
}

export class SentinelClient {
  private readonly baseUrl: string;
  private readonly apiKey: string;
  private readonly timeoutMs: number;
  private readonly maxRetries: number;
  private readonly batchSize: number;
  private readonly hashUserId: boolean;
  private readonly blocklistCacheTtlMs: number;
  private queue: SentinelEventInput[] = [];
  private blocklistCache: Set<string> = new Set();
  private blocklistCacheExpiresAt = 0;

  constructor(config: SentinelClientConfig = {}) {
    if (typeof window !== "undefined") {
      throw new Error("SentinelClient is server-side only and must never be used in browser code.");
    }
    this.baseUrl = (config.sentinelUrl || process.env.SENTINEL_URL || "").replace(/\/+$/, "");
    this.apiKey = config.apiKey || process.env.SENTINEL_KEY || "";
    this.timeoutMs = config.timeoutMs ?? 1500;
    this.maxRetries = config.maxRetries ?? 2;
    this.batchSize = config.batchSize ?? 10;
    this.hashUserId = config.hashUserId ?? true;
    this.blocklistCacheTtlMs = config.blocklistCacheTtlMs ?? 30_000;
  }

  /**
   * Sends a single event with a 1.5s timeout and small backoff retry.
   * Always fails open: returns { ok: false } instead of throwing.
   */
  async sendEvent(event: SentinelEventInput): Promise<{ ok: boolean; status?: number }> {
    if (!this.baseUrl || !this.apiKey) {
      return { ok: false };
    }

    const payload = {
      eventId: randomId(),
      eventType: event.type,
      account: maskOrHashUserId(event.userId, this.hashUserId),
      sourceIp: event.ip || "127.0.0.1",
      severity: inferSeverity(event),
      action: event.outcome,
      occurredAt: event.occurredAt
        ? new Date(event.occurredAt).toISOString()
        : new Date().toISOString(),
      userAgent: event.userAgent,
      metadata: {
        ...(event.meta || {}),
        ...(event.path ? { path: event.path } : {}),
        ...(event.method ? { method: event.method } : {}),
        ...(event.statusCode !== undefined ? { statusCode: event.statusCode } : {}),
      },
    };

    for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);

      try {
        const res = await fetch(`${this.baseUrl}/api/events`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${this.apiKey}`,
          },
          body: JSON.stringify(payload),
          signal: controller.signal,
        });
        clearTimeout(timer);

        if (res.ok || (res.status >= 400 && res.status < 500 && res.status !== 429)) {
          return { ok: res.ok, status: res.status };
        }
      } catch {
        clearTimeout(timer);
        // Fail open: never log apiKey and never throw to caller
      }

      if (attempt < this.maxRetries) {
        await new Promise((r) => setTimeout(r, 150 * Math.pow(2, attempt)));
      }
    }

    return { ok: false };
  }

  enqueue(event: SentinelEventInput): void {
    this.queue.push(event);
    if (this.queue.length >= this.batchSize) {
      void this.flush();
    }
  }

  /**
   * Sends a batch of up to 100 events via POST /api/events/batch.
   * Uses the same 1.5s timeout and fail-open guarantee; never logs apiKey.
   */
  async sendBatch(events: SentinelEventInput[]): Promise<{
    ok: boolean;
    status?: number;
    acceptedCount?: number;
    rejectedCount?: number;
  }> {
    if (!this.baseUrl || !this.apiKey || events.length === 0) {
      return { ok: false };
    }

    const slice = events.slice(0, 100);
    const bodyEvents = slice.map((event) => ({
      schemaVersion: "1.0",
      event: { id: randomId(), type: event.type },
      outcome: event.outcome,
      source: { ip: event.ip || "127.0.0.1" },
      user: { id: maskOrHashUserId(event.userId, this.hashUserId) },
      http: {
        ...(event.method ? { method: event.method } : {}),
        ...(event.path ? { path: event.path } : {}),
        ...(event.statusCode !== undefined ? { status: event.statusCode } : {}),
      },
      user_agent: event.userAgent,
      severity: inferSeverity(event),
      occurredAt: event.occurredAt
        ? new Date(event.occurredAt).toISOString()
        : new Date().toISOString(),
      meta: event.meta,
    }));

    for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);

      try {
        const res = await fetch(`${this.baseUrl}/api/events/batch`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${this.apiKey}`,
          },
          body: JSON.stringify({ events: bodyEvents }),
          signal: controller.signal,
        });
        clearTimeout(timer);

        if (res.ok) {
          const data = await res.json().catch(() => ({}));
          return {
            ok: true,
            status: res.status,
            acceptedCount: data.acceptedCount ?? slice.length,
            rejectedCount: data.rejectedCount ?? 0,
          };
        }
        if (res.status >= 400 && res.status < 500 && res.status !== 429) {
          return { ok: false, status: res.status };
        }
      } catch {
        clearTimeout(timer);
      }

      if (attempt < this.maxRetries) {
        await new Promise((r) => setTimeout(r, 150 * Math.pow(2, attempt)));
      }
    }

    return { ok: false };
  }

  async flush(): Promise<void> {
    if (this.queue.length === 0) return;
    const batch = this.queue.splice(0, Math.min(100, Math.max(this.batchSize, this.queue.length)));
    await this.sendBatch(batch);
  }

  /**
   * Fetches and caches (short TTL, fail-open) whether an IP is in the tenant blocklist
   * exposed at GET /api/blocklist. Never throws and never logs apiKey.
   */
  async isBlocked(ip: string): Promise<boolean> {
    const targetIp = ip.trim().toLowerCase();
    if (!targetIp || !this.baseUrl || !this.apiKey) {
      return false;
    }

    const now = Date.now();
    if (now < this.blocklistCacheExpiresAt) {
      return this.blocklistCache.has(targetIp);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const res = await fetch(`${this.baseUrl}/api/blocklist`, {
        method: "GET",
        headers: {
          Authorization: `Bearer ${this.apiKey}`,
        },
        signal: controller.signal,
      });
      clearTimeout(timer);

      if (!res.ok) {
        return false;
      }

      const data = (await res.json().catch(() => null)) as
        | { blocklist?: Array<{ ipAddress?: string }> }
        | null;

      if (!data || !Array.isArray(data.blocklist)) {
        return false;
      }

      const nextSet = new Set<string>();
      for (const entry of data.blocklist) {
        if (typeof entry.ipAddress === "string" && entry.ipAddress.trim()) {
          nextSet.add(entry.ipAddress.trim().toLowerCase());
        }
      }

      this.blocklistCache = nextSet;
      this.blocklistCacheExpiresAt = Date.now() + this.blocklistCacheTtlMs;
      return nextSet.has(targetIp);
    } catch {
      clearTimeout(timer);
      return false;
    }
  }
}

const sharedBlocklistClients = new Map<string, SentinelClient>();

export async function isBlocked(
  ip: string,
  config?: SentinelClientConfig
): Promise<boolean> {
  const key = (config?.sentinelUrl || process.env.SENTINEL_URL || "default").replace(/\/+$/, "");
  let client = sharedBlocklistClients.get(key);
  if (!client || config?.apiKey) {
    client = new SentinelClient(config);
    sharedBlocklistClients.set(key, client);
  }
  return client.isBlocked(ip);
}

export async function sendEvent(
  event: SentinelEventInput,
  config?: SentinelClientConfig
): Promise<{ ok: boolean; status?: number }> {
  const client = new SentinelClient(config);
  return client.sendEvent(event);
}
