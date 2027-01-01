import {
  buildChallengeRedirectUrl,
  extractPassTokenFromInputs,
  verifyPassTokenOffline,
} from "./gate-challenge";

export * from "./gate-challenge";

export type EventOutcome = "ALLOWED" | "BLOCKED" | "ALERTED";

export type GateAction = "allow" | "challenge" | "block" | "tarpit";

export type GateRawAction =
  | "allow"
  | "log"
  | "challenge"
  | "tarpit"
  | "rate_limit"
  | "block"
  | "drop_fast"
  | "decoy";

export interface GateHeadersSubset {
  accept?: string;
  acceptLanguage?: string;
  contentType?: string;
  secFetchSite?: string;
  refererHost?: string;
}

export interface GateRequestLike {
  ip?: string;
  ua?: string;
  userAgent?: string;
  path?: string;
  method?: string;
  url?: string;
  nextUrl?: { pathname: string; search: string };
  headers?:
    | { get(name: string): string | null }
    | Record<string, string | string[] | undefined>;
  cookies?: { get(name: string): { value: string } | undefined };
  socket?: { remoteAddress?: string };
  headersSubset?: GateHeadersSubset;
  challengeToken?: string;
  challengeTokenStatus?: "NONE" | "PASSED" | "FAILED";
  outcomeHint?: "SUCCESS" | "FAILED";
  account?: string;
  includeDecoy?: boolean;
  returnUrl?: string;
}

export interface GateDecision {
  action: GateAction;
  rawAction: GateRawAction;
  mode: "MONITOR" | "ENFORCE" | "FAIL_OPEN";
  failOpen: boolean;
  cached: boolean;
  passVerified: boolean;
  passTokenPresent: boolean;
  passTokenSource: "query" | "header" | "cookie" | "explicit" | null;
  retryAfter: number | null;
  tarpitDelayMs: number | null;
  challengeId: string | null;
  challengeToken: string | null;
  challengeUrl: string | null;
  redirectUrl: string | null;
  decoyPayload?: {
    status: number;
    contentType: string;
    headers: Record<string, string>;
    body: string;
    canaryKeyPrefix: string;
  } | null;
  decisionId: string | null;
  reasonCodes: string[];
}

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
  gateTimeoutMs?: number;
  challengeTimeoutMs?: number;
  decisionCacheTtlMs?: number;
  passSecret?: string;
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

function fnv1aHex(value: string): string {
  let h1 = 0x811c9dc5;
  for (let i = 0; i < value.length; i++) {
    h1 ^= value.charCodeAt(i);
    h1 = Math.imul(h1, 0x01000193);
  }
  return (h1 >>> 0).toString(16).padStart(8, "0");
}

function readHeaderValue(
  headers: GateRequestLike["headers"],
  name: string
): string | null {
  if (!headers) return null;
  if (typeof (headers as { get?: unknown }).get === "function") {
    return (headers as { get(name: string): string | null }).get(name);
  }
  const rec = headers as Record<string, string | string[] | undefined>;
  const val = rec[name.toLowerCase()] ?? rec[name];
  if (Array.isArray(val)) return val[0] ?? null;
  return typeof val === "string" ? val : null;
}

function extractPathFromGateReq(req: GateRequestLike): {
  path: string;
  querySearch: string;
  fullUrl?: string;
} {
  if (req.nextUrl) {
    return {
      path: `${req.nextUrl.pathname}${req.nextUrl.search || ""}`,
      querySearch: req.nextUrl.search || "",
    };
  }
  if (req.url) {
    try {
      const parsed = req.url.startsWith("http")
        ? new URL(req.url)
        : new URL(req.url, "http://localhost");
      return {
        path: `${parsed.pathname}${parsed.search}`,
        querySearch: parsed.search,
        fullUrl: req.url.startsWith("http") ? req.url : undefined,
      };
    } catch {
      const qIdx = req.url.indexOf("?");
      return {
        path: req.url,
        querySearch: qIdx >= 0 ? req.url.slice(qIdx) : "",
      };
    }
  }
  const rawPath = req.path || "/";
  const qIdx = rawPath.indexOf("?");
  return {
    path: rawPath,
    querySearch: qIdx >= 0 ? rawPath.slice(qIdx) : "",
  };
}

function mapRawToCoarseGateAction(raw: GateRawAction): GateAction {
  switch (raw) {
    case "challenge":
      return "challenge";
    case "tarpit":
      return "tarpit";
    case "block":
    case "rate_limit":
    case "drop_fast":
      return "block";
    case "allow":
    case "log":
    case "decoy":
    default:
      return "allow";
  }
}

export class SentinelClient {
  private readonly baseUrl: string;
  private readonly apiKey: string;
  private readonly timeoutMs: number;
  private readonly gateTimeoutMs: number;
  private readonly decisionCacheTtlMs: number;
  private readonly passSecret?: string;
  private readonly maxRetries: number;
  private readonly batchSize: number;
  private readonly hashUserId: boolean;
  private readonly blocklistCacheTtlMs: number;
  private queue: SentinelEventInput[] = [];
  private blocklistCache: Set<string> = new Set();
  private blocklistCacheExpiresAt = 0;
  private decisionCache: Map<string, { expiresAt: number; decision: GateDecision }> = new Map();

  constructor(config: SentinelClientConfig = {}) {
    if (typeof window !== "undefined") {
      throw new Error("SentinelClient is server-side only and must never be used in browser code.");
    }
    this.baseUrl = (config.sentinelUrl || process.env.SENTINEL_URL || "").replace(/\/+$/, "");
    this.apiKey = config.apiKey || process.env.SENTINEL_KEY || "";
    this.timeoutMs = config.timeoutMs ?? 1500;
    this.gateTimeoutMs = Math.max(100, Math.min(30_000, config.gateTimeoutMs ?? 1000));
    this.decisionCacheTtlMs = Math.max(
      30_000,
      Math.min(60_000, config.decisionCacheTtlMs ?? 45_000)
    );
    this.passSecret = config.passSecret;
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

  /**
   * Adaptive firewall gate helper: calls POST /api/firewall/decide with a strict <= 1 s timeout,
   * caches decisions briefly (30–60 s), verifies pass tokens (URL/header/cookie), fails open
   * on network/timeout/5xx errors, and never logs API keys or request secrets.
   */
  async gate(
    request: GateRequestLike,
    options: { bypassCache?: boolean; returnUrl?: string } = {}
  ): Promise<GateDecision> {
    const xff = readHeaderValue(request.headers, "x-forwarded-for");
    const ip = (
      request.ip ||
      (xff ? xff.split(",")[0].trim() : "") ||
      request.socket?.remoteAddress ||
      "127.0.0.1"
    ).trim();
    const ua = (
      request.ua ||
      request.userAgent ||
      readHeaderValue(request.headers, "user-agent") ||
      ""
    ).slice(0, 512);
    const method = (request.method || "GET").toUpperCase().slice(0, 12);
    const { path, querySearch, fullUrl } = extractPathFromGateReq(request);
    const cleanPath = path.slice(0, 512) || "/";

    const extractedPass = extractPassTokenFromInputs({
      querySearch,
      xSentinelPassHeader: readHeaderValue(request.headers, "x-sentinel-pass"),
      cookieHeader: readHeaderValue(request.headers, "cookie"),
      cookieDirectValue: request.cookies?.get("sentinel_fw_pass")?.value ?? null,
    });
    const passToken = request.challengeToken?.trim() || extractedPass.token || undefined;
    const passSource = request.challengeToken?.trim() ? "explicit" : extractedPass.source;

    const makeFailOpen = (passVerified = false): GateDecision => ({
      action: "allow",
      rawAction: "allow",
      mode: "FAIL_OPEN",
      failOpen: true,
      cached: false,
      passVerified,
      passTokenPresent: Boolean(passToken),
      passTokenSource: passSource,
      retryAfter: null,
      tarpitDelayMs: null,
      challengeId: null,
      challengeToken: null,
      challengeUrl: null,
      redirectUrl: null,
      decoyPayload: null,
      decisionId: null,
      reasonCodes: ["FAIL_OPEN"],
    });

    // Never transmit secrets if URL carries ?fw_pass=; strip fw_pass from logged/inspected path
    const pathWithoutPass = cleanPath.replace(/([?&])fw_pass=[^&]*&?/g, "$1").replace(/[?&]$/, "") || "/";
    const pathOnly = pathWithoutPass.split("?")[0];
    const cacheKey = [
      ip.toLowerCase(),
      fnv1aHex(ua),
      method,
      pathOnly,
      request.includeDecoy ? "d1" : "d0",
      passToken ? fnv1aHex(passToken) : "nopass",
    ].join("|");

    const now = Date.now();
    if (!options.bypassCache) {
      const hit = this.decisionCache.get(cacheKey);
      if (hit && now < hit.expiresAt) {
        return { ...hit.decision, cached: true };
      }
      if (hit) {
        this.decisionCache.delete(cacheKey);
      }
    }

    if (!this.baseUrl || !this.apiKey) {
      if (passToken && this.passSecret) {
        const offline = await verifyPassTokenOffline({
          passToken,
          secret: this.passSecret,
          ip,
          ua,
        });
        return makeFailOpen(offline.valid);
      }
      return makeFailOpen(false);
    }

    let refererHost = request.headersSubset?.refererHost;
    if (!refererHost) {
      const rawRef = readHeaderValue(request.headers, "referer");
      if (rawRef) {
        try {
          refererHost = new URL(rawRef).host.slice(0, 128);
        } catch {
          // Ignore malformed referer
        }
      }
    }

    const headersSubset: GateHeadersSubset = {
      ...(request.headersSubset || {}),
      ...(readHeaderValue(request.headers, "accept")
        ? { accept: readHeaderValue(request.headers, "accept")!.slice(0, 128) }
        : {}),
      ...(readHeaderValue(request.headers, "accept-language")
        ? { acceptLanguage: readHeaderValue(request.headers, "accept-language")!.slice(0, 64) }
        : {}),
      ...(readHeaderValue(request.headers, "content-type")
        ? { contentType: readHeaderValue(request.headers, "content-type")!.slice(0, 64) }
        : {}),
      ...(readHeaderValue(request.headers, "sec-fetch-site")
        ? { secFetchSite: readHeaderValue(request.headers, "sec-fetch-site")!.slice(0, 32) }
        : {}),
      ...(refererHost ? { refererHost } : {}),
    };

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.gateTimeoutMs);

    try {
      const res = await fetch(`${this.baseUrl}/api/firewall/decide`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${this.apiKey}`,
        },
        body: JSON.stringify({
          ip,
          ua,
          path: pathWithoutPass,
          method,
          headersSubset,
          challengeTokenStatus: request.challengeTokenStatus ?? "NONE",
          ...(passToken ? { challengeToken: passToken } : {}),
          ...(request.outcomeHint ? { outcomeHint: request.outcomeHint } : {}),
          ...(request.account ? { account: maskOrHashUserId(request.account, true) } : {}),
          ...(request.includeDecoy ? { includeDecoy: true } : {}),
        }),
        signal: controller.signal,
      });
      clearTimeout(timer);

      if (!res.ok) {
        return makeFailOpen(false);
      }

      const data = (await res.json().catch(() => null)) as
        | {
            success?: boolean;
            action?: GateRawAction;
            mode?: "MONITOR" | "ENFORCE";
            reasonCodes?: string[];
            retryAfter?: number | null;
            tarpitDelayMs?: number | null;
            challengeId?: string | null;
            challengeToken?: string | null;
            challengeUrl?: string | null;
            decoyPayload?: GateDecision["decoyPayload"];
            decisionId?: string | null;
          }
        | null;

      if (!data || !data.success || !data.action) {
        return makeFailOpen(false);
      }

      const rawAction = data.action;
      const coarseAction = mapRawToCoarseGateAction(rawAction);
      const returnUrl = options.returnUrl || request.returnUrl || fullUrl || pathWithoutPass;
      const redirectUrl =
        coarseAction === "challenge"
          ? buildChallengeRedirectUrl({
              sentinelUrl: this.baseUrl,
              challengeUrl: data.challengeUrl,
              challengeToken: data.challengeToken,
              returnUrl,
            })
          : null;

      const decision: GateDecision = {
        action: coarseAction,
        rawAction,
        mode: data.mode || "ENFORCE",
        failOpen: false,
        cached: false,
        passVerified: Boolean(passToken && coarseAction === "allow"),
        passTokenPresent: Boolean(passToken),
        passTokenSource: passSource,
        retryAfter: data.retryAfter ?? null,
        tarpitDelayMs: data.tarpitDelayMs ?? null,
        challengeId: data.challengeId ?? null,
        challengeToken: data.challengeToken ?? null,
        challengeUrl: data.challengeUrl ?? null,
        redirectUrl,
        decoyPayload: data.decoyPayload ?? null,
        decisionId: data.decisionId ?? null,
        reasonCodes: Array.isArray(data.reasonCodes) ? data.reasonCodes : [],
      };

      // Cache decisions for 30-60s while preserving strict memory bounds
      if (this.decisionCache.size >= 5000) {
        const oldestKey = this.decisionCache.keys().next().value;
        if (oldestKey) this.decisionCache.delete(oldestKey);
      }
      this.decisionCache.set(cacheKey, {
        expiresAt: Date.now() + this.decisionCacheTtlMs,
        decision,
      });

      return decision;
    } catch {
      clearTimeout(timer);
      return makeFailOpen(false);
    }
  }

  /**
   * Verifies a visitor's firewall pass token (either offline via shared passSecret
   * or live against Sentinel Desk /api/firewall/decide with fail-open safety).
   */
  async verifyPassToken(
    passToken: string,
    context: { ip: string; ua?: string; path?: string; method?: string }
  ): Promise<{ valid: boolean; action: GateAction; failOpen: boolean }> {
    if (!passToken || !passToken.trim()) {
      return { valid: false, action: "challenge", failOpen: false };
    }
    if (this.passSecret) {
      const offline = await verifyPassTokenOffline({
        passToken: passToken.trim(),
        secret: this.passSecret,
        ip: context.ip,
        ua: context.ua || "",
      });
      if (offline.valid) {
        return { valid: true, action: "allow", failOpen: false };
      }
    }
    const decision = await this.gate(
      {
        ip: context.ip,
        ua: context.ua || "",
        path: context.path || "/",
        method: context.method || "GET",
        challengeToken: passToken.trim(),
      },
      { bypassCache: true }
    );
    return {
      valid: decision.passVerified || decision.failOpen,
      action: decision.action,
      failOpen: decision.failOpen,
    };
  }

  clearGateCache(): void {
    this.decisionCache.clear();
  }
}

const sharedBlocklistClients = new Map<string, SentinelClient>();

function getSharedClient(config?: SentinelClientConfig): SentinelClient {
  const url = (config?.sentinelUrl || process.env.SENTINEL_URL || "default").replace(/\/+$/, "");
  const keyHash = config?.apiKey ? fnv1aHex(config.apiKey) : "env";
  const secretHash = config?.passSecret ? fnv1aHex(config.passSecret) : "nop";
  const key = `${url}|${keyHash}|${config?.gateTimeoutMs ?? 1000}|${config?.decisionCacheTtlMs ?? 45000}|${secretHash}`;
  let client = sharedBlocklistClients.get(key);
  if (!client) {
    client = new SentinelClient(config);
    sharedBlocklistClients.set(key, client);
  }
  return client;
}

export async function gate(
  request: GateRequestLike,
  config?: SentinelClientConfig,
  options?: { bypassCache?: boolean; returnUrl?: string }
): Promise<GateDecision> {
  return getSharedClient(config).gate(request, options);
}

export async function isBlocked(
  ip: string,
  config?: SentinelClientConfig
): Promise<boolean> {
  return getSharedClient(config).isBlocked(ip);
}

export async function sendEvent(
  event: SentinelEventInput,
  config?: SentinelClientConfig
): Promise<{ ok: boolean; status?: number }> {
  const client = new SentinelClient(config);
  return client.sendEvent(event);
}
