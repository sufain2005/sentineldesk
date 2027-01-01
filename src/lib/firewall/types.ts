export type FirewallMode = "MONITOR" | "ENFORCE";

export type FirewallLadderAction =
  | "ALLOW"
  | "LOG"
  | "CHALLENGE"
  | "TARPIT"
  | "RATE_LIMIT"
  | "BLOCK_TEMP"
  | "BLOCK_PERM_RECOMMENDED";

export type FirewallPublicAction =
  | "allow"
  | "log"
  | "challenge"
  | "tarpit"
  | "rate_limit"
  | "block"
  | "drop_fast"
  | "decoy";

export type FirewallOutcome =
  | "ALLOWED"
  | "MONITORED"
  | "CHALLENGED"
  | "TARPITTED"
  | "RATE_LIMITED"
  | "BLOCKED"
  | "RECOMMENDED"
  | "DROPPED"
  | "DECOY_SERVED";

export type PermanentBlockStatus =
  | "NONE"
  | "PENDING_APPROVAL"
  | "APPROVED"
  | "REJECTED";

export type FirewallSignalCode =
  | "DETECTION_ALERT"
  | "HONEYTOKEN_HIT"
  | "SCANNER_PATH"
  | "INJECTION_SIGNAL"
  | "CREDENTIAL_STUFFING"
  | "HIGH_REQUEST_RATE"
  | "HIGH_FAILURE_RATIO"
  | "THREAT_INTEL_HIGH"
  | "CHALLENGE_FAILED"
  | "MISSING_OR_ODD_HEADERS";

export interface FirewallThresholds {
  logThreshold: number;
  challengeThreshold: number;
  tarpitThreshold: number;
  rateLimitThreshold: number;
  tempBlockThreshold: number;
  permRecommendThreshold: number;
}

export type FirewallSignalWeights = Record<FirewallSignalCode, number>;

export interface FirewallPolicyRecord {
  id: string;
  organisationId: string;
  mode: FirewallMode;
  killSwitchEnabled: boolean;
  retentionDays: number;
  maxBlockDurationHours: number;
  tarpitMaxConcurrency: number;
  tarpitDelayMs: number;
  puzzleDifficulty: number;
  decayHalfLifeMinutes: number;
  thresholds: FirewallThresholds;
  signalWeights: FirewallSignalWeights;
  updatedById?: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface DetailedFirewallReason {
  code:
    | FirewallSignalCode
    | "ALLOWLIST_SAFEGUARD"
    | "KILL_SWITCH"
    | "ACTIVE_BLOCK"
    | "CHALLENGE_PASSED"
    | "TRAFFIC_FLOOD"
    | "DECOY_SERVED";
  weight: number;
  detail: string;
}

export interface FirewallDecoyPayload {
  status: 200;
  contentType: string;
  headers: Record<string, string>;
  body: string;
  canaryKeyPrefix: string;
  canaryKey?: string;
}

export interface ClientReputationRecord {
  id: string;
  organisationId: string;
  ipAddress: string;
  fingerprint: string;
  uaHash: string;
  score: number;
  totalRequests: number;
  failedRequests: number;
  failedChallenges: number;
  passedChallenges: number;
  escalationCount: number;
  blockedUntil: string | null;
  permanentBlockRecommended: boolean;
  permanentBlockStatus: PermanentBlockStatus;
  lastAction: string;
  lastReasonCodes: DetailedFirewallReason[] | null;
  firstSeenAt: string;
  lastSeenAt: string;
  updatedAt: string;
}

export interface FirewallDecisionRecord {
  id: string;
  organisationId: string;
  eventSourceId: string | null;
  ipAddress: string;
  uaHash: string;
  path: string;
  method: string;
  reasonCodes: DetailedFirewallReason[];
  scoreBefore: number;
  scoreAfter: number;
  action: FirewallLadderAction;
  policyMode: FirewallMode;
  outcome: FirewallOutcome;
  challengeId: string | null;
  retryAfterSec: number | null;
  expiresAt: string | null;
  alertId: string | null;
  decidedAt: string;
}

export interface FirewallDecideInput {
  organisationId: string;
  eventSourceId?: string | null;
  ip: string;
  ua?: string;
  path: string;
  method: string;
  headersSubset?: {
    accept?: string;
    acceptLanguage?: string;
    contentType?: string;
    secFetchSite?: string;
    refererHost?: string;
  };
  challengeTokenStatus?: "NONE" | "PASSED" | "FAILED";
  challengeToken?: string;
  outcomeHint?: "SUCCESS" | "FAILED";
  account?: string;
  sourceName?: string;
  canaryToken?: string;
  includeDecoy?: boolean;
  nowMs?: number;
}

export interface FirewallDecideResult {
  action: FirewallPublicAction;
  recommendedAction: FirewallLadderAction;
  mode: FirewallMode;
  reasonCodes: string[]; // Coarse non-evasion codes ONLY for API callers
  retryAfter: number | null;
  challengeId: string | null;
  challengeToken?: string | null;
  challengeUrl?: string | null;
  tarpitDelayMs?: number | null;
  decoyPayload?: FirewallDecoyPayload | null;
  floodTriggered?: boolean;
  decisionId: string;
  /** Internal metrics for SOC tests/history — never returned raw in /api/firewall/decide body */
  _internal: {
    scoreBefore: number;
    scoreAfter: number;
    detailedReasons: DetailedFirewallReason[];
    outcome: FirewallOutcome;
    expiresAt: string | null;
  };
}
