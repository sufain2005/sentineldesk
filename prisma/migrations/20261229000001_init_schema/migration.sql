-- CreateEnum
CREATE TYPE "Role" AS ENUM ('ADMIN', 'ANALYST');

-- CreateEnum
CREATE TYPE "Severity" AS ENUM ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO');

-- CreateEnum
CREATE TYPE "AlertStatus" AS ENUM ('OPEN', 'INVESTIGATING', 'RESOLVED');

-- CreateEnum
CREATE TYPE "EventAction" AS ENUM ('BLOCKED', 'ALLOWED', 'ALERTED');

-- CreateEnum
CREATE TYPE "DeliveryStatus" AS ENUM ('PENDING', 'DELIVERED', 'RETRYING', 'FAILED');

-- CreateTable
CREATE TABLE "Organisation" (
    "id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "slug" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "Organisation_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "User" (
    "id" TEXT NOT NULL,
    "email" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "passwordHash" TEXT,
    "mfaEnabled" BOOLEAN NOT NULL DEFAULT false,
    "mfaSecret" TEXT,
    "failedLoginAttempts" INTEGER NOT NULL DEFAULT 0,
    "lockedUntil" TIMESTAMP(3),
    "lastLoginAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "User_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Membership" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "organisationId" TEXT NOT NULL,
    "role" "Role" NOT NULL DEFAULT 'ANALYST',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Membership_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "PasswordResetToken" (
    "id" TEXT NOT NULL,
    "tokenHash" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "usedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "PasswordResetToken_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "SessionRevocation" (
    "id" TEXT NOT NULL,
    "sessionId" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "revokedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expiresAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "SessionRevocation_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "EventSource" (
    "id" TEXT NOT NULL,
    "organisationId" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "type" TEXT NOT NULL,
    "apiKeyHash" TEXT NOT NULL,
    "keyPrefix" TEXT,
    "status" TEXT NOT NULL DEFAULT 'ACTIVE',
    "expiresAt" TIMESTAMP(3),
    "revokedAt" TIMESTAMP(3),
    "lastHeartbeat" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "EventSource_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "SecurityEvent" (
    "id" TEXT NOT NULL,
    "organisationId" TEXT NOT NULL,
    "eventSourceId" TEXT NOT NULL,
    "sourceEventId" TEXT,
    "occurredAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "receivedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "timestamp" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "eventType" TEXT NOT NULL,
    "account" TEXT NOT NULL,
    "sourceIp" TEXT NOT NULL,
    "severity" "Severity" NOT NULL DEFAULT 'INFO',
    "action" "EventAction" NOT NULL DEFAULT 'ALLOWED',
    "userAgent" TEXT,
    "location" TEXT,
    "metadata" JSONB,
    "httpMethod" TEXT,
    "httpPath" TEXT,
    "httpStatus" INTEGER,
    "geoCountry" TEXT,
    "asn" TEXT,
    "enrichmentJson" JSONB,
    "alertId" TEXT,

    CONSTRAINT "SecurityEvent_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "SecurityAlert" (
    "id" TEXT NOT NULL,
    "organisationId" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "description" TEXT NOT NULL,
    "severity" "Severity" NOT NULL DEFAULT 'HIGH',
    "status" "AlertStatus" NOT NULL DEFAULT 'OPEN',
    "detectionRule" TEXT NOT NULL,
    "account" TEXT NOT NULL,
    "source" TEXT NOT NULL,
    "matchedEventsCount" INTEGER NOT NULL DEFAULT 1,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    "assignedToId" TEXT,
    "resolutionReason" TEXT,
    "resolutionNotes" TEXT,
    "resolvedAt" TIMESTAMP(3),
    "resolvedById" TEXT,
    "reopenReason" TEXT,
    "reopenedAt" TIMESTAMP(3),
    "reopenedById" TEXT,
    "mitreTechnique" TEXT,
    "mitreTactic" TEXT,
    "aiTriageSummary" JSONB,

    CONSTRAINT "SecurityAlert_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "AlertNote" (
    "id" TEXT NOT NULL,
    "organisationId" TEXT NOT NULL,
    "alertId" TEXT NOT NULL,
    "authorId" TEXT NOT NULL,
    "content" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "AlertNote_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "AuditRecord" (
    "id" TEXT NOT NULL,
    "organisationId" TEXT NOT NULL,
    "userId" TEXT,
    "action" TEXT NOT NULL,
    "targetType" TEXT NOT NULL,
    "targetId" TEXT NOT NULL,
    "details" JSONB,
    "ipAddress" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "previousHash" TEXT,
    "recordHash" TEXT,

    CONSTRAINT "AuditRecord_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "NotificationConfig" (
    "id" TEXT NOT NULL,
    "organisationId" TEXT NOT NULL,
    "channel" TEXT NOT NULL DEFAULT 'EMAIL',
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "recipient" TEXT NOT NULL DEFAULT 'soc-alerts@sentineldesk.internal',
    "minSeverity" "Severity" NOT NULL DEFAULT 'HIGH',
    "includeMinimal" BOOLEAN NOT NULL DEFAULT true,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "NotificationConfig_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "NotificationDelivery" (
    "id" TEXT NOT NULL,
    "organisationId" TEXT NOT NULL,
    "alertId" TEXT NOT NULL,
    "channel" TEXT NOT NULL DEFAULT 'EMAIL',
    "recipient" TEXT NOT NULL,
    "subject" TEXT NOT NULL,
    "payloadSnippet" TEXT NOT NULL,
    "status" "DeliveryStatus" NOT NULL DEFAULT 'PENDING',
    "attempts" INTEGER NOT NULL DEFAULT 1,
    "maxAttempts" INTEGER NOT NULL DEFAULT 3,
    "errorReason" TEXT,
    "deliveredAt" TIMESTAMP(3),
    "lastAttemptAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "NotificationDelivery_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "TenantDetectionConfig" (
    "id" TEXT NOT NULL,
    "organisationId" TEXT NOT NULL,
    "bruteForceThreshold" INTEGER NOT NULL DEFAULT 5,
    "bruteForceWindowSec" INTEGER NOT NULL DEFAULT 300,
    "credStuffingUserThreshold" INTEGER NOT NULL DEFAULT 10,
    "credStuffingWindowSec" INTEGER NOT NULL DEFAULT 300,
    "scanner404Threshold" INTEGER NOT NULL DEFAULT 15,
    "scannerWindowSec" INTEGER NOT NULL DEFAULT 300,
    "updatedById" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "TenantDetectionConfig_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Honeytoken" (
    "id" TEXT NOT NULL,
    "organisationId" TEXT NOT NULL,
    "type" TEXT NOT NULL,
    "label" TEXT NOT NULL,
    "username" TEXT,
    "keyHash" TEXT,
    "keyPrefix" TEXT,
    "routePath" TEXT,
    "createdById" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Honeytoken_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "IpListEntry" (
    "id" TEXT NOT NULL,
    "organisationId" TEXT NOT NULL,
    "ipAddress" TEXT NOT NULL,
    "listType" TEXT NOT NULL,
    "reason" TEXT NOT NULL,
    "createdById" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "IpListEntry_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "StateCounter" (
    "id" TEXT NOT NULL,
    "bucketKey" TEXT NOT NULL,
    "member" TEXT NOT NULL,
    "occurredAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expiresAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "StateCounter_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "IpEnrichmentCache" (
    "id" TEXT NOT NULL,
    "organisationId" TEXT NOT NULL,
    "ipAddress" TEXT NOT NULL,
    "country" TEXT,
    "asn" TEXT,
    "asOrg" TEXT,
    "reputationScore" INTEGER,
    "provider" TEXT NOT NULL,
    "rawSummary" JSONB,
    "fetchedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expiresAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "IpEnrichmentCache_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "RateLimitBucket" (
    "key" TEXT NOT NULL,
    "count" INTEGER NOT NULL DEFAULT 1,
    "windowStart" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expiresAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "RateLimitBucket_pkey" PRIMARY KEY ("key")
);

-- CreateTable
CREATE TABLE "SavedSearch" (
    "id" TEXT NOT NULL,
    "organisationId" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "query" TEXT NOT NULL,
    "filters" JSONB,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "SavedSearch_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "CorrelationRule" (
    "id" TEXT NOT NULL,
    "organisationId" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "description" TEXT NOT NULL,
    "ruleType" TEXT NOT NULL,
    "definition" JSONB NOT NULL,
    "severity" "Severity" NOT NULL DEFAULT 'HIGH',
    "mitreTechnique" TEXT,
    "mitreTactic" TEXT,
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "isBuiltin" BOOLEAN NOT NULL DEFAULT false,
    "autoProposeAction" TEXT,
    "autoRun" BOOLEAN NOT NULL DEFAULT false,
    "falsePositiveCount" INTEGER NOT NULL DEFAULT 0,
    "triggeredCount" INTEGER NOT NULL DEFAULT 0,
    "createdById" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "CorrelationRule_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ResponseAction" (
    "id" TEXT NOT NULL,
    "organisationId" TEXT NOT NULL,
    "alertId" TEXT,
    "ruleId" TEXT,
    "actionType" TEXT NOT NULL,
    "target" TEXT NOT NULL,
    "payload" JSONB,
    "status" TEXT NOT NULL,
    "autoRun" BOOLEAN NOT NULL DEFAULT false,
    "proposedById" TEXT,
    "approvedById" TEXT,
    "expiresAt" TIMESTAMP(3),
    "executedAt" TIMESTAMP(3),
    "resultSummary" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "ResponseAction_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ResponseSettings" (
    "id" TEXT NOT NULL,
    "organisationId" TEXT NOT NULL,
    "killSwitchEnabled" BOOLEAN NOT NULL DEFAULT false,
    "dryRunMode" BOOLEAN NOT NULL DEFAULT false,
    "maxBlockDurationHours" INTEGER NOT NULL DEFAULT 24,
    "autoActionMaxPerHour" INTEGER NOT NULL DEFAULT 10,
    "webhookUrl" TEXT,
    "revokeWebhookUrl" TEXT,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "ResponseSettings_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "Organisation_slug_key" ON "Organisation"("slug");

-- CreateIndex
CREATE INDEX "Organisation_slug_idx" ON "Organisation"("slug");

-- CreateIndex
CREATE UNIQUE INDEX "User_email_key" ON "User"("email");

-- CreateIndex
CREATE INDEX "User_email_idx" ON "User"("email");

-- CreateIndex
CREATE INDEX "Membership_organisationId_idx" ON "Membership"("organisationId");

-- CreateIndex
CREATE INDEX "Membership_userId_idx" ON "Membership"("userId");

-- CreateIndex
CREATE UNIQUE INDEX "Membership_userId_organisationId_key" ON "Membership"("userId", "organisationId");

-- CreateIndex
CREATE UNIQUE INDEX "PasswordResetToken_tokenHash_key" ON "PasswordResetToken"("tokenHash");

-- CreateIndex
CREATE INDEX "PasswordResetToken_tokenHash_idx" ON "PasswordResetToken"("tokenHash");

-- CreateIndex
CREATE INDEX "PasswordResetToken_userId_idx" ON "PasswordResetToken"("userId");

-- CreateIndex
CREATE UNIQUE INDEX "SessionRevocation_sessionId_key" ON "SessionRevocation"("sessionId");

-- CreateIndex
CREATE INDEX "SessionRevocation_sessionId_idx" ON "SessionRevocation"("sessionId");

-- CreateIndex
CREATE INDEX "SessionRevocation_userId_idx" ON "SessionRevocation"("userId");

-- CreateIndex
CREATE UNIQUE INDEX "EventSource_apiKeyHash_key" ON "EventSource"("apiKeyHash");

-- CreateIndex
CREATE INDEX "EventSource_organisationId_idx" ON "EventSource"("organisationId");

-- CreateIndex
CREATE UNIQUE INDEX "EventSource_organisationId_name_key" ON "EventSource"("organisationId", "name");

-- CreateIndex
CREATE INDEX "SecurityEvent_organisationId_timestamp_idx" ON "SecurityEvent"("organisationId", "timestamp" DESC);

-- CreateIndex
CREATE INDEX "SecurityEvent_organisationId_occurredAt_idx" ON "SecurityEvent"("organisationId", "occurredAt" DESC);

-- CreateIndex
CREATE INDEX "SecurityEvent_organisationId_account_idx" ON "SecurityEvent"("organisationId", "account");

-- CreateIndex
CREATE INDEX "SecurityEvent_organisationId_sourceIp_idx" ON "SecurityEvent"("organisationId", "sourceIp");

-- CreateIndex
CREATE INDEX "SecurityEvent_organisationId_eventType_idx" ON "SecurityEvent"("organisationId", "eventType");

-- CreateIndex
CREATE INDEX "SecurityEvent_organisationId_severity_idx" ON "SecurityEvent"("organisationId", "severity");

-- CreateIndex
CREATE INDEX "SecurityEvent_organisationId_eventSourceId_idx" ON "SecurityEvent"("organisationId", "eventSourceId");

-- CreateIndex
CREATE UNIQUE INDEX "SecurityEvent_eventSourceId_sourceEventId_key" ON "SecurityEvent"("eventSourceId", "sourceEventId");

-- CreateIndex
CREATE INDEX "SecurityAlert_organisationId_status_idx" ON "SecurityAlert"("organisationId", "status");

-- CreateIndex
CREATE INDEX "SecurityAlert_organisationId_createdAt_idx" ON "SecurityAlert"("organisationId", "createdAt" DESC);

-- CreateIndex
CREATE INDEX "SecurityAlert_organisationId_severity_idx" ON "SecurityAlert"("organisationId", "severity");

-- CreateIndex
CREATE INDEX "AlertNote_organisationId_alertId_idx" ON "AlertNote"("organisationId", "alertId");

-- CreateIndex
CREATE INDEX "AuditRecord_organisationId_createdAt_idx" ON "AuditRecord"("organisationId", "createdAt" DESC);

-- CreateIndex
CREATE UNIQUE INDEX "NotificationConfig_organisationId_key" ON "NotificationConfig"("organisationId");

-- CreateIndex
CREATE INDEX "NotificationDelivery_organisationId_status_idx" ON "NotificationDelivery"("organisationId", "status");

-- CreateIndex
CREATE INDEX "NotificationDelivery_organisationId_createdAt_idx" ON "NotificationDelivery"("organisationId", "createdAt" DESC);

-- CreateIndex
CREATE UNIQUE INDEX "TenantDetectionConfig_organisationId_key" ON "TenantDetectionConfig"("organisationId");

-- CreateIndex
CREATE INDEX "Honeytoken_organisationId_idx" ON "Honeytoken"("organisationId");

-- CreateIndex
CREATE INDEX "IpListEntry_organisationId_listType_idx" ON "IpListEntry"("organisationId", "listType");

-- CreateIndex
CREATE UNIQUE INDEX "IpListEntry_organisationId_ipAddress_listType_key" ON "IpListEntry"("organisationId", "ipAddress", "listType");

-- CreateIndex
CREATE INDEX "StateCounter_bucketKey_occurredAt_idx" ON "StateCounter"("bucketKey", "occurredAt");

-- CreateIndex
CREATE INDEX "StateCounter_expiresAt_idx" ON "StateCounter"("expiresAt");

-- CreateIndex
CREATE UNIQUE INDEX "StateCounter_bucketKey_member_key" ON "StateCounter"("bucketKey", "member");

-- CreateIndex
CREATE INDEX "IpEnrichmentCache_expiresAt_idx" ON "IpEnrichmentCache"("expiresAt");

-- CreateIndex
CREATE UNIQUE INDEX "IpEnrichmentCache_organisationId_ipAddress_key" ON "IpEnrichmentCache"("organisationId", "ipAddress");

-- CreateIndex
CREATE INDEX "RateLimitBucket_expiresAt_idx" ON "RateLimitBucket"("expiresAt");

-- CreateIndex
CREATE INDEX "SavedSearch_organisationId_userId_idx" ON "SavedSearch"("organisationId", "userId");

-- CreateIndex
CREATE INDEX "CorrelationRule_organisationId_enabled_idx" ON "CorrelationRule"("organisationId", "enabled");

-- CreateIndex
CREATE INDEX "ResponseAction_organisationId_status_idx" ON "ResponseAction"("organisationId", "status");

-- CreateIndex
CREATE INDEX "ResponseAction_expiresAt_idx" ON "ResponseAction"("expiresAt");

-- CreateIndex
CREATE UNIQUE INDEX "ResponseSettings_organisationId_key" ON "ResponseSettings"("organisationId");

-- AddForeignKey
ALTER TABLE "Membership" ADD CONSTRAINT "Membership_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Membership" ADD CONSTRAINT "Membership_organisationId_fkey" FOREIGN KEY ("organisationId") REFERENCES "Organisation"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "PasswordResetToken" ADD CONSTRAINT "PasswordResetToken_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "EventSource" ADD CONSTRAINT "EventSource_organisationId_fkey" FOREIGN KEY ("organisationId") REFERENCES "Organisation"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SecurityEvent" ADD CONSTRAINT "SecurityEvent_organisationId_fkey" FOREIGN KEY ("organisationId") REFERENCES "Organisation"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SecurityEvent" ADD CONSTRAINT "SecurityEvent_eventSourceId_fkey" FOREIGN KEY ("eventSourceId") REFERENCES "EventSource"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SecurityEvent" ADD CONSTRAINT "SecurityEvent_alertId_fkey" FOREIGN KEY ("alertId") REFERENCES "SecurityAlert"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SecurityAlert" ADD CONSTRAINT "SecurityAlert_assignedToId_fkey" FOREIGN KEY ("assignedToId") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SecurityAlert" ADD CONSTRAINT "SecurityAlert_organisationId_fkey" FOREIGN KEY ("organisationId") REFERENCES "Organisation"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AlertNote" ADD CONSTRAINT "AlertNote_organisationId_fkey" FOREIGN KEY ("organisationId") REFERENCES "Organisation"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AlertNote" ADD CONSTRAINT "AlertNote_alertId_fkey" FOREIGN KEY ("alertId") REFERENCES "SecurityAlert"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AlertNote" ADD CONSTRAINT "AlertNote_authorId_fkey" FOREIGN KEY ("authorId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AuditRecord" ADD CONSTRAINT "AuditRecord_organisationId_fkey" FOREIGN KEY ("organisationId") REFERENCES "Organisation"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AuditRecord" ADD CONSTRAINT "AuditRecord_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "NotificationConfig" ADD CONSTRAINT "NotificationConfig_organisationId_fkey" FOREIGN KEY ("organisationId") REFERENCES "Organisation"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "NotificationDelivery" ADD CONSTRAINT "NotificationDelivery_organisationId_fkey" FOREIGN KEY ("organisationId") REFERENCES "Organisation"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "NotificationDelivery" ADD CONSTRAINT "NotificationDelivery_alertId_fkey" FOREIGN KEY ("alertId") REFERENCES "SecurityAlert"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "TenantDetectionConfig" ADD CONSTRAINT "TenantDetectionConfig_organisationId_fkey" FOREIGN KEY ("organisationId") REFERENCES "Organisation"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Honeytoken" ADD CONSTRAINT "Honeytoken_organisationId_fkey" FOREIGN KEY ("organisationId") REFERENCES "Organisation"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "IpListEntry" ADD CONSTRAINT "IpListEntry_organisationId_fkey" FOREIGN KEY ("organisationId") REFERENCES "Organisation"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SavedSearch" ADD CONSTRAINT "SavedSearch_organisationId_fkey" FOREIGN KEY ("organisationId") REFERENCES "Organisation"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "CorrelationRule" ADD CONSTRAINT "CorrelationRule_organisationId_fkey" FOREIGN KEY ("organisationId") REFERENCES "Organisation"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ResponseAction" ADD CONSTRAINT "ResponseAction_organisationId_fkey" FOREIGN KEY ("organisationId") REFERENCES "Organisation"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ResponseSettings" ADD CONSTRAINT "ResponseSettings_organisationId_fkey" FOREIGN KEY ("organisationId") REFERENCES "Organisation"("id") ON DELETE CASCADE ON UPDATE CASCADE;
