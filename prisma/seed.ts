import { Prisma, PrismaClient, Severity, AlertStatus, EventAction, Role } from "@prisma/client";
import { createHash, randomUUID } from "crypto";
import { computeAuditRecordHash } from "../src/lib/audit/hash";

const prisma = new PrismaClient();

async function withOrgTx<T>(
  orgId: string,
  fn: (tx: Prisma.TransactionClient) => Promise<T>
): Promise<T> {
  return prisma.$transaction(
    async (tx) => {
      await tx.$executeRaw`SELECT set_config('app.current_organisation_id', ${orgId}, true)`;
      return fn(tx);
    },
    { timeout: 30000, maxWait: 15000 }
  );
}

function hashApiKey(rawKey: string): string {
  return createHash("sha256").update(rawKey).digest("hex");
}

async function main() {
  if (process.env.NODE_ENV === "production") {
    throw new Error("Refusing to run demo seed script in NODE_ENV=production.");
  }
  console.log("🔒 Starting Sentinel Desk Multi-Tenant Database Seed...");

  // 1. Create Customer Organisation 1: Acme Corp
  const acmeOrg = await prisma.organisation.upsert({
    where: { slug: "acme-corp" },
    update: {},
    create: {
      id: "org_acme_corp",
      name: "Acme Corp (FinTech)",
      slug: "acme-corp",
    },
  });

  // 2. Create Customer Organisation 2: CyberShield
  const cyberShieldOrg = await prisma.organisation.upsert({
    where: { slug: "cybershield" },
    update: {},
    create: {
      id: "org_cybershield",
      name: "CyberShield Logistics",
      slug: "cybershield",
    },
  });

  console.log(`✅ Organisations provisioned: ${acmeOrg.name}, ${cyberShieldOrg.name}`);

  // 3. Create Users
  const alexUser = await prisma.user.upsert({
    where: { email: "alex.chen@sentineldesk.internal" },
    update: {},
    create: {
      id: "usr_analyst_alex",
      name: "Alex Chen",
      email: "alex.chen@sentineldesk.internal",
    },
  });

  const morganAdmin = await prisma.user.upsert({
    where: { email: "morgan.admin@sentineldesk.internal" },
    update: {},
    create: {
      id: "usr_admin_morgan",
      name: "Morgan Vance",
      email: "morgan.admin@sentineldesk.internal",
    },
  });

  const taylorAnalyst = await prisma.user.upsert({
    where: { email: "taylor.reed@cybershield.logistics" },
    update: {},
    create: {
      id: "usr_analyst_taylor",
      name: "Taylor Reed",
      email: "taylor.reed@cybershield.logistics",
    },
  });

  // 4. Create Memberships (Alex & Morgan -> Acme Corp; Taylor -> CyberShield ONLY)
  await withOrgTx(acmeOrg.id, async (tx) => {
    await tx.membership.upsert({
      where: {
        userId_organisationId: {
          userId: alexUser.id,
          organisationId: acmeOrg.id,
        },
      },
      update: {},
      create: {
        userId: alexUser.id,
        organisationId: acmeOrg.id,
        role: Role.ANALYST,
      },
    });

    await tx.membership.upsert({
      where: {
        userId_organisationId: {
          userId: morganAdmin.id,
          organisationId: acmeOrg.id,
        },
      },
      update: {},
      create: {
        userId: morganAdmin.id,
        organisationId: acmeOrg.id,
        role: Role.ADMIN,
      },
    });
  });

  await withOrgTx(cyberShieldOrg.id, async (tx) => {
    await tx.membership.upsert({
      where: {
        userId_organisationId: {
          userId: taylorAnalyst.id,
          organisationId: cyberShieldOrg.id,
        },
      },
      update: {},
      create: {
        userId: taylorAnalyst.id,
        organisationId: cyberShieldOrg.id,
        role: Role.ANALYST,
      },
    });
  });

  console.log("✅ Memberships configured with strict organization boundaries.");

  // 5. Create Event Sources for Acme Corp
  const acmeAuthSource = await withOrgTx(acmeOrg.id, async (tx) => {
    const primary = await tx.eventSource.upsert({
      where: {
        organisationId_name: {
          organisationId: acmeOrg.id,
          name: "auth-service",
        },
      },
      update: {},
      create: {
        organisationId: acmeOrg.id,
        name: "auth-service",
        type: "IDP_AUTHENTICATION",
        apiKeyHash: hashApiKey("acme_live_secret_key_001"),
        status: "ACTIVE",
        lastHeartbeat: new Date(),
      },
    });

    await tx.eventSource.upsert({
      where: {
        organisationId_name: {
          organisationId: acmeOrg.id,
          name: "auth-service-demo-sdk",
        },
      },
      update: {
        apiKeyHash: hashApiKey("snt_ingest_auth_acme_demo_secret_token_2026"),
        status: "ACTIVE",
      },
      create: {
        organisationId: acmeOrg.id,
        name: "auth-service-demo-sdk",
        type: "IDP_AUTHENTICATION",
        apiKeyHash: hashApiKey("snt_ingest_auth_acme_demo_secret_token_2026"),
        keyPrefix: "snt_ingest_auth_ac...",
        status: "ACTIVE",
        lastHeartbeat: new Date(),
      },
    });

    await tx.eventSource.upsert({
      where: {
        organisationId_name: {
          organisationId: acmeOrg.id,
          name: "aws-cloudtrail",
        },
      },
      update: {},
      create: {
        organisationId: acmeOrg.id,
        name: "aws-cloudtrail",
        type: "CLOUD_AUDIT_LOGS",
        apiKeyHash: hashApiKey("acme_live_secret_key_002"),
        status: "ACTIVE",
        lastHeartbeat: new Date(),
      },
    });

    return primary;
  });

  // 6. Create Event Sources for CyberShield
  const csFleetSource = await withOrgTx(cyberShieldOrg.id, (tx) =>
    tx.eventSource.upsert({
      where: {
        organisationId_name: {
          organisationId: cyberShieldOrg.id,
          name: "fleet-telematics-api",
        },
      },
      update: {},
      create: {
        organisationId: cyberShieldOrg.id,
        name: "fleet-telematics-api",
        type: "IOT_TELEMATICS",
        apiKeyHash: hashApiKey("cs_live_secret_key_001"),
        status: "ACTIVE",
        lastHeartbeat: new Date(),
      },
    })
  );

  // 7. Seed Acme Corp Telemetry & Alert
  await withOrgTx(acmeOrg.id, async (tx) => {
    const existingAlert = await tx.securityAlert.findFirst({
      where: {
        organisationId: acmeOrg.id,
        detectionRule: "RULE_FAILED_LOGINS_THRESHOLD_5_IN_5MIN",
        account: "admin@sentineldesk.internal",
        source: "auth-service",
        status: { in: [AlertStatus.OPEN, AlertStatus.INVESTIGATING] },
      },
    });

    const acmeAlert =
      existingAlert ??
      (await tx.securityAlert.create({
        data: {
          organisationId: acmeOrg.id,
          title: "Brute Force Authentication Burst Detected",
          description:
            "5 consecutive failed login attempts detected for account 'admin@sentineldesk.internal' from source 'auth-service' within 3 minutes.",
          severity: Severity.CRITICAL,
          status: AlertStatus.OPEN,
          detectionRule: "RULE_FAILED_LOGINS_THRESHOLD_5_IN_5MIN",
          account: "admin@sentineldesk.internal",
          source: "auth-service",
          matchedEventsCount: 5,
        },
      }));

    const existingEventsCount = await tx.securityEvent.count({
      where: { organisationId: acmeOrg.id, alertId: acmeAlert.id },
    });
    if (existingEventsCount === 0) {
      for (let i = 1; i <= 5; i++) {
        await tx.securityEvent.create({
          data: {
            organisationId: acmeOrg.id,
            eventSourceId: acmeAuthSource.id,
            timestamp: new Date(Date.now() - 1000 * 60 * (6 - i)),
            eventType: "auth.login.failed",
            account: "admin@sentineldesk.internal",
            sourceIp: "198.51.100.42",
            severity: i === 5 ? Severity.CRITICAL : Severity.HIGH,
            action: EventAction.BLOCKED,
            userAgent: "Mozilla/5.0 (X11; Linux x86_64) Python-urllib/3.10",
            location: "Frankfurt, DE",
            metadata: {
              attemptNumber: i,
              failureReason: "INVALID_CREDENTIALS",
              tenantScope: "Acme Corp",
            },
            alertId: acmeAlert.id,
          },
        });
      }
    }

    // 9. Immutable Audit Records
    const latestAudit = await tx.auditRecord.findFirst({
      where: { organisationId: acmeOrg.id },
      orderBy: { createdAt: "desc" },
    });
    const previousHash = latestAudit?.recordHash || "GENESIS";
    const auditData = {
      id: randomUUID(),
      organisationId: acmeOrg.id,
      userId: morganAdmin.id,
      action: "ORGANISATION_INITIALIZED",
      targetType: "ORGANISATION",
      targetId: acmeOrg.id,
      details: { initialSourcesCount: 2, seedVersion: "security_fixes" },
      ipAddress: "127.0.0.1",
      createdAt: new Date(Math.max(Date.now(), (latestAudit?.createdAt.getTime() || 0) + 1)),
    };
    await tx.auditRecord.create({
      data: {
        ...auditData,
        previousHash,
        recordHash: computeAuditRecordHash(
          { ...auditData, createdAt: auditData.createdAt.toISOString() },
          previousHash
        ),
      },
    });
  });

  // 8. Seed CyberShield Telemetry
  await withOrgTx(cyberShieldOrg.id, async (tx) => {
    const csCount = await tx.securityEvent.count({ where: { organisationId: cyberShieldOrg.id } });
    if (csCount === 0) {
      await tx.securityEvent.create({
        data: {
          organisationId: cyberShieldOrg.id,
          eventSourceId: csFleetSource.id,
          timestamp: new Date(Date.now() - 1000 * 60 * 15),
          eventType: "auth.login.failed",
          account: "dispatcher.karen@cybershield.logistics",
          sourceIp: "198.51.100.99",
          severity: Severity.HIGH,
          action: EventAction.BLOCKED,
          userAgent: "FleetManager/4.2 (iOS)",
          location: "Chicago, US",
          metadata: {
            failureReason: "INVALID_PASSCODE",
            tenantScope: "CyberShield Logistics",
          },
        },
      });
    }
  });

  console.log("🎉 Database seed finished successfully with full tenant isolation!");
}

main()
  .catch((e) => {
    console.error("❌ Seed failed:", e);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
