import { AsyncLocalStorage } from "async_hooks";
import { Prisma, PrismaClient } from "@prisma/client";

const TENANT_RLS_MODELS = new Set([
  "AlertNote",
  "AuditRecord",
  "CorrelationRule",
  "EventSource",
  "Honeytoken",
  "IpEnrichmentCache",
  "IpListEntry",
  "Membership",
  "NotificationConfig",
  "NotificationDelivery",
  "ResponseAction",
  "ResponseSettings",
  "SavedSearch",
  "SecurityAlert",
  "SecurityEvent",
  "TenantDetectionConfig",
  "FirewallPolicy",
  "ClientReputation",
  "FirewallDecision",
  "FirewallChallenge",
]);

interface TenantStoreContext {
  orgId: string;
  inTx: boolean;
}

const tenantAls = new AsyncLocalStorage<TenantStoreContext>();

function extractOrgIdFromArgs(args: unknown): string | undefined {
  if (!args || typeof args !== "object") return undefined;
  const a = args as Record<string, unknown>;

  if (a.where && typeof a.where === "object") {
    const w = a.where as Record<string, unknown>;
    if (typeof w.organisationId === "string" && w.organisationId) return w.organisationId;
    for (const k of [
      "userId_organisationId",
      "organisationId_name",
      "organisationId_ipAddress",
      "organisationId_ipAddress_listType",
      "organisationId_ipAddress_fingerprint",
    ]) {
      const compound = w[k];
      if (compound && typeof compound === "object" && typeof (compound as Record<string, unknown>).organisationId === "string") {
        return (compound as Record<string, unknown>).organisationId as string;
      }
    }
    if (Array.isArray(w.AND)) {
      for (const item of w.AND) {
        const nested = extractOrgIdFromArgs({ where: item });
        if (nested) return nested;
      }
    }
  }

  if (a.data && typeof a.data === "object") {
    if (Array.isArray(a.data)) {
      const first = a.data[0];
      if (first && typeof first === "object" && typeof (first as Record<string, unknown>).organisationId === "string") {
        return (first as Record<string, unknown>).organisationId as string;
      }
    } else if (typeof (a.data as Record<string, unknown>).organisationId === "string") {
      return (a.data as Record<string, unknown>).organisationId as string;
    }
  }

  if (a.create && typeof a.create === "object") {
    if (typeof (a.create as Record<string, unknown>).organisationId === "string") {
      return (a.create as Record<string, unknown>).organisationId as string;
    }
  }

  return undefined;
}

const globalForPrisma = globalThis as unknown as {
  basePrisma: PrismaClient | undefined;
  prisma: PrismaClient | undefined;
};

const basePrisma: PrismaClient =
  globalForPrisma.basePrisma ??
  new PrismaClient({
    log: process.env.NODE_ENV === "development" ? ["error", "warn"] : ["error"],
  });

const extendedPrisma = basePrisma.$extends({
  query: {
    $allModels: {
      async $allOperations({ model, operation, args, query }) {
        if (!model || !TENANT_RLS_MODELS.has(model)) {
          return query(args);
        }

        const store = tenantAls.getStore();
        if (store?.inTx) {
          return query(args);
        }

        const orgId = store?.orgId || extractOrgIdFromArgs(args);
        if (!orgId) {
          return query(args);
        }

        const modelProp = model.charAt(0).toLowerCase() + model.slice(1);
        const delegate = (
          basePrisma as unknown as Record<
            string,
            Record<string, (a: unknown) => Prisma.PrismaPromise<unknown>>
          >
        )[modelProp];

        if (delegate && typeof delegate[operation] === "function") {
          const isFastBatchOp =
            operation === "findFirst" ||
            operation === "findUnique" ||
            operation === "findMany" ||
            operation === "count" ||
            operation === "aggregate" ||
            operation === "groupBy" ||
            operation === "findFirstOrThrow" ||
            operation === "findUniqueOrThrow" ||
            operation === "create" ||
            operation === "createMany";

          if (isFastBatchOp) {
            const [, result] = await basePrisma.$transaction([
              basePrisma.$executeRaw`SELECT set_config('app.current_organisation_id', ${orgId}, true)`,
              delegate[operation](args),
            ]);
            return result;
          }

          return await withTenantTransaction(orgId, async (tx) => {
            const txDelegate = (
              tx as unknown as Record<string, Record<string, (a: unknown) => Promise<unknown>>>
            )[modelProp];
            return txDelegate[operation](args);
          });
        }

        return query(args);
      },
    },
  },
}) as unknown as PrismaClient;

export const prisma: PrismaClient = globalForPrisma.prisma ?? extendedPrisma;

if (process.env.NODE_ENV !== "production") {
  globalForPrisma.basePrisma = basePrisma;
  globalForPrisma.prisma = prisma;
}

/**
 * Binds an organisationId to AsyncLocalStorage so all Prisma operations in `fn`
 * automatically set PostgreSQL `app.current_organisation_id` transaction-locally.
 */
export async function runWithTenant<T>(
  organisationId: string,
  fn: () => Promise<T>
): Promise<T> {
  const existing = tenantAls.getStore();
  if (existing && existing.orgId === organisationId) {
    return await fn();
  }
  return await tenantAls.run(
    { orgId: organisationId, inTx: Boolean(existing?.inTx) },
    async () => await fn()
  );
}

/**
 * Executes a multi-statement interactive transaction with PostgreSQL RLS tenant context set
 * once at the beginning (`SET LOCAL`), using safe serverless timeouts.
 */
export async function withTenantTransaction<T>(
  organisationId: string,
  fn: (tx: Prisma.TransactionClient) => Promise<T>,
  options?: { timeout?: number; maxWait?: number }
): Promise<T> {
  return basePrisma.$transaction(
    async (tx) => {
      await tx.$executeRaw`SELECT set_config('app.current_organisation_id', ${organisationId}, true)`;
      return tenantAls.run({ orgId: organisationId, inTx: true }, () => fn(tx));
    },
    {
      timeout: options?.timeout ?? 20000,
      maxWait: options?.maxWait ?? 15000,
    }
  );
}

let cachedReachable: { value: boolean; expiresAt: number } | null = null;

/**
 * Checks if the PostgreSQL database should be used for this request.
 * In explicit postgres mode (`SENTINEL_STORAGE_BACKEND=postgres`) or production, returns true
 * directly without executing redundant SELECT 1 probes or falling back to memory on contention.
 */
export async function isDatabaseConnected(): Promise<boolean> {
  if (!process.env.DATABASE_URL) {
    if (process.env.NODE_ENV === "production") {
      throw new Error("Database unavailable; production fallback is disabled");
    }
    return false;
  }

  const backend = (process.env.SENTINEL_STORAGE_BACKEND || "").toLowerCase();
  if (process.env.NODE_ENV === "production" || backend === "postgres") {
    return true;
  }

  if (backend === "memory") {
    return false;
  }

  const now = Date.now();
  if (cachedReachable && now < cachedReachable.expiresAt) {
    return cachedReachable.value;
  }

  try {
    await basePrisma.$queryRaw`SELECT 1`;
    cachedReachable = { value: true, expiresAt: now + 10_000 };
    return true;
  } catch {
    cachedReachable = { value: false, expiresAt: now + 5_000 };
    return false;
  }
}
