import { prisma, isDatabaseConnected } from "@/lib/prisma";

// In-memory tracking for local non-DB tests of bootstrap flow
let memoryBootstrapped = false;
export const memoryBootstrapPending = new Map<
  string,
  {
    userId: string;
    email: string;
    name: string;
    organisationId: string;
    organisationName: string;
    organisationSlug: string;
    mfaSecret: string;
  }
>();

export function markMemoryBootstrapped(): void {
  memoryBootstrapped = true;
}

export function resetBootstrapForTesting(): void {
  memoryBootstrapped = false;
  memoryBootstrapPending.clear();
}

export async function hasExistingAdmin(): Promise<boolean> {
  const dbConnected = await isDatabaseConnected();
  if (dbConnected) {
    const rows = await prisma.$queryRaw<Array<{ exists: boolean }>>`SELECT sentinel_has_any_admin() AS "exists"`;
    return Boolean(rows[0]?.exists);
  }
  return memoryBootstrapped;
}
