import { prisma, isDatabaseConnected, runWithTenant } from "@/lib/prisma";
import { isPrivateOrLoopbackIp } from "@/lib/ip/intelligence";
import { memoryStore } from "@/lib/detection/memory-store";

export interface EnrichmentData {
  ipAddress: string;
  country?: string | null;
  asn?: string | null;
  asOrg?: string | null;
  reputationScore?: number | null;
  provider: string;
  fetchedAt: string;
}

export interface EnrichmentProvider {
  readonly name: string;
  lookupIp(ip: string): Promise<EnrichmentData | null>;
}

const memoryEnrichmentCache = new Map<string, EnrichmentData & { expiresAtMs: number }>();

/**
 * Built-in offline GeoIP/ASN hint provider for local development and deterministic tests.
 * Never makes external network calls and never forwards private/loopback IPs.
 */
export const offlineGeoAsnProvider: EnrichmentProvider = {
  name: "offline-geo-asn",
  async lookupIp(ip: string): Promise<EnrichmentData | null> {
    if (isPrivateOrLoopbackIp(ip)) return null;
    const nowIso = new Date().toISOString();
    if (ip.startsWith("198.51.100.")) {
      return {
        ipAddress: ip,
        country: "DE",
        asn: "AS64500",
        asOrg: "TEST-NET-2 Security Research",
        reputationScore: 45,
        provider: "offline-geo-asn",
        fetchedAt: nowIso,
      };
    }
    if (ip.startsWith("203.0.113.")) {
      return {
        ipAddress: ip,
        country: "US",
        asn: "AS64512",
        asOrg: "TEST-NET-3 Cloud Edge",
        reputationScore: 15,
        provider: "offline-geo-asn",
        fetchedAt: nowIso,
      };
    }
    if (ip.startsWith("192.0.2.")) {
      return {
        ipAddress: ip,
        country: "GB",
        asn: "AS64496",
        asOrg: "TEST-NET-1 Transit",
        reputationScore: 25,
        provider: "offline-geo-asn",
        fetchedAt: nowIso,
      };
    }
    return {
      ipAddress: ip,
      country: "ZZ",
      asn: "AS0",
      asOrg: "Unclassified Public Prefix",
      reputationScore: 10,
      provider: "offline-geo-asn",
      fetchedAt: nowIso,
    };
  },
};

/**
 * Optional AbuseIPDB Threat Intelligence provider.
 * Disabled by default unless ENRICHMENT_ABUSEIPDB_ENABLED=true and ABUSEIPDB_API_KEY is set.
 * Never sends private/loopback IPs or secrets to external endpoints; fails open on errors.
 */
export const abuseIpDbProvider: EnrichmentProvider = {
  name: "abuseipdb",
  async lookupIp(ip: string): Promise<EnrichmentData | null> {
    if (isPrivateOrLoopbackIp(ip)) {
      return null;
    }
    const enabled = process.env.ENRICHMENT_ABUSEIPDB_ENABLED === "true";
    const apiKey = (process.env.ABUSEIPDB_API_KEY || "").trim();
    if (!enabled || !apiKey) {
      return null;
    }

    try {
      const url = `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`;
      const res = await fetch(url, {
        method: "GET",
        headers: {
          Accept: "application/json",
          Key: apiKey,
        },
        signal: AbortSignal.timeout(2000),
      });
      if (!res.ok) return null;
      const json = (await res.json()) as {
        data?: {
          countryCode?: string;
          isp?: string;
          domain?: string;
          abuseConfidenceScore?: number;
        };
      };
      if (!json?.data) return null;
      return {
        ipAddress: ip,
        country: json.data.countryCode || null,
        asn: json.data.domain || null,
        asOrg: json.data.isp || null,
        reputationScore:
          typeof json.data.abuseConfidenceScore === "number"
            ? json.data.abuseConfidenceScore
            : null,
        provider: "abuseipdb",
        fetchedAt: new Date().toISOString(),
      };
    } catch {
      return null;
    }
  },
};

export async function getCachedIpEnrichment(
  organisationId: string,
  ipAddress: string
): Promise<EnrichmentData | null> {
  const cleanIp = ipAddress.trim();
  const now = new Date();
  const dbConnected = await isDatabaseConnected();

  if (dbConnected) {
    const row = await prisma.ipEnrichmentCache.findUnique({
      where: {
        organisationId_ipAddress: { organisationId, ipAddress: cleanIp },
      },
    });
    if (!row || row.expiresAt <= now) return null;
    return {
      ipAddress: row.ipAddress,
      country: row.country,
      asn: row.asn,
      asOrg: row.asOrg,
      reputationScore: row.reputationScore,
      provider: row.provider,
      fetchedAt: row.fetchedAt.toISOString(),
    };
  }

  const key = `${organisationId}:${cleanIp}`;
  const mem = memoryEnrichmentCache.get(key);
  if (!mem || mem.expiresAtMs <= now.getTime()) return null;
  return {
    ipAddress: mem.ipAddress,
    country: mem.country,
    asn: mem.asn,
    asOrg: mem.asOrg,
    reputationScore: mem.reputationScore,
    provider: mem.provider,
    fetchedAt: mem.fetchedAt,
  };
}

/**
 * Looks up IP enrichment via DB cache -> configured provider(s), strictly refusing
 * to transmit private/loopback/reserved IPs to external services.
 */
export async function enrichIpWithCache(
  organisationId: string,
  ipAddress: string,
  providerOverride?: EnrichmentProvider
): Promise<EnrichmentData | null> {
  const cleanIp = ipAddress.trim();
  if (!cleanIp) return null;

  // Hard rule: never send private or loopback IPs to external services
  if (isPrivateOrLoopbackIp(cleanIp)) {
    return {
      ipAddress: cleanIp,
      country: "PRIVATE",
      asn: "INTERNAL",
      asOrg: "Private / Loopback Network",
      reputationScore: 0,
      provider: "private-ip-guard",
      fetchedAt: new Date().toISOString(),
    };
  }

  if (process.env.ENRICHMENT_ENABLED === "false") {
    return null;
  }

  const cached = await getCachedIpEnrichment(organisationId, cleanIp);
  if (cached) {
    return cached;
  }

  let data: EnrichmentData | null = null;
  if (providerOverride) {
    data = await providerOverride.lookupIp(cleanIp).catch(() => null);
  } else {
    data =
      (await abuseIpDbProvider.lookupIp(cleanIp).catch(() => null)) ||
      (await offlineGeoAsnProvider.lookupIp(cleanIp).catch(() => null));
  }

  if (!data) return null;

  const ttlSec = Math.max(60, Number(process.env.ENRICHMENT_CACHE_TTL_SEC) || 86400);
  const now = new Date();
  const expiresAt = new Date(now.getTime() + ttlSec * 1000);
  const dbConnected = await isDatabaseConnected();

  if (dbConnected) {
    await prisma.ipEnrichmentCache.upsert({
      where: {
        organisationId_ipAddress: { organisationId, ipAddress: cleanIp },
      },
      update: {
        country: data.country ?? null,
        asn: data.asn ?? null,
        asOrg: data.asOrg ?? null,
        reputationScore: data.reputationScore ?? null,
        provider: data.provider,
        rawSummary: data as any,
        fetchedAt: now,
        expiresAt,
      },
      create: {
        organisationId,
        ipAddress: cleanIp,
        country: data.country ?? null,
        asn: data.asn ?? null,
        asOrg: data.asOrg ?? null,
        reputationScore: data.reputationScore ?? null,
        provider: data.provider,
        rawSummary: data as any,
        fetchedAt: now,
        expiresAt,
      },
    });
  } else {
    memoryEnrichmentCache.set(`${organisationId}:${cleanIp}`, {
      ...data,
      expiresAtMs: expiresAt.getTime(),
    });
  }

  return data;
}

const inFlightEnrichment = new Map<string, Promise<EnrichmentData | null>>();

/**
 * Non-blocking post-response enrichment hook. Fails open and never blocks ingestion.
 * Deduplicates concurrent in-flight lookups for the same tenant + IP.
 */
export function scheduleEventEnrichment(
  organisationId: string,
  eventId: string,
  ipAddress: string
): void {
  void (async () => {
    try {
      const flightKey = `${organisationId}:${ipAddress.trim()}`;
      let pending = inFlightEnrichment.get(flightKey);
      if (!pending) {
        pending = enrichIpWithCache(organisationId, ipAddress).finally(() => {
          inFlightEnrichment.delete(flightKey);
        });
        inFlightEnrichment.set(flightKey, pending);
      }
      const enriched = await pending;
      if (!enriched) return;

      const dbConnected = await isDatabaseConnected();
      if (dbConnected) {
        await runWithTenant(organisationId, () =>
          prisma.securityEvent.update({
            where: { id: eventId },
            data: {
              geoCountry: enriched.country ?? null,
              asn: enriched.asn ?? null,
              enrichmentJson: enriched as any,
            },
          })
        ).catch(() => {});
      } else {
        const events = memoryStore.getEvents(organisationId, { limit: 200 });
        const target = events.find((e) => e.id === eventId);
        if (target) {
          target.geoCountry = enriched.country ?? undefined;
          target.asn = enriched.asn ?? undefined;
        }
      }
    } catch {
      // Fail open: enrichment errors never impact ingestion
    }
  })();
}

export function resetEnrichmentCacheForTesting(): void {
  memoryEnrichmentCache.clear();
}
