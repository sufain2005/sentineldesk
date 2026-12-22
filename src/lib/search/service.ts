import crypto from "crypto";
import { prisma, isDatabaseConnected } from "@/lib/prisma";
import { memoryStore } from "@/lib/detection/memory-store";
import { SecurityEvent, Severity } from "@/types/security";
import {
  parseSearchQuery,
  compileAstToPrismaWhere,
  evaluateAstOnEvent,
  QueryParseError,
} from "./query-parser";

export const MAX_SEARCH_DAYS = 30;
export const MAX_SEARCH_LIMIT = 100;
export const SEARCH_TIMEOUT_MS = 5000;

export interface SearchParams {
  organisationId: string;
  query?: string | null;
  from?: string | null;
  to?: string | null;
  cursor?: string | null;
  limit?: number;
}

export interface SearchResult {
  events: SecurityEvent[];
  nextCursor: string | null;
  totalReturned: number;
  isLiveDatabase: boolean;
}

export async function searchTenantEvents(params: SearchParams): Promise<SearchResult> {
  const { organisationId, query, from, to, cursor } = params;
  const limit = Math.min(MAX_SEARCH_LIMIT, Math.max(1, Number(params.limit) || 25));

  const now = new Date();
  const toDate = to ? new Date(to) : now;
  const defaultFrom = new Date(toDate.getTime() - 7 * 24 * 60 * 60 * 1000);
  const fromDate = from ? new Date(from) : defaultFrom;

  if (isNaN(fromDate.getTime()) || isNaN(toDate.getTime())) {
    throw new QueryParseError("Invalid 'from' or 'to' timestamp.");
  }

  const maxRangeMs = MAX_SEARCH_DAYS * 24 * 60 * 60 * 1000;
  if (toDate.getTime() - fromDate.getTime() > maxRangeMs) {
    throw new QueryParseError(`Time range exceeds maximum allowed window of ${MAX_SEARCH_DAYS} days.`);
  }

  const ast = parseSearchQuery(query);
  const dbConnected = await isDatabaseConnected();

  if (dbConnected) {
    const compiled = compileAstToPrismaWhere(ast);
    const where: Record<string, unknown> = {
      AND: [
        { organisationId },
        { occurredAt: { gte: fromDate, lte: toDate } },
        ...(Object.keys(compiled).length > 0 ? [compiled] : []),
      ],
    };

    const queryPromise = prisma.securityEvent.findMany({
      where,
      orderBy: [{ occurredAt: "desc" }, { id: "desc" }],
      take: limit + 1,
      ...(cursor ? { cursor: { id: cursor }, skip: 1 } : {}),
      include: { eventSource: true },
    });

    const timeoutPromise = new Promise<never>((_, reject) =>
      setTimeout(() => reject(new Error("Search query timed out.")), SEARCH_TIMEOUT_MS)
    );

    const rows = await Promise.race([queryPromise, timeoutPromise]);
    const hasMore = rows.length > limit;
    const sliced = hasMore ? rows.slice(0, limit) : rows;
    const nextCursor = hasMore ? sliced[sliced.length - 1].id : null;

    const events: SecurityEvent[] = sliced.map((r) => ({
      id: r.id,
      timestamp: r.occurredAt.toISOString(),
      eventType: r.eventType as SecurityEvent["eventType"],
      eventSource: r.eventSource.name,
      account: r.account,
      sourceIp: r.sourceIp,
      severity: r.severity as Severity,
      action: r.action as SecurityEvent["action"],
      userAgent: r.userAgent ?? undefined,
      location: r.location ?? undefined,
      metadata: (r.metadata as Record<string, string | number | boolean>) ?? undefined,
      alertId: r.alertId ?? null,
      httpMethod: r.httpMethod ?? undefined,
      httpPath: r.httpPath ?? undefined,
      httpStatus: r.httpStatus ?? undefined,
      geoCountry: r.geoCountry ?? undefined,
      asn: r.asn ?? undefined,
    }));

    return {
      events,
      nextCursor,
      totalReturned: events.length,
      isLiveDatabase: true,
    };
  }

  // In-memory store search with identical filter, range, and cursor pagination
  const allTenantEvents = memoryStore
    .getEvents(organisationId, { limit: 2000 })
    .filter((ev) => {
      const ts = new Date(ev.timestamp).getTime();
      if (ts < fromDate.getTime() || ts > toDate.getTime()) return false;
      return evaluateAstOnEvent(ast, ev);
    })
    .sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());

  let startIndex = 0;
  if (cursor) {
    const idx = allTenantEvents.findIndex((e) => e.id === cursor);
    if (idx >= 0) startIndex = idx + 1;
  }

  const pageSlice = allTenantEvents.slice(startIndex, startIndex + limit);
  const nextCursor =
    startIndex + limit < allTenantEvents.length && pageSlice.length > 0
      ? pageSlice[pageSlice.length - 1].id
      : null;

  return {
    events: pageSlice,
    nextCursor,
    totalReturned: pageSlice.length,
    isLiveDatabase: false,
  };
}

// --- PER-USER SAVED SEARCHES ---

export interface SavedSearchItem {
  id: string;
  organisationId: string;
  userId: string;
  name: string;
  query: string;
  createdAt: string;
}

const memorySavedSearches = new Map<string, SavedSearchItem[]>();

export async function listSavedSearches(
  organisationId: string,
  userId: string
): Promise<SavedSearchItem[]> {
  const dbConnected = await isDatabaseConnected();
  if (dbConnected) {
    const rows = await prisma.savedSearch.findMany({
      where: { organisationId, userId },
      orderBy: { createdAt: "desc" },
      take: 50,
    });
    return rows.map((r) => ({
      id: r.id,
      organisationId: r.organisationId,
      userId: r.userId,
      name: r.name,
      query: r.query,
      createdAt: r.createdAt.toISOString(),
    }));
  }
  return [...(memorySavedSearches.get(`${organisationId}:${userId}`) || [])];
}

export async function createSavedSearch(params: {
  organisationId: string;
  userId: string;
  name: string;
  query: string;
}): Promise<SavedSearchItem> {
  // Validate query before saving
  parseSearchQuery(params.query);

  const id = `ss_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`;
  const dbConnected = await isDatabaseConnected();

  if (dbConnected) {
    const row = await prisma.savedSearch.create({
      data: {
        id,
        organisationId: params.organisationId,
        userId: params.userId,
        name: params.name.trim().slice(0, 80),
        query: params.query.trim().slice(0, 500),
      },
    });
    return {
      id: row.id,
      organisationId: row.organisationId,
      userId: row.userId,
      name: row.name,
      query: row.query,
      createdAt: row.createdAt.toISOString(),
    };
  }

  const item: SavedSearchItem = {
    id,
    organisationId: params.organisationId,
    userId: params.userId,
    name: params.name.trim().slice(0, 80),
    query: params.query.trim().slice(0, 500),
    createdAt: new Date().toISOString(),
  };
  const key = `${params.organisationId}:${params.userId}`;
  const list = memorySavedSearches.get(key) || [];
  list.unshift(item);
  memorySavedSearches.set(key, list);
  return item;
}

export async function deleteSavedSearch(params: {
  organisationId: string;
  userId: string;
  id: string;
}): Promise<boolean> {
  const dbConnected = await isDatabaseConnected();
  if (dbConnected) {
    const res = await prisma.savedSearch.deleteMany({
      where: {
        id: params.id,
        organisationId: params.organisationId,
        userId: params.userId,
      },
    });
    return res.count > 0;
  }
  const key = `${params.organisationId}:${params.userId}`;
  const list = memorySavedSearches.get(key) || [];
  const next = list.filter((x) => x.id !== params.id);
  memorySavedSearches.set(key, next);
  return next.length < list.length;
}

export function resetSavedSearchesForTesting(): void {
  memorySavedSearches.clear();
}
