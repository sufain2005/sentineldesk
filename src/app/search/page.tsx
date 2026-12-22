"use client";

import React, { useState, useEffect, useCallback } from "react";
import {
  Search,
  Bookmark,
  Download,
  Trash2,
  X,
  Clock,
  AlertTriangle,
  ChevronRight,
} from "lucide-react";
import { StatusBanner } from "@/components/StatusBanner";
import { SeverityBadge } from "@/components/SeverityBadge";
import { useOrganisation } from "@/components/OrganisationProvider";
import { SecurityEvent } from "@/types/security";

interface SavedSearch {
  id: string;
  name: string;
  query: string;
  createdAt: string;
}

export default function SearchPage() {
  const { currentOrg } = useOrganisation();
  const [query, setQuery] = useState("");
  const [rangeHours, setRangeHours] = useState<number>(24 * 7);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<SecurityEvent | null>(null);

  const [savedSearches, setSavedSearches] = useState<SavedSearch[]>([]);
  const [saveName, setSaveName] = useState("");

  const loadSaved = useCallback(async () => {
    const res = await fetch("/api/search/saved");
    if (res.ok) {
      const d = await res.json();
      setSavedSearches(d.savedSearches || []);
    }
  }, []);

  const executeSearch = useCallback(
    async (cursor?: string | null, overrideQuery?: string) => {
      setLoading(true);
      setError(null);
      try {
        const qVal = overrideQuery !== undefined ? overrideQuery : query;
        const toDate = new Date();
        const fromDate = new Date(toDate.getTime() - rangeHours * 60 * 60 * 1000);
        const params = new URLSearchParams({
          from: fromDate.toISOString(),
          to: toDate.toISOString(),
          limit: "25",
        });
        if (qVal.trim()) params.set("q", qVal.trim());
        if (cursor) params.set("cursor", cursor);

        const res = await fetch(`/api/search?${params.toString()}`);
        const data = await res.json();
        if (!res.ok) {
          setError(data.error || "Search failed.");
          return;
        }
        if (cursor) {
          setEvents((prev) => [...prev, ...(data.events || [])]);
        } else {
          setEvents(data.events || []);
        }
        setNextCursor(data.nextCursor || null);
      } catch {
        setError("Failed to communicate with search API.");
      } finally {
        setLoading(false);
      }
    },
    [query, rangeHours]
  );

  useEffect(() => {
    loadSaved();
    executeSearch(null, "");
  }, [loadSaved, executeSearch]);

  const handleSaveSearch = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!saveName.trim()) return;
    setError(null);
    const res = await fetch("/api/search/saved", {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-sentinel-csrf": "1" },
      body: JSON.stringify({ name: saveName.trim(), query }),
    });
    const data = await res.json();
    if (!res.ok) {
      setError(data.error || "Could not save search.");
      return;
    }
    setSaveName("");
    await loadSaved();
  };

  const handleDeleteSaved = async (id: string) => {
    const res = await fetch(`/api/search/saved?id=${encodeURIComponent(id)}`, {
      method: "DELETE",
      headers: { "x-sentinel-csrf": "1" },
    });
    if (res.ok) await loadSaved();
  };

  const handleExportCsv = () => {
    const toDate = new Date();
    const fromDate = new Date(toDate.getTime() - rangeHours * 60 * 60 * 1000);
    const params = new URLSearchParams({
      from: fromDate.toISOString(),
      to: toDate.toISOString(),
    });
    if (query.trim()) params.set("q", query.trim());
    window.open(`/api/search/export?${params.toString()}`, "_blank");
  };

  return (
    <div className="space-y-6">
      <StatusBanner statusText="Parameterized Event Search, Cursor Pagination & Formula-Safe CSV Export" />

      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-3">
        <div>
          <div className="flex items-center gap-2">
            <Search className="w-5 h-5 text-indigo-500" />
            <h2 className="text-2xl font-bold text-slate-900 dark:text-white">
              Event Search Explorer
            </h2>
          </div>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Query telemetry across <strong>{currentOrg.name}</strong> using allowlisted syntax (e.g.{" "}
            <code>severity:CRITICAL AND action:BLOCKED</code> or <code>status&gt;=400 AND NOT ip:127.0.0.1</code>).
          </p>
        </div>

        <button
          type="button"
          onClick={handleExportCsv}
          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-xs font-semibold hover:bg-slate-50 dark:hover:bg-slate-800"
        >
          <Download className="w-3.5 h-3.5" /> Export CSV (Safe)
        </button>
      </div>

      {/* Search Form */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          executeSearch(null);
        }}
        className="flex flex-col sm:flex-row gap-2"
      >
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder='e.g. type:auth.login.failed AND (severity:HIGH OR status>=400)'
            className="w-full pl-9 pr-3 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-xs font-mono"
          />
        </div>
        <select
          value={rangeHours}
          onChange={(e) => setRangeHours(Number(e.target.value))}
          className="px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-xs"
        >
          <option value={1}>Last 1 Hour</option>
          <option value={24}>Last 24 Hours</option>
          <option value={24 * 7}>Last 7 Days</option>
          <option value={24 * 30}>Last 30 Days (Max)</option>
        </select>
        <button
          type="submit"
          disabled={loading}
          className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold"
        >
          {loading ? "Searching..." : "Search"}
        </button>
      </form>

      {error && (
        <div className="p-3.5 rounded-xl bg-rose-50 dark:bg-rose-950/30 border border-rose-200 dark:border-rose-800 text-rose-700 dark:text-rose-300 text-xs flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Per-User Saved Searches */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-4 space-y-3 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="font-bold flex items-center gap-1.5 text-slate-800 dark:text-slate-200">
            <Bookmark className="w-3.5 h-3.5 text-indigo-500" /> Saved Searches (Per User)
          </span>
          <form onSubmit={handleSaveSearch} className="flex gap-2">
            <input
              type="text"
              value={saveName}
              onChange={(e) => setSaveName(e.target.value)}
              placeholder="Save query name..."
              className="px-2.5 py-1 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-xs"
            />
            <button
              type="submit"
              className="px-3 py-1 rounded bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 font-semibold"
            >
              Save
            </button>
          </form>
        </div>

        <div className="flex flex-wrap gap-2">
          {savedSearches.length === 0 ? (
            <span className="text-slate-400">No saved searches yet.</span>
          ) : (
            savedSearches.map((s) => (
              <div
                key={s.id}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700"
              >
                <button
                  type="button"
                  onClick={() => {
                    setQuery(s.query);
                    executeSearch(null, s.query);
                  }}
                  className="font-semibold hover:text-indigo-500"
                >
                  {s.name}
                </button>
                <button
                  type="button"
                  onClick={() => handleDeleteSaved(s.id)}
                  className="text-slate-400 hover:text-rose-500"
                >
                  <Trash2 className="w-3 h-3" />
                </button>
              </div>
            ))
          )}
        </div>
      </div>

      {/* Results Table */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 dark:bg-slate-950 border-b border-slate-200 dark:border-slate-800 text-slate-500">
              <tr>
                <th className="px-4 py-2.5">Timestamp</th>
                <th className="px-4 py-2.5">Type</th>
                <th className="px-4 py-2.5">Severity</th>
                <th className="px-4 py-2.5">Source IP</th>
                <th className="px-4 py-2.5">Account</th>
                <th className="px-4 py-2.5">Path / Status</th>
                <th className="px-4 py-2.5"></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800 font-mono">
              {events.map((ev) => (
                <tr
                  key={ev.id}
                  onClick={() => setSelectedEvent(ev)}
                  className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer"
                >
                  <td className="px-4 py-2.5 text-slate-500">
                    {new Date(ev.timestamp).toLocaleString()}
                  </td>
                  <td className="px-4 py-2.5 font-semibold">{ev.eventType}</td>
                  <td className="px-4 py-2.5 font-sans">
                    <SeverityBadge severity={ev.severity} />
                  </td>
                  <td className="px-4 py-2.5">{ev.sourceIp}</td>
                  <td className="px-4 py-2.5 truncate max-w-[180px]">{ev.account}</td>
                  <td className="px-4 py-2.5 text-slate-500">
                    {(ev.httpPath || ev.metadata?.path || "-") as string}
                    {ev.httpStatus || ev.metadata?.statusCode
                      ? ` (${ev.httpStatus ?? ev.metadata?.statusCode})`
                      : ""}
                  </td>
                  <td className="px-4 py-2.5 text-right">
                    <ChevronRight className="w-4 h-4 text-slate-400 inline" />
                  </td>
                </tr>
              ))}
              {events.length === 0 && !loading && (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-slate-400 font-sans">
                    No events matched this query in the selected time range.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {nextCursor && (
          <div className="p-3 border-t border-slate-200 dark:border-slate-800 text-center">
            <button
              type="button"
              disabled={loading}
              onClick={() => executeSearch(nextCursor)}
              className="px-4 py-1.5 rounded-lg bg-slate-100 dark:bg-slate-800 text-xs font-semibold hover:bg-slate-200 dark:hover:bg-slate-700"
            >
              Load More Results
            </button>
          </div>
        )}
      </div>

      {/* Event Detail Drawer */}
      {selectedEvent && (
        <div className="fixed inset-0 z-[100] flex justify-end bg-black/60 backdrop-blur-xs">
          <div className="w-full max-w-lg bg-white dark:bg-slate-900 border-l border-slate-200 dark:border-slate-800 h-full overflow-y-auto p-6 space-y-4 text-xs">
            <div className="flex items-center justify-between border-b border-slate-200 dark:border-slate-800 pb-3">
              <div className="flex items-center gap-2">
                <Clock className="w-4 h-4 text-indigo-500" />
                <h3 className="text-sm font-bold">Event Detail: {selectedEvent.id}</h3>
              </div>
              <button
                type="button"
                onClick={() => setSelectedEvent(null)}
                className="p-1 rounded hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-2 font-mono">
              <p><strong>Event Type:</strong> {selectedEvent.eventType}</p>
              <p><strong>Timestamp:</strong> {selectedEvent.timestamp}</p>
              <p><strong>Source:</strong> {selectedEvent.eventSource}</p>
              <p><strong>Source IP:</strong> {selectedEvent.sourceIp}</p>
              <p><strong>Account:</strong> {selectedEvent.account}</p>
              <p><strong>Action:</strong> {selectedEvent.action}</p>
              {selectedEvent.geoCountry && <p><strong>Geo Country:</strong> {selectedEvent.geoCountry}</p>}
              {selectedEvent.asn && <p><strong>ASN:</strong> {selectedEvent.asn}</p>}
              {selectedEvent.userAgent && (
                <p className="break-all"><strong>User-Agent (Escaped):</strong> {selectedEvent.userAgent}</p>
              )}
            </div>

            <div>
              <p className="font-bold mb-1">Sanitized Payload Snapshot:</p>
              <pre className="p-3 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 overflow-x-auto text-[11px]">
                {JSON.stringify(selectedEvent.metadata || {}, null, 2)}
              </pre>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
