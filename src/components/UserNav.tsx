"use client";

import React, { useState, useEffect } from "react";
import { LogOut, ChevronDown } from "lucide-react";
import { useRouter } from "next/navigation";

export interface CurrentUserSession {
  userId: string;
  email: string;
  name: string;
  role: "ADMIN" | "ANALYST";
  organisationId: string;
  organisationName: string;
  organisationSlug: string;
  isMfaVerified: boolean;
  sudoActive: boolean;
}

export function UserNav() {
  const router = useRouter();
  const [session, setSession] = useState<CurrentUserSession | null>(null);
  const [loading, setLoading] = useState(true);
  const [menuOpen, setMenuOpen] = useState(false);

  useEffect(() => {
    async function loadUser() {
      try {
        const res = await fetch("/api/auth/me");
        if (res.ok) {
          const data = await res.json();
          if (data.authenticated) {
            setSession(data.session);
          } else {
            // Default demo analyst session
            setSession({
              userId: "usr_analyst_alex",
              email: "alex.chen@sentineldesk.internal",
              name: "Alex Chen",
              role: "ANALYST",
              organisationId: "org_acme_corp",
              organisationName: "Acme Corp (FinTech)",
              organisationSlug: "acme-corp",
              isMfaVerified: false,
              sudoActive: false,
            });
          }
        }
      } catch (err) {
        console.error("Failed to load user session", err);
      } finally {
        setLoading(false);
      }
    }
    loadUser();
  }, []);

  const handleLogout = async () => {
    try {
      await fetch("/api/auth/logout", { method: "POST" });
      router.push("/login");
      router.refresh();
    } catch {
      router.push("/login");
    }
  };

  if (loading || !session) {
    return <div className="w-24 h-8 rounded-lg bg-slate-100 dark:bg-slate-800 animate-pulse" />;
  }

  const isAdmin = session.role === "ADMIN";

  return (
    <div className="relative">
      <button
        type="button"
        onClick={() => setMenuOpen(!menuOpen)}
        className="flex items-center gap-2 p-1.5 sm:px-2.5 sm:py-1.5 rounded-lg border text-xs font-medium transition-all shadow-2xs
          bg-white hover:bg-slate-50 text-slate-800 border-slate-200
          dark:bg-slate-900 dark:hover:bg-slate-800 dark:text-slate-200 dark:border-slate-800"
      >
        <div className="w-6 h-6 rounded-full bg-indigo-100 dark:bg-indigo-500/20 text-indigo-700 dark:text-indigo-400 flex items-center justify-center font-bold text-[11px]">
          {session.name.charAt(0)}
        </div>
        <div className="hidden sm:block text-left">
          <p className="font-semibold text-slate-900 dark:text-white leading-tight truncate max-w-[120px]">
            {session.name}
          </p>
          <p className="text-[10px] text-slate-500 font-mono">
            {session.organisationSlug.toUpperCase()}
          </p>
        </div>
        <ChevronDown className="w-3.5 h-3.5 text-slate-400 ml-0.5" />
      </button>

      {/* Account Profile Dropdown */}
      {menuOpen && (
        <>
          <div className="fixed inset-0 z-40" onClick={() => setMenuOpen(false)} />
          <div className="absolute right-0 mt-2 w-64 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-xl z-50 p-3 space-y-3 text-xs">
            {/* User Profile Summary */}
            <div className="p-2.5 rounded-lg bg-slate-50 dark:bg-slate-950/60 border border-slate-100 dark:border-slate-800">
              <p className="font-bold text-slate-900 dark:text-white">{session.name}</p>
              <p className="text-slate-500 dark:text-slate-400 font-mono text-[11px] truncate">
                {session.email}
              </p>
              <div className="mt-2 flex items-center gap-1.5 text-[10px] text-emerald-600 dark:text-emerald-400 font-medium">
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse" />
                <span>Active Session</span>
              </div>
            </div>

            <div className="pt-1 border-t border-slate-100 dark:border-slate-800">
              <button
                type="button"
                onClick={handleLogout}
                className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-rose-50 hover:bg-rose-100 text-rose-700 dark:bg-rose-500/10 dark:hover:bg-rose-500/20 dark:text-rose-400 text-xs font-semibold transition"
              >
                <LogOut className="w-3.5 h-3.5" />
                Sign Out
              </button>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
