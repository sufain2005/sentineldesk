"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  Shield,
  Lock,
  Mail,
  KeyRound,
  ShieldCheck,
  AlertTriangle,
  ArrowRight,
  Sparkles,
  RotateCcw,
  Building2,
  CheckCircle2,
} from "lucide-react";
import { ThemeToggle } from "@/components/ThemeToggle";

export default function LoginPage() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // MFA Challenge State
  const [mfaStep, setMfaStep] = useState(false);
  const [tempToken, setTempToken] = useState("");
  const [mfaCode, setMfaCode] = useState("");

  // Account Recovery State
  const [showRecovery, setShowRecovery] = useState(false);
  const [recoveryEmail, setRecoveryEmail] = useState("");
  const [recoveryToken, setRecoveryToken] = useState<string | null>(null);
  const [newPassword, setNewPassword] = useState("");
  const [resetSuccess, setResetSuccess] = useState(false);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);

    try {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-sentinel-csrf": "1" },
        body: JSON.stringify({ email, password }),
      });

      const data = await res.json();

      if (!res.ok) {
        if (res.status === 429) {
          setError(
            `Account temporarily locked due to repeated attempts. Please wait ${data.retryAfterSeconds}s.`
          );
        } else {
          setError(
            `${data.message || data.error} ${
              data.remainingAttempts !== undefined
                ? `(${data.remainingAttempts} attempts remaining)`
                : ""
            }`
          );
        }
        return;
      }

      // Check if MFA is required for this account (e.g. Admin)
      if (data.mfaRequired) {
        setTempToken(data.tempToken);
        setMfaStep(true);
        setMfaCode("");
        return;
      }

      // Successful direct login
      router.push("/");
      router.refresh();
    } catch {
      setError("Failed to connect to authentication service.");
    } finally {
      setLoading(false);
    }
  };

  const handleMfaVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);

    try {
      const res = await fetch("/api/auth/mfa/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-sentinel-csrf": "1" },
        body: JSON.stringify({ tempToken, code: mfaCode }),
      });

      const data = await res.json();
      if (!res.ok) {
        setError(data.message || data.error || "MFA verification failed.");
        return;
      }

      router.push("/");
      router.refresh();
    } catch {
      setError("Failed to verify MFA code.");
    } finally {
      setLoading(false);
    }
  };

  const handleRequestRecovery = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);

    try {
      const res = await fetch("/api/auth/recover", {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-sentinel-csrf": "1" },
        body: JSON.stringify({ email: recoveryEmail }),
      });
      const data = await res.json();
      if (res.ok) {
        setRecoveryToken(data.recoveryTokenPreview ?? "");
      } else {
        setError(data.error);
      }
    } catch {
      setError("Failed to process account recovery request.");
    } finally {
      setLoading(false);
    }
  };

  const handleCompleteReset = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);

    try {
      const res = await fetch("/api/auth/reset", {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-sentinel-csrf": "1" },
        body: JSON.stringify({ token: recoveryToken, newPassword }),
      });
      const data = await res.json();
      if (res.ok) {
        setResetSuccess(true);
        setShowRecovery(false);
        setPassword(newPassword);
      } else {
        setError(data.details?.join(" ") || data.error);
      }
    } catch {
      setError("Failed to complete password reset.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen flex flex-col justify-between p-4 sm:p-6 lg:p-8 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-white transition-colors">
      {/* Top Navbar */}
      <div className="flex items-center justify-between max-w-6xl w-full mx-auto pb-4">
        <Link href="/" className="flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-lg bg-indigo-600 flex items-center justify-center text-white shadow-md shadow-indigo-600/30">
            <Shield className="w-4 h-4" />
          </div>
          <div>
            <h1 className="text-base font-bold tracking-tight">Sentinel Desk</h1>
            <p className="text-[10px] text-slate-500 uppercase tracking-wider font-semibold">
              Security Operations Center
            </p>
          </div>
        </Link>
        <ThemeToggle />
      </div>

      {/* Main Authentication Container */}
      <div className="max-w-md w-full mx-auto my-auto space-y-6">
        <div className="text-center space-y-1">
          <div className="inline-flex p-3 rounded-2xl bg-indigo-50 dark:bg-indigo-500/10 text-indigo-600 dark:text-indigo-400 border border-indigo-200 dark:border-indigo-500/20 mb-2">
            <Lock className="w-6 h-6" />
          </div>
          <h2 className="text-2xl font-bold tracking-tight">
            {mfaStep ? "Two-Factor Verification" : "Sign In to Sentinel Desk"}
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            {mfaStep
              ? "Enter your 6-digit authenticator code (MFA required for Administrators)"
              : "Enterprise SOC incident management & event telemetry ingestion"}
          </p>
        </div>

        {error && (
          <div className="p-3.5 rounded-xl bg-rose-50 dark:bg-rose-950/40 border border-rose-200 dark:border-rose-900/50 text-rose-800 dark:text-rose-300 text-xs flex items-start gap-2.5 shadow-2xs">
            <AlertTriangle className="w-4 h-4 text-rose-500 shrink-0 mt-0.5" />
            <div className="leading-relaxed">{error}</div>
          </div>
        )}

        {resetSuccess && (
          <div className="p-3.5 rounded-xl bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-900/50 text-emerald-800 dark:text-emerald-300 text-xs flex items-center gap-2.5 shadow-2xs">
            <CheckCircle2 className="w-4 h-4 text-emerald-500 shrink-0" />
            <span>Password successfully reset! You can now log in with your new password.</span>
          </div>
        )}

        {/* STEP 1: Standard Credentials Form */}
        {!mfaStep && !showRecovery && (
          <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 shadow-sm dark:shadow-xl space-y-5">
            <form onSubmit={handleLogin} className="space-y-4 text-xs">
              <div>
                <label className="block text-slate-700 dark:text-slate-300 font-semibold mb-1">
                  Email Address
                </label>
                <div className="relative">
                  <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-400">
                    <Mail className="w-4 h-4" />
                  </div>
                  <input
                    type="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    required
                    placeholder="analyst@sentineldesk.internal"
                    className="w-full pl-9 pr-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-slate-900 dark:text-white text-xs focus:ring-2 focus:ring-indigo-500 focus:outline-none"
                  />
                </div>
              </div>

              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="block text-slate-700 dark:text-slate-300 font-semibold">
                    Account Password
                  </label>
                  <button
                    type="button"
                    onClick={() => setShowRecovery(true)}
                    className="text-[11px] text-indigo-600 dark:text-indigo-400 hover:underline"
                  >
                    Forgot password?
                  </button>
                </div>
                <div className="relative">
                  <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-400">
                    <KeyRound className="w-4 h-4" />
                  </div>
                  <input
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    required
                    placeholder="••••••••••••"
                    className="w-full pl-9 pr-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-slate-900 dark:text-white text-xs focus:ring-2 focus:ring-indigo-500 focus:outline-none"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={loading}
                className="w-full py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-semibold text-xs transition shadow-md shadow-indigo-600/20 disabled:opacity-50 flex items-center justify-center gap-2"
              >
                {loading ? "Authenticating..." : "Sign In to SOC"}
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </form>

            <div className="pt-3 border-t border-slate-100 dark:border-slate-800 text-center text-[11px] text-slate-400">
              Protected by Sentinel Zero-Trust & End-to-End Audit History
            </div>
          </div>
        )}

        {/* STEP 2: MFA 6-Digit TOTP Verification Form */}
        {mfaStep && (
          <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 shadow-sm dark:shadow-xl space-y-5">
            <div className="p-3 rounded-lg bg-indigo-50 dark:bg-indigo-950/30 border border-indigo-200 dark:border-indigo-900/40 text-xs text-indigo-900 dark:text-indigo-300 leading-relaxed">
              <ShieldCheck className="w-4 h-4 inline-block mr-1 text-indigo-600" />
              <strong>Two-Factor Authentication:</strong> Enter the 6-digit TOTP verification code generated by your authenticator app.
            </div>

            <form onSubmit={handleMfaVerify} className="space-y-4 text-xs">
              <div>
                <label className="block text-slate-700 dark:text-slate-300 font-semibold mb-1 text-center">
                  6-Digit Authenticator Code
                </label>
                <input
                  type="text"
                  maxLength={6}
                  value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value)}
                  placeholder="000000"
                  required
                  className="w-full tracking-widest text-center text-xl font-mono py-2.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-slate-900 dark:text-white focus:ring-2 focus:ring-indigo-500 focus:outline-none"
                />
              </div>

              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => setMfaStep(false)}
                  className="w-1/3 py-2.5 rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 font-medium hover:bg-slate-50 dark:hover:bg-slate-800"
                >
                  Back
                </button>
                <button
                  type="submit"
                  disabled={loading || mfaCode.length < 6}
                  className="w-2/3 py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-semibold transition shadow-md shadow-indigo-600/20 disabled:opacity-50"
                >
                  {loading ? "Verifying Code..." : "Verify & Sign In"}
                </button>
              </div>
            </form>
          </div>
        )}

        {/* STEP 3: Account Recovery View */}
        {showRecovery && (
          <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 shadow-sm dark:shadow-xl space-y-4 text-xs">
            <h3 className="text-sm font-bold text-slate-900 dark:text-white flex items-center gap-2">
              <RotateCcw className="w-4 h-4 text-indigo-500" />
              <span>Secure Account Recovery</span>
            </h3>
            <p className="text-slate-500 dark:text-slate-400">
              Generate a cryptographically random, single-use recovery token (valid for 15 minutes).
            </p>

            {!recoveryToken ? (
              <form onSubmit={handleRequestRecovery} className="space-y-3">
                <div>
                  <label className="block text-slate-700 dark:text-slate-300 font-semibold mb-1">
                    Your Registered Email
                  </label>
                  <input
                    type="email"
                    value={recoveryEmail}
                    onChange={(e) => setRecoveryEmail(e.target.value)}
                    required
                    placeholder="alex.chen@sentineldesk.internal"
                    className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-slate-900 dark:text-white focus:ring-2 focus:ring-indigo-500 focus:outline-none"
                  />
                </div>
                <div className="flex gap-2 justify-end">
                  <button
                    type="button"
                    onClick={() => setShowRecovery(false)}
                    className="px-3.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={loading}
                    className="px-4 py-1.5 rounded-lg bg-indigo-600 text-white font-semibold"
                  >
                    Generate Token
                  </button>
                </div>
              </form>
            ) : (
              <form onSubmit={handleCompleteReset} className="space-y-3">
                <div className="p-2.5 rounded bg-slate-100 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 font-mono text-[11px] break-all">
                  <p className="text-slate-500 font-sans font-semibold mb-1">Single-Use Recovery Token:</p>
                  <span className="text-indigo-600 dark:text-indigo-400">{recoveryToken}</span>
                </div>
                <div>
                  <label className="block text-slate-700 dark:text-slate-300 font-semibold mb-1">
                    New Strong Password (min 10 chars, uppercase, lowercase, digit, special)
                  </label>
                  <input
                    type="password"
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    required
                    placeholder="Enter new password..."
                    className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-slate-900 dark:text-white focus:ring-2 focus:ring-indigo-500 focus:outline-none"
                  />
                </div>
                <div className="flex gap-2 justify-end">
                  <button
                    type="button"
                    onClick={() => setShowRecovery(false)}
                    className="px-3.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={loading}
                    className="px-4 py-1.5 rounded-lg bg-emerald-600 text-white font-semibold"
                  >
                    Set New Password
                  </button>
                </div>
              </form>
            )}
          </div>
        )}
      </div>

      {/* Footer Notice */}
      <div className="max-w-md w-full mx-auto text-center text-xs text-slate-500">
        <p>Sentinel Desk • Security Operations Center</p>
      </div>
    </div>
  );
}
