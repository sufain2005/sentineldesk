"use client";

import React, { Suspense, useCallback, useEffect, useRef, useState } from "react";
import { useSearchParams } from "next/navigation";
import { Shield, Volume2, RefreshCw, CheckCircle2, AlertTriangle, Accessibility } from "lucide-react";
import { ThemeToggle } from "@/components/ThemeToggle";

interface PublicChallenge {
  challengeId: string;
  challengeType: "POW" | "LOGIC" | "TIMING";
  difficulty: number;
  salt: string;
  promptText: string;
  altPromptText: string;
  minSolveMs: number;
  attemptsRemaining: number;
  expiresAt: string;
  timingCode?: string;
}

function sanitizeReturnUrl(raw: string | null): string | null {
  if (!raw) return null;
  const clean = raw.trim();
  if (!clean) return null;
  if (clean.startsWith("/") && !clean.startsWith("//")) {
    return clean;
  }
  try {
    const parsed = new URL(clean);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.toString();
    }
  } catch {
    return null;
  }
  return null;
}

function appendPassToken(targetUrl: string, passToken: string): string {
  try {
    const isRelative = targetUrl.startsWith("/");
    const url = new URL(targetUrl, isRelative ? "https://placeholder.local" : undefined);
    url.searchParams.set("fw_pass", passToken);
    return isRelative ? `${url.pathname}${url.search}${url.hash}` : url.toString();
  } catch {
    return targetUrl;
  }
}

async function solvePowWebCrypto(
  salt: string,
  difficulty: number,
  signal: { cancelled: boolean },
  onProgress: (attempts: number) => void
): Promise<string | null> {
  if (typeof window === "undefined" || !window.crypto?.subtle) {
    return null;
  }
  const encoder = new TextEncoder();
  const targetPrefix = "0".repeat(difficulty);
  let nonce = 0;

  while (!signal.cancelled && nonce < 2_000_000) {
    const data = encoder.encode(`${salt}:${nonce}`);
    const hashBuffer = await window.crypto.subtle.digest("SHA-256", data);
    const bytes = new Uint8Array(hashBuffer);
    let hex = "";
    for (let i = 0; i < Math.ceil(difficulty / 2); i++) {
      hex += bytes[i].toString(16).padStart(2, "0");
    }
    if (hex.startsWith(targetPrefix)) {
      return String(nonce);
    }
    nonce += 1;
    if (nonce % 250 === 0) {
      onProgress(nonce);
      await new Promise((r) => setTimeout(r, 0));
    }
  }
  return null;
}

function ChallengeContent() {
  const searchParams = useSearchParams();
  const challengeToken = searchParams.get("c") || "";
  const safeNextUrl = sanitizeReturnUrl(searchParams.get("next"));

  const [challenge, setChallenge] = useState<PublicChallenge | null>(null);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [solution, setSolution] = useState("");
  const [useAccessibleAlt, setUseAccessibleAlt] = useState(false);
  const [powProgress, setPowProgress] = useState<number>(0);
  const [timingReady, setTimingReady] = useState(false);
  const [passResult, setPassResult] = useState<{ passToken: string; redirectUrl: string | null } | null>(
    null
  );
  const fetchedAtRef = useRef<number>(Date.now());

  const submitAnswer = useCallback(
    async (answer: string, altMode: boolean) => {
      if (!challengeToken || submitting) return;
      setSubmitting(true);
      setError(null);
      try {
        const res = await fetch("/api/firewall/challenge/verify", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "x-sentinel-challenge": challengeToken,
          },
          body: JSON.stringify({
            challengeToken,
            solution: answer,
            useAccessibleAlt: altMode,
          }),
        });
        const data = await res.json();
        if (!res.ok || !data.passed) {
          setError(data.message || "Verification failed. Please try again.");
          if (challenge) {
            setChallenge({
              ...challenge,
              attemptsRemaining:
                typeof data.attemptsRemaining === "number"
                  ? data.attemptsRemaining
                  : Math.max(0, challenge.attemptsRemaining - 1),
            });
          }
          return;
        }

        const redirectUrl = safeNextUrl ? appendPassToken(safeNextUrl, data.passToken) : null;
        setPassResult({ passToken: data.passToken, redirectUrl });
      } catch {
        setError("Network error verifying challenge. Please retry.");
      } finally {
        setSubmitting(false);
      }
    },
    [challenge, challengeToken, safeNextUrl, submitting]
  );

  useEffect(() => {
    let active = true;
    const powSignal = { cancelled: false };

    async function load() {
      if (!challengeToken) {
        setError("Missing security challenge token.");
        setLoading(false);
        return;
      }

      setLoading(true);
      setError(null);
      try {
        const res = await fetch(`/api/firewall/challenge?c=${encodeURIComponent(challengeToken)}`, {
          cache: "no-store",
        });
        const data = await res.json();
        if (!active) return;

        if (!res.ok || !data.success) {
          setError(data.message || "Security challenge is invalid or expired.");
          setLoading(false);
          return;
        }

        const chal = data.challenge as PublicChallenge;
        fetchedAtRef.current = Date.now();
        setChallenge(chal);
        setLoading(false);

        if (chal.challengeType === "TIMING") {
          setTimingReady(false);
          setTimeout(() => {
            if (active) setTimingReady(true);
          }, chal.minSolveMs + 100);
        }

        if (chal.challengeType === "POW") {
          const foundNonce = await solvePowWebCrypto(chal.salt, chal.difficulty, powSignal, (n) => {
            if (active) setPowProgress(n);
          });
          if (active && foundNonce && !powSignal.cancelled) {
            const elapsed = Date.now() - fetchedAtRef.current;
            if (elapsed < chal.minSolveMs) {
              await new Promise((r) => setTimeout(r, chal.minSolveMs - elapsed + 50));
            }
            if (active && !powSignal.cancelled) {
              await submitAnswer(foundNonce, false);
            }
          }
        }
      } catch {
        if (active) {
          setError("Unable to load verification challenge.");
          setLoading(false);
        }
      }
    }

    load();
    return () => {
      active = false;
      powSignal.cancelled = true;
    };
  }, [challengeToken]); // eslint-disable-line react-hooks/exhaustive-deps

  const speakPrompt = () => {
    if (typeof window === "undefined" || !("speechSynthesis" in window) || !challenge) return;
    window.speechSynthesis.cancel();
    const text = useAccessibleAlt ? challenge.altPromptText : challenge.promptText;
    const utterance = new SpeechSynthesisUtterance(text);
    window.speechSynthesis.speak(utterance);
  };

  return (
    <div className="w-full max-w-md space-y-5">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-lg bg-indigo-600 flex items-center justify-center text-white shadow-sm">
            <Shield className="w-4 h-4" />
          </div>
          <div>
            <h1 className="text-sm font-bold text-slate-900 dark:text-white">
              Security Verification
            </h1>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              Automated traffic protection check
            </p>
          </div>
        </div>
        <ThemeToggle />
      </div>

      <div
        className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 shadow-sm space-y-4"
        role="region"
        aria-live="polite"
      >
        {loading && (
          <div className="flex items-center gap-2.5 text-xs text-slate-600 dark:text-slate-300">
            <RefreshCw className="w-4 h-4 animate-spin text-indigo-500" />
            <span>Preparing verification check...</span>
          </div>
        )}

        {!loading && error && (
          <div className="p-3 rounded-xl bg-rose-50 dark:bg-rose-950/40 border border-rose-200 dark:border-rose-900/50 text-rose-800 dark:text-rose-300 text-xs flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-rose-500" />
            <span>{error}</span>
          </div>
        )}

        {!loading && passResult && (
          <div className="space-y-4">
            <div className="p-3.5 rounded-xl bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-900/50 text-emerald-800 dark:text-emerald-300 text-xs flex items-center gap-2.5">
              <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-500" />
              <span>Verification passed. You may proceed safely.</span>
            </div>
            {passResult.redirectUrl && (
              <a
                href={passResult.redirectUrl}
                className="w-full inline-flex items-center justify-center py-2.5 px-4 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold transition-colors"
              >
                Continue to Requested Page
              </a>
            )}
          </div>
        )}

        {!loading && challenge && !passResult && (
          <div className="space-y-4">
            <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
              <span>
                Check type:{" "}
                <strong className="text-slate-700 dark:text-slate-200">
                  {useAccessibleAlt ? "ACCESSIBLE TEXT / AUDIO" : challenge.challengeType}
                </strong>
              </span>
              <span>Attempts left: {challenge.attemptsRemaining}</span>
            </div>

            {!useAccessibleAlt && challenge.challengeType === "POW" && (
              <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs space-y-2">
                <p className="text-slate-700 dark:text-slate-300">{challenge.promptText}</p>
                <div className="flex items-center gap-2 text-indigo-600 dark:text-indigo-400 font-medium">
                  <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                  <span>Computing browser check ({powProgress} iterations)...</span>
                </div>
              </div>
            )}

            {!useAccessibleAlt && challenge.challengeType === "TIMING" && (
              <div className="space-y-3">
                <p className="text-xs text-slate-700 dark:text-slate-300">
                  Please confirm you are a human visitor. Verification activates shortly.
                </p>
                <button
                  type="button"
                  disabled={!timingReady || submitting}
                  onClick={() => submitAnswer(challenge.timingCode || "", false)}
                  className="w-full py-2.5 px-4 rounded-lg bg-indigo-600 hover:bg-indigo-700 disabled:opacity-50 text-white text-xs font-semibold transition-colors"
                >
                  {timingReady ? "Confirm Human Verification" : "Please wait a moment..."}
                </button>
              </div>
            )}

            {(useAccessibleAlt || challenge.challengeType === "LOGIC") && (
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void submitAnswer(solution, useAccessibleAlt);
                }}
                className="space-y-3"
              >
                <label
                  htmlFor="fw-challenge-answer"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-200"
                >
                  {useAccessibleAlt ? challenge.altPromptText : challenge.promptText}
                </label>
                <input
                  id="fw-challenge-answer"
                  type="text"
                  autoComplete="off"
                  value={solution}
                  onChange={(e) => setSolution(e.target.value)}
                  required
                  placeholder="Enter answer..."
                  className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-indigo-500"
                />
                <button
                  type="submit"
                  disabled={submitting}
                  className="w-full py-2.5 px-4 rounded-lg bg-indigo-600 hover:bg-indigo-700 disabled:opacity-50 text-white text-xs font-semibold transition-colors"
                >
                  {submitting ? "Verifying..." : "Verify Answer"}
                </button>
              </form>
            )}

            <div className="pt-2 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2 text-[11px]">
              <button
                type="button"
                onClick={() => {
                  setUseAccessibleAlt((prev) => !prev);
                  setSolution("");
                }}
                className="inline-flex items-center gap-1 text-indigo-600 dark:text-indigo-400 hover:underline"
              >
                <Accessibility className="w-3.5 h-3.5" />
                <span>
                  {useAccessibleAlt ? "Use standard check" : "Accessible text / audio alternative"}
                </span>
              </button>
              <button
                type="button"
                onClick={speakPrompt}
                aria-label="Read verification prompt aloud"
                className="inline-flex items-center gap-1 text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white"
              >
                <Volume2 className="w-3.5 h-3.5" />
                <span>Audio</span>
              </button>
            </div>
          </div>
        )}
      </div>

      <p className="text-center text-[11px] text-slate-500 dark:text-slate-500">
        No personal data or third-party trackers are used on this verification check.
      </p>
    </div>
  );
}

export default function FirewallChallengePage() {
  return (
    <Suspense
      fallback={
        <div className="text-xs text-slate-500 dark:text-slate-400 p-6">
          Loading verification challenge...
        </div>
      }
    >
      <ChallengeContent />
    </Suspense>
  );
}
