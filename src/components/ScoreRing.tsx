"use client";

import React, { useEffect, useState } from "react";
import { motion, useReducedMotion } from "motion/react";
import { AlertTriangle, CheckCircle2, HelpCircle, XCircle } from "lucide-react";
import type { LetterGrade, ScanCompleteness } from "@/lib/audit/types";

interface ScoreRingProps {
  score: number | null;
  grade: LetterGrade | null;
  completeness: ScanCompleteness;
  provisional?: boolean;
  incompleteLabel: string;
  unscoredLabel: string;
  provisionalLabel: string;
}

export function getScoreAccent(
  grade: LetterGrade | null,
  completeness: ScanCompleteness
): { color: string; track: string } {
  if (completeness !== "complete" || grade === null) {
    return { color: "var(--warning)", track: "#FDE68A" };
  }
  if (grade === "A+" || grade === "A") {
    return { color: "var(--pass)", track: "#DCFCE7" };
  }
  if (grade === "B") {
    return { color: "var(--primary)", track: "#E9E4FF" };
  }
  if (grade === "C") {
    return { color: "var(--warning)", track: "#FEF3C7" };
  }
  return { color: "var(--danger)", track: "#FEE2E2" };
}

/**
 * Computes the eased count-up score for an elapsed duration, clamping progress
 * strictly to `0..1` so negative frame deltas never produce a negative score.
 */
export function computeAnimatedScore(
  targetScore: number,
  elapsedMs: number,
  durationMs = 380
): number {
  const safeDuration = durationMs > 0 ? durationMs : 1;
  const progress = Math.max(0, Math.min(1, elapsedMs / safeDuration));
  const eased = 1 - Math.pow(1 - progress, 3);
  return Math.round(targetScore * eased);
}

/**
 * Large animated SVG Score Ring that counts up once when a score arrives,
 * and respects `prefers-reduced-motion`.
 */
export function ScoreRing({
  score,
  grade,
  completeness,
  provisional = false,
  incompleteLabel,
  unscoredLabel,
  provisionalLabel,
}: ScoreRingProps) {
  const prefersReduced = useReducedMotion();
  const targetScore = score ?? 0;
  const [displayScore, setDisplayScore] = useState<number>(0);

  useEffect(() => {
    if (score === null || prefersReduced) return;

    let frameId = 0;
    const durationMs = 380;
    const startTime = performance.now();

    const tick = (now: number) => {
      const elapsed = now - startTime;
      setDisplayScore(computeAnimatedScore(score, elapsed, durationMs));
      if (elapsed < durationMs) {
        frameId = requestAnimationFrame(tick);
      }
    };

    frameId = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frameId);
  }, [score, prefersReduced]);

  const shownScore = prefersReduced ? targetScore : displayScore;

  const accent = getScoreAccent(grade, completeness);
  const radius = 50;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, targetScore));
  const targetOffset = circumference - (clamped / 100) * circumference;

  const StatusIcon =
    completeness === "unscored"
      ? HelpCircle
      : completeness === "incomplete" || grade === null
        ? AlertTriangle
        : grade === "A+" || grade === "A" || grade === "B"
          ? CheckCircle2
          : grade === "C"
            ? AlertTriangle
            : XCircle;

  return (
    <div className="relative flex h-32 w-32 shrink-0 items-center justify-center">
      <svg
        viewBox="0 0 120 120"
        className="h-32 w-32 -rotate-90"
        aria-hidden="true"
      >
        <circle
          cx="60"
          cy="60"
          r={radius}
          fill="var(--surface)"
          stroke={accent.track}
          strokeWidth="10"
        />
        {score !== null && (
          <motion.circle
            cx="60"
            cy="60"
            r={radius}
            fill="none"
            stroke={accent.color}
            strokeWidth="10"
            strokeLinecap="round"
            strokeDasharray={circumference}
            initial={
              prefersReduced
                ? { strokeDashoffset: targetOffset }
                : { strokeDashoffset: circumference }
            }
            animate={{ strokeDashoffset: targetOffset }}
            transition={{ duration: prefersReduced ? 0 : 0.4, ease: "easeOut" }}
          />
        )}
      </svg>

      <div className="absolute inset-0 flex flex-col items-center justify-center px-2 text-center">
        {completeness === "unscored" ? (
          <>
            <StatusIcon
              className="h-5 w-5 mb-1"
              style={{ color: accent.color }}
              aria-hidden="true"
            />
            <span
              className="text-[11px] font-bold uppercase tracking-wider leading-tight"
              style={{ color: accent.color }}
            >
              {unscoredLabel}
            </span>
          </>
        ) : completeness === "incomplete" || grade === null ? (
          <>
            <StatusIcon
              className="h-4 w-4 mb-0.5"
              style={{ color: accent.color }}
              aria-hidden="true"
            />
            <span
              className="text-xl font-extrabold tabular-nums leading-none"
              style={{ color: "var(--text)" }}
            >
              {shownScore}
            </span>
            <span
              className="mt-1 text-[10px] font-bold uppercase tracking-wide leading-tight"
              style={{ color: accent.color }}
            >
              {incompleteLabel}
            </span>
            {provisional && (
              <span
                className="text-[9px] font-semibold leading-tight"
                style={{ color: "var(--muted)" }}
              >
                {provisionalLabel}
              </span>
            )}
          </>
        ) : (
          <>
            <div className="inline-flex items-center gap-1">
              <StatusIcon
                className="h-4 w-4 shrink-0"
                style={{ color: accent.color }}
                aria-hidden="true"
              />
              <span
                className="text-3xl font-extrabold tracking-tight leading-none"
                style={{ color: accent.color }}
              >
                {grade}
              </span>
            </div>
            <span
              className="mt-1 text-xs font-bold tabular-nums"
              style={{ color: "var(--text)" }}
            >
              {shownScore}/100
            </span>
          </>
        )}
      </div>
    </div>
  );
}
