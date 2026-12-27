"use client";

import React, {
  useCallback,
  useEffect,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";
import { AnimatePresence, MotionConfig, motion, useReducedMotion } from "motion/react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import {
  AlertCircle,
  CheckCircle2,
  ChevronDown,
  Globe,
  HelpCircle,
  Loader2,
  Search,
  Shield,
} from "lucide-react";
import { CompareView } from "@/components/CompareView";
import { HeroIllustration } from "@/components/HeroIllustration";
import { CategoryChip, ReportView } from "@/components/ReportView";
import { StreamAuditError, streamSingleTarget } from "@/lib/audit/sse-client";
import type { ScanReport, ScanStageEvent, ScanStageId } from "@/lib/audit/types";
import { applyTldSuffix, QUICK_TLD_SUFFIXES } from "@/lib/config/examples";
import { translations, type Locale } from "@/lib/i18n/translations";

const STAGE_ORDER: ScanStageId[] = [
  "dns_validation",
  "http_headers",
  "tls_handshake",
  "dns_records",
  "complete",
];

type StageState = "pending" | "running" | "done" | "unchecked";

const prefListeners = new Set<() => void>();

function subscribePrefs(listener: () => void): () => void {
  prefListeners.add(listener);
  if (typeof window !== "undefined") {
    window.addEventListener("storage", listener);
  }
  return () => {
    prefListeners.delete(listener);
    if (typeof window !== "undefined") {
      window.removeEventListener("storage", listener);
    }
  };
}

function notifyPrefsChanged(): void {
  for (const listener of prefListeners) {
    listener();
  }
}

function readLocaleSnapshot(): Locale {
  try {
    const saved = localStorage.getItem("shieldpeek_locale");
    return saved === "en" || saved === "id" ? saved : "en";
  } catch {
    return "en";
  }
}

function buildInitialStages(): Record<ScanStageId, StageState> {
  return {
    dns_validation: "pending",
    http_headers: "pending",
    tls_handshake: "pending",
    dns_records: "pending",
    complete: "pending",
  };
}

export interface ShieldPeekDashboardProps {
  initialPrimaryReport?: ScanReport | null;
  initialSecondaryReport?: ScanReport | null;
  initialError?: string | null;
  initialUrl?: string;
  initialCompareUrl?: string;
}

export function ShieldPeekDashboard({
  initialPrimaryReport = null,
  initialSecondaryReport = null,
  initialError = null,
  initialUrl,
  initialCompareUrl,
}: ShieldPeekDashboardProps = {}) {
  const router = useRouter();
  const searchParams = useSearchParams();
  const prefersReduced = useReducedMotion();

  const locale = useSyncExternalStore<Locale>(
    subscribePrefs,
    readLocaleSnapshot,
    () => "en"
  );

  // Shareable URLs pre-fill inputs ONLY — never auto-fire scans on page load.
  const initialParamUrl =
    initialUrl !== undefined ? initialUrl : (searchParams.get("url")?.trim() ?? "");
  const initialParamCompare =
    initialCompareUrl !== undefined
      ? initialCompareUrl
      : (searchParams.get("compare")?.trim() ?? "");

  const [urlInput, setUrlInput] = useState<string>(() => initialParamUrl);
  const [compareMode, setCompareMode] = useState<boolean>(() =>
    Boolean(initialParamCompare || initialSecondaryReport)
  );
  const [compareInput, setCompareInput] = useState<string>(() => initialParamCompare);
  const [activeInputTarget, setActiveInputTarget] = useState<"primary" | "compare">(
    "primary"
  );

  const [loading, setLoading] = useState<boolean>(false);
  const [stages, setStages] = useState<Record<ScanStageId, StageState>>(
    buildInitialStages
  );
  const [errorMessage, setErrorMessage] = useState<string | null>(() => initialError);
  const [primaryReport, setPrimaryReport] = useState<ScanReport | null>(
    () => initialPrimaryReport
  );
  const [secondaryReport, setSecondaryReport] = useState<ScanReport | null>(
    () => initialSecondaryReport
  );
  const [openAccordion, setOpenAccordion] = useState<number | null>(0);
  const [tldHint, setTldHint] = useState<string | null>(null);
  const [showSharedPrefillHint, setShowSharedPrefillHint] = useState<boolean>(
    () =>
      Boolean(initialParamUrl || initialParamCompare) &&
      !initialPrimaryReport &&
      !initialError
  );

  const primaryInputRef = useRef<HTMLInputElement | null>(null);
  const compareInputRef = useRef<HTMLInputElement | null>(null);
  const activeAbortRef = useRef<AbortController | null>(null);
  const t = translations[locale];

  useEffect(() => {
    document.documentElement.setAttribute("lang", locale);
  }, [locale]);

  useEffect(() => {
    return () => {
      activeAbortRef.current?.abort();
    };
  }, []);

  const handleChangeLocale = (nextLocale: Locale) => {
    try {
      localStorage.setItem("shieldpeek_locale", nextLocale);
    } catch {
      // Ignore storage quota errors
    }
    notifyPrefsChanged();
  };

  const handleTldClick = (suffix: string) => {
    const isCompareTarget = compareMode && activeInputTarget === "compare";
    const currentValue = isCompareTarget ? compareInput : urlInput;
    const targetRef = isCompareTarget ? compareInputRef : primaryInputRef;

    if (!currentValue.trim()) {
      if (isCompareTarget) {
        setCompareInput("");
      } else {
        setUrlInput("");
      }
      setTldHint(t.hero.tldEmptyHint);
      targetRef.current?.focus();
      return;
    }

    setTldHint(null);
    if (isCompareTarget) {
      setCompareInput((prev) => applyTldSuffix(prev, suffix));
    } else {
      setUrlInput((prev) => applyTldSuffix(prev, suffix));
    }
    targetRef.current?.focus();
  };

  const executeAudit = useCallback(
    async (primaryTarget: string, compareTarget?: string, syncUrl = true) => {
      const cleanA = primaryTarget.trim();
      const cleanB = compareTarget?.trim() ?? "";

      if (!cleanA) return;

      activeAbortRef.current?.abort();
      const abortController = new AbortController();
      activeAbortRef.current = abortController;

      if (syncUrl) {
        const params = new URLSearchParams();
        params.set("url", cleanA);
        if (cleanB) {
          params.set("compare", cleanB);
        }
        router.replace(`/?${params.toString()}`, { scroll: false });
      }

      setTldHint(null);
      setShowSharedPrefillHint(false);
      setLoading(true);
      setErrorMessage(null);
      setStages(buildInitialStages());

      const handleStage = (ev: ScanStageEvent) => {
        setStages((prev) => ({
          ...prev,
          [ev.stage]: ev.state,
        }));
      };

      try {
        if (cleanB) {
          const [repA, repB] = await Promise.all([
            streamSingleTarget(cleanA, {
              onStage: handleStage,
              signal: abortController.signal,
            }),
            streamSingleTarget(cleanB, {
              signal: abortController.signal,
            }),
          ]);
          setPrimaryReport(repA);
          setSecondaryReport(repB);
        } else {
          const repA = await streamSingleTarget(cleanA, {
            onStage: handleStage,
            signal: abortController.signal,
          });
          setPrimaryReport(repA);
          setSecondaryReport(null);
        }
      } catch (err) {
        if (err instanceof StreamAuditError && err.code === "CLIENT_ABORTED") {
          return;
        }
        const dict = translations[readLocaleSnapshot()];
        if (err instanceof StreamAuditError && err.status === 429) {
          setErrorMessage(
            `${dict.errors.rateLimitedTitle}: ${err.message || dict.errors.rateLimitedDetail}`
          );
        } else if (err instanceof StreamAuditError && err.status === 503) {
          setErrorMessage(
            `${dict.errors.serviceUnavailableTitle}: ${err.message || dict.errors.serviceUnavailableDetail}`
          );
        } else {
          setErrorMessage(
            err instanceof Error ? err.message : "Unexpected error during security scan."
          );
        }
      } finally {
        if (activeAbortRef.current === abortController) {
          setLoading(false);
        }
      }
    },
    [router]
  );

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!urlInput.trim()) return;
    if (compareMode && compareInput.trim()) {
      void executeAudit(urlInput, compareInput, true);
    } else {
      void executeAudit(urlInput, undefined, true);
    }
  };

  const currentShareUrl =
    typeof window !== "undefined"
      ? (() => {
          const params = new URLSearchParams();
          if (primaryReport) {
            params.set("url", primaryReport.hostname);
          }
          if (compareMode && secondaryReport) {
            params.set("compare", secondaryReport.hostname);
          }
          return `${window.location.origin}/?${params.toString()}`;
        })()
      : "";

  const isCollapsedHero = loading || primaryReport !== null;

  const scanCardContent = (
    <form
      onSubmit={handleSubmit}
      className="surface-panel rounded-2xl p-4 sm:p-6 shadow-md border-[1.5px]"
      style={{ borderColor: "var(--border-strong)" }}
    >
      {/* Single "Single site | Compare" Segmented Control */}
      <div className="mb-3.5 flex flex-wrap items-center justify-between gap-2">
        <div
          className="inline-flex items-center gap-1 rounded-xl border-[1.5px] p-1"
          style={{
            backgroundColor: "var(--bg)",
            borderColor: "var(--border-strong)",
          }}
          role="group"
          aria-label="Scan mode"
        >
          {(
            [
              { id: "single", isCompare: false, label: t.hero.singleSiteTab },
              { id: "compare", isCompare: true, label: t.hero.compareTab },
            ] as const
          ).map((mode) => {
            const active = compareMode === mode.isCompare;
            return (
              <button
                key={mode.id}
                type="button"
                aria-pressed={active}
                onClick={() => setCompareMode(mode.isCompare)}
                className="relative inline-flex min-h-11 items-center justify-center rounded-lg px-4 text-xs sm:text-sm font-bold transition cursor-pointer"
                style={{
                  color: active ? "var(--primary-fg)" : "var(--text)",
                }}
              >
                {active && (
                  <motion.span
                    layoutId="scan-mode-pill"
                    transition={{
                      type: "spring",
                      stiffness: 420,
                      damping: 32,
                      duration: prefersReduced ? 0 : 0.25,
                    }}
                    className="absolute inset-0 rounded-lg"
                    style={{ backgroundColor: "var(--primary)" }}
                    aria-hidden="true"
                  />
                )}
                <span className="relative z-10">{mode.label}</span>
              </button>
            );
          })}
        </div>

        {/* Quick TLD Suffix Helper Buttons (4-column grid under label below 640px, inline row on sm+) */}
        <div className="flex w-full flex-col gap-1.5 text-xs sm:w-auto sm:flex-row sm:items-center">
          <span className="font-bold sm:mr-1" style={{ color: "var(--muted)" }}>
            {t.hero.tldHelperLabel}
          </span>
          <div className="grid grid-cols-4 gap-1.5 sm:flex sm:flex-wrap sm:items-center">
            {QUICK_TLD_SUFFIXES.map((suffix) => (
              <motion.button
                key={suffix}
                type="button"
                whileTap={prefersReduced ? undefined : { scale: 0.96 }}
                disabled={loading}
                onClick={() => handleTldClick(suffix)}
                className="btn-surface inline-flex min-h-11 w-full items-center justify-center rounded-xl px-2 sm:w-auto sm:px-3 font-code text-xs font-semibold transition cursor-pointer"
              >
                {suffix}
              </motion.button>
            ))}
          </div>
        </div>
      </div>

      <div className="flex flex-col gap-2.5 sm:flex-row">
        <div className="relative flex-1 min-w-0">
          <Globe
            className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2"
            style={{ color: "var(--muted)" }}
            aria-hidden="true"
          />
          <input
            ref={primaryInputRef}
            type="text"
            value={urlInput}
            onFocus={() => setActiveInputTarget("primary")}
            onChange={(e) => {
              setUrlInput(e.target.value);
              if (tldHint) setTldHint(null);
            }}
            placeholder={t.hero.primaryPlaceholder}
            aria-label={t.hero.primaryPlaceholder}
            required
            className="control-field w-full min-h-12 rounded-xl py-2.5 pl-10 pr-3.5 text-sm font-code transition"
          />
        </div>

        {compareMode && (
          <div className="relative flex-1 min-w-0">
            <Globe
              className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2"
              style={{ color: "var(--muted)" }}
              aria-hidden="true"
            />
            <input
              ref={compareInputRef}
              type="text"
              value={compareInput}
              onFocus={() => setActiveInputTarget("compare")}
              onChange={(e) => {
                setCompareInput(e.target.value);
                if (tldHint) setTldHint(null);
              }}
              placeholder={t.hero.comparePlaceholder}
              aria-label={t.hero.comparePlaceholder}
              required={compareMode}
              className="control-field w-full min-h-12 rounded-xl py-2.5 pl-10 pr-3.5 text-sm font-code transition"
            />
          </div>
        )}

        <motion.button
          type="submit"
          whileTap={prefersReduced ? undefined : { scale: 0.97 }}
          disabled={loading}
          className="btn-primary inline-flex min-h-12 items-center justify-center gap-2 rounded-xl px-6 py-2.5 text-sm font-bold transition disabled:opacity-60 cursor-pointer shrink-0"
        >
          {loading ? (
            <>
              <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
              {t.hero.scanningButton}
            </>
          ) : (
            <>
              <Search className="h-4 w-4" aria-hidden="true" />
              {compareMode ? t.hero.compareButton : t.hero.scanButton}
            </>
          )}
        </motion.button>
      </div>

      {tldHint && (
        <p
          role="status"
          className="mt-2.5 text-xs font-semibold"
          style={{ color: "var(--warning)" }}
        >
          {tldHint}
        </p>
      )}

      {showSharedPrefillHint && !loading && !primaryReport && !errorMessage && (
        <p
          role="status"
          className="mt-2.5 text-xs font-semibold"
          style={{ color: "var(--primary)" }}
        >
          {t.hero.sharedPrefillHint}
        </p>
      )}
    </form>
  );

  const whatWeCheckItems = [
    {
      category: "headers" as const,
      chip: t.whatWeCheck.headersCategory,
      title: t.features.headersTitle,
      desc: t.features.headersDesc,
    },
    {
      category: "tls" as const,
      chip: t.whatWeCheck.tlsCategory,
      title: t.features.tlsTitle,
      desc: t.features.tlsDesc,
    },
    {
      category: "dns" as const,
      chip: t.whatWeCheck.dnsCategory,
      title: t.features.dnsTitle,
      desc: t.features.dnsDesc,
    },
    {
      category: "fixes" as const,
      chip: t.whatWeCheck.fixesCategory,
      title: t.features.fixesTitle,
      desc: t.features.fixesDesc,
    },
  ];

  return (
    <MotionConfig reducedMotion="user">
      <div className="min-h-screen flex flex-col" style={{ backgroundColor: "var(--bg)" }}>
        {/* Top Navigation Bar (Single light theme, no duplicate compare buttons) */}
        <header
          className="sticky top-0 z-30 border-b"
          style={{
            backgroundColor: "var(--surface)",
            borderColor: "var(--border)",
          }}
        >
          <div className="mx-auto flex max-w-5xl items-center justify-between gap-2 px-4 py-2.5 sm:px-6">
            <button
              type="button"
              onClick={() => {
                setPrimaryReport(null);
                setSecondaryReport(null);
                setErrorMessage(null);
                setUrlInput("");
                setCompareInput("");
                router.replace("/", { scroll: false });
              }}
              className="inline-flex min-h-11 items-center gap-2.5 rounded-xl px-2 text-left cursor-pointer"
            >
              <span
                className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl"
                style={{
                  backgroundColor: "var(--primary)",
                  color: "#FFFFFF",
                }}
              >
                <Shield className="h-4 w-4" aria-hidden="true" />
              </span>
              <span className="text-base font-extrabold tracking-tight">ShieldPeek</span>
              <span
                className="hidden sm:inline-block rounded-full px-2.5 py-0.5 text-xs font-semibold border"
                style={{
                  backgroundColor: "var(--bg)",
                  color: "var(--muted)",
                  borderColor: "var(--border)",
                }}
              >
                {t.meta.statelessBadge}
              </span>
            </button>

            {/* EN / ID Segmented Language Control */}
            <div
              className="inline-flex items-center gap-1 rounded-xl border-[1.5px] p-0.5"
              style={{
                backgroundColor: "var(--bg)",
                borderColor: "var(--border-strong)",
              }}
              role="group"
              aria-label="Language switcher"
            >
              {(["en", "id"] as const).map((lang) => {
                const active = locale === lang;
                return (
                  <button
                    key={lang}
                    type="button"
                    aria-pressed={active}
                    onClick={() => handleChangeLocale(lang)}
                    className="relative focus-visible:z-10 inline-flex min-h-11 min-w-11 items-center justify-center rounded-lg px-3 text-xs font-bold uppercase transition cursor-pointer"
                    style={{
                      backgroundColor: active ? "var(--primary)" : "transparent",
                      color: active ? "var(--primary-fg)" : "var(--text)",
                    }}
                  >
                    {lang}
                  </button>
                );
              })}
            </div>
          </div>
        </header>

        {/* Full Hero Block (#4F2BD9) when idle; collapses into compact search bar on scan/results */}
        {!isCollapsedHero ? (
          <div>
            <section
              className="pt-10 pb-20 sm:pt-14 sm:pb-24"
              style={{ backgroundColor: "var(--primary)", color: "#FFFFFF" }}
            >
              <div className="mx-auto max-w-5xl px-4 sm:px-6 grid gap-8 md:grid-cols-12 items-center">
                <div className="md:col-span-7 space-y-4">
                  <h1 className="text-3xl font-extrabold tracking-tight sm:text-5xl leading-[1.12]">
                    {t.hero.titleStart}
                  </h1>
                  <p
                    className="max-w-xl text-base sm:text-lg leading-relaxed"
                    style={{ color: "var(--hero-muted)" }}
                  >
                    {t.hero.subtitle}
                  </p>
                </div>
                <div className="hidden sm:flex md:col-span-5 justify-center md:justify-end">
                  <HeroIllustration scanning={false} />
                </div>
              </div>
            </section>

            {/* Overlapping Scan Card */}
            <div className="mx-auto max-w-5xl px-4 sm:px-6 -mt-12 sm:-mt-14 relative z-10">
              {scanCardContent}
            </div>
          </div>
        ) : (
          <div className="mx-auto w-full max-w-5xl px-4 pt-6 sm:px-6">
            {scanCardContent}
          </div>
        )}

        {/* Main Content Area */}
        <main className="mx-auto w-full max-w-5xl flex-1 px-4 py-8 sm:px-6">
          {/* Error Alert */}
          {errorMessage && (
            <motion.div
              initial={prefersReduced ? false : { opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.2 }}
              className="mb-6 surface-panel rounded-2xl p-4 sm:p-5 flex items-start gap-3 border-l-4 shadow-sm"
              style={{ borderLeftColor: "var(--danger)" }}
              role="alert"
            >
              <AlertCircle
                className="h-5 w-5 shrink-0 mt-0.5"
                style={{ color: "var(--danger)" }}
                aria-hidden="true"
              />
              <div className="text-xs sm:text-sm min-w-0">
                <div className="font-bold" style={{ color: "var(--danger)" }}>
                  {t.errors.scanFailed}
                </div>
                <div className="mt-1 break-words" style={{ color: "var(--text)" }}>
                  {errorMessage}
                </div>
              </div>
            </motion.div>
          )}

          {/* Live SSE Scan Progress Panel (shown ONLY while scanning) */}
          {loading && (
            <motion.section
              initial={prefersReduced ? false : { opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.2 }}
              aria-busy="true"
              aria-label={t.stages.title}
              className="surface-panel rounded-2xl p-5 sm:p-7 shadow-sm grid gap-6 md:grid-cols-12 items-center"
            >
              <div className="md:col-span-8 space-y-4">
                <div className="flex items-center gap-2.5">
                  <Loader2
                    className="h-5 w-5 animate-spin shrink-0"
                    style={{ color: "var(--primary)" }}
                    aria-hidden="true"
                  />
                  <h2 className="text-base sm:text-lg font-extrabold">{t.stages.title}</h2>
                </div>

                <ul className="space-y-2.5">
                  {STAGE_ORDER.map((stageId) => {
                    const st = stages[stageId];
                    const statusLabel =
                      st === "done"
                        ? t.stages.done
                        : st === "running"
                          ? t.stages.running
                          : st === "unchecked"
                            ? t.stages.unchecked
                            : t.stages.pending;

                    return (
                      <li
                        key={stageId}
                        className="inset-panel flex items-center justify-between gap-3 rounded-xl px-4 py-2.5 text-xs sm:text-sm"
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          {st === "done" ? (
                            <CheckCircle2
                              className="h-4 w-4 shrink-0"
                              style={{ color: "var(--pass)" }}
                              aria-hidden="true"
                            />
                          ) : st === "running" ? (
                            <Loader2
                              className="h-4 w-4 animate-spin shrink-0"
                              style={{ color: "var(--primary)" }}
                              aria-hidden="true"
                            />
                          ) : st === "unchecked" ? (
                            <HelpCircle
                              className="h-4 w-4 shrink-0"
                              style={{ color: "var(--warning)" }}
                              aria-hidden="true"
                            />
                          ) : (
                            <span
                              className="h-2.5 w-2.5 rounded-full shrink-0 ml-0.5 mr-1"
                              style={{ backgroundColor: "var(--border-strong)" }}
                              aria-hidden="true"
                            />
                          )}
                          <span className="font-semibold">{t.stages[stageId]}</span>
                        </div>
                        <span
                          className="text-xs font-bold shrink-0"
                          style={{
                            color:
                              st === "done"
                                ? "var(--pass)"
                                : st === "running"
                                  ? "var(--primary)"
                                  : st === "unchecked"
                                    ? "var(--warning)"
                                    : "var(--muted)",
                          }}
                        >
                          {statusLabel}
                        </span>
                      </li>
                    );
                  })}
                </ul>
              </div>

              <div className="md:col-span-4 flex justify-center">
                <HeroIllustration scanning={true} />
              </div>
            </motion.section>
          )}

          {/* Active Scan Results */}
          {!loading && primaryReport && (
            <div>
              {secondaryReport ? (
                <CompareView
                  reportA={primaryReport}
                  reportB={secondaryReport}
                  locale={locale}
                  shareUrl={currentShareUrl}
                />
              ) : (
                <ReportView
                  key={primaryReport.finalUrl + primaryReport.scannedAt}
                  report={primaryReport}
                  locale={locale}
                  shareUrl={currentShareUrl}
                />
              )}
            </div>
          )}

          {/* Compact "What we check" Accordion (Landing State) */}
          {!loading && !primaryReport && !errorMessage && (
            <section
              aria-label={t.whatWeCheck.title}
              className="mt-4 space-y-3"
            >
              <div className="px-1">
                <h2 className="text-lg font-extrabold tracking-tight">
                  {t.whatWeCheck.title}
                </h2>
                <p className="text-xs sm:text-sm" style={{ color: "var(--muted)" }}>
                  {t.whatWeCheck.subtitle}
                </p>
              </div>

              <div
                className="surface-panel rounded-2xl overflow-hidden divide-y shadow-sm"
                style={{ borderColor: "var(--border)" }}
              >
                {whatWeCheckItems.map((item, idx) => {
                  const isOpen = openAccordion === idx;
                  return (
                    <div key={item.title} style={{ borderColor: "var(--border)" }}>
                      <button
                        type="button"
                        aria-expanded={isOpen}
                        onClick={() => setOpenAccordion(isOpen ? null : idx)}
                        className="focus-inset flex w-full min-h-14 items-center justify-between gap-3 px-4 sm:px-5 py-3.5 text-left cursor-pointer"
                      >
                        <div className="flex flex-wrap items-center gap-2.5 min-w-0">
                          <CategoryChip category={item.category} label={item.chip} />
                          <span className="text-sm font-bold">{item.title}</span>
                        </div>
                        <ChevronDown
                          className={`h-4 w-4 shrink-0 transition-transform ${
                            isOpen ? "rotate-180" : ""
                          }`}
                          style={{ color: "var(--muted)" }}
                          aria-hidden="true"
                        />
                      </button>

                      <AnimatePresence initial={false}>
                        {isOpen && (
                          <motion.div
                            key="acc-body"
                            initial={prefersReduced ? false : { opacity: 0, height: 0 }}
                            animate={{ opacity: 1, height: "auto" }}
                            exit={prefersReduced ? undefined : { opacity: 0, height: 0 }}
                            transition={{ duration: prefersReduced ? 0 : 0.18 }}
                            className="overflow-hidden"
                          >
                            <p
                              className="px-4 sm:px-5 pb-4 text-xs sm:text-sm leading-relaxed"
                              style={{ color: "var(--muted)" }}
                            >
                              {item.desc}
                            </p>
                          </motion.div>
                        )}
                      </AnimatePresence>
                    </div>
                  );
                })}
              </div>
            </section>
          )}
        </main>

        {/* Footer */}
        <footer
          className="mt-10 border-t py-6 text-xs"
          style={{
            backgroundColor: "var(--surface)",
            borderColor: "var(--border)",
            color: "var(--muted)",
          }}
        >
          <div className="mx-auto max-w-5xl px-4 sm:px-6 flex flex-col sm:flex-row items-center justify-between gap-2">
            <div>{t.footer.builtWith} · {t.footer.privacyNote}</div>
            <nav aria-label="Footer links" className="flex flex-wrap items-center gap-4">
              <Link
                href="/methodology"
                className="inline-flex min-h-11 items-center font-semibold hover:underline"
                style={{ color: "var(--primary)" }}
              >
                {t.footer.methodologyLink}
              </Link>
              <Link
                href="/privacy"
                className="inline-flex min-h-11 items-center font-semibold hover:underline"
                style={{ color: "var(--primary)" }}
              >
                {t.footer.privacyLink}
              </Link>
              <Link
                href="/terms"
                className="inline-flex min-h-11 items-center font-semibold hover:underline"
                style={{ color: "var(--primary)" }}
              >
                {t.footer.termsLink}
              </Link>
            </nav>
          </div>
        </footer>
      </div>
    </MotionConfig>
  );
}
