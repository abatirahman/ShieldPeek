"use client";

import React, {
  useCallback,
  useEffect,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";
import { useRouter, useSearchParams } from "next/navigation";
import {
  AlertCircle,
  ArrowLeftRight,
  Columns2,
  Globe,
  Loader2,
  Moon,
  Search,
  Shield,
  Sun,
} from "lucide-react";
import { CompareView } from "@/components/CompareView";
import { ReportView } from "@/components/ReportView";
import type { ScanReport } from "@/lib/audit/types";
import { translations, type Locale } from "@/lib/i18n/translations";

const QUICK_EXAMPLES = ["github.com", "vercel.com", "cloudflare.com"] as const;

type ThemeMode = "dark" | "light";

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

function readThemeSnapshot(): ThemeMode {
  try {
    const saved = localStorage.getItem("shieldpeek_theme");
    return saved === "light" || saved === "dark" ? saved : "dark";
  } catch {
    return "dark";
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

async function fetchSingleTarget(target: string): Promise<ScanReport> {
  const res = await fetch("/api/scan", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url: target }),
  });

  const payload = (await res.json()) as {
    ok?: boolean;
    report?: ScanReport;
    message?: string;
    error?: string;
  };

  if (!res.ok || !payload.report) {
    throw new Error(payload.message || `Failed to audit ${target} (HTTP ${res.status})`);
  }

  return payload.report;
}

export interface ShieldPeekDashboardProps {
  initialPrimaryReport?: ScanReport | null;
  initialSecondaryReport?: ScanReport | null;
  initialError?: string | null;
  initialUrl?: string;
  initialCompareUrl?: string;
  initialReportTab?: "headers" | "tls_dns" | "fixes" | "raw";
}

export function ShieldPeekDashboard({
  initialPrimaryReport = null,
  initialSecondaryReport = null,
  initialError = null,
  initialUrl,
  initialCompareUrl,
  initialReportTab,
}: ShieldPeekDashboardProps = {}) {
  const router = useRouter();
  const searchParams = useSearchParams();

  const theme = useSyncExternalStore<ThemeMode>(
    subscribePrefs,
    readThemeSnapshot,
    () => "dark"
  );
  const locale = useSyncExternalStore<Locale>(
    subscribePrefs,
    readLocaleSnapshot,
    () => "en"
  );

  const hasInjectedFixture =
    initialPrimaryReport !== null ||
    initialSecondaryReport !== null ||
    initialError !== null;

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

  const [loading, setLoading] = useState<boolean>(
    () => !hasInjectedFixture && Boolean(initialParamUrl)
  );
  const [errorMessage, setErrorMessage] = useState<string | null>(() => initialError);
  const [primaryReport, setPrimaryReport] = useState<ScanReport | null>(
    () => initialPrimaryReport
  );
  const [secondaryReport, setSecondaryReport] = useState<ScanReport | null>(
    () => initialSecondaryReport
  );

  const initialAutoScanDone = useRef(hasInjectedFixture);
  const t = translations[locale];

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  useEffect(() => {
    document.documentElement.setAttribute("lang", locale);
  }, [locale]);

  const handleToggleTheme = () => {
    const next: ThemeMode = theme === "dark" ? "light" : "dark";
    try {
      localStorage.setItem("shieldpeek_theme", next);
    } catch {
      // Ignore storage quota / privacy mode errors
    }
    notifyPrefsChanged();
  };

  const handleChangeLocale = (nextLocale: Locale) => {
    try {
      localStorage.setItem("shieldpeek_locale", nextLocale);
    } catch {
      // Ignore storage quota / privacy mode errors
    }
    notifyPrefsChanged();
  };

  const executeAudit = useCallback(
    async (primaryTarget: string, compareTarget?: string, syncUrl = true) => {
      const cleanA = primaryTarget.trim();
      const cleanB = compareTarget?.trim() ?? "";

      if (!cleanA) return;

      if (syncUrl) {
        const params = new URLSearchParams();
        params.set("url", cleanA);
        if (cleanB) {
          params.set("compare", cleanB);
        }
        router.replace(`/?${params.toString()}`, { scroll: false });
      }

      setLoading(true);
      setErrorMessage(null);

      try {
        if (cleanB) {
          const [repA, repB] = await Promise.all([
            fetchSingleTarget(cleanA),
            fetchSingleTarget(cleanB),
          ]);
          setPrimaryReport(repA);
          setSecondaryReport(repB);
        } else {
          const repA = await fetchSingleTarget(cleanA);
          setPrimaryReport(repA);
          setSecondaryReport(null);
        }
      } catch (err) {
        setErrorMessage(
          err instanceof Error ? err.message : "Unexpected error during security scan."
        );
      } finally {
        setLoading(false);
      }
    },
    [router]
  );

  useEffect(() => {
    if (initialAutoScanDone.current || !initialParamUrl) return;
    initialAutoScanDone.current = true;

    let cancelled = false;
    const runInitial = async () => {
      try {
        if (initialParamCompare) {
          const [repA, repB] = await Promise.all([
            fetchSingleTarget(initialParamUrl),
            fetchSingleTarget(initialParamCompare),
          ]);
          if (!cancelled) {
            setPrimaryReport(repA);
            setSecondaryReport(repB);
          }
        } else {
          const repA = await fetchSingleTarget(initialParamUrl);
          if (!cancelled) {
            setPrimaryReport(repA);
            setSecondaryReport(null);
          }
        }
      } catch (err) {
        if (!cancelled) {
          setErrorMessage(
            err instanceof Error ? err.message : "Unexpected error during security scan."
          );
        }
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    };

    void runInitial();
    return () => {
      cancelled = true;
    };
  }, [initialParamUrl, initialParamCompare]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!urlInput.trim()) return;
    if (compareMode && compareInput.trim()) {
      void executeAudit(urlInput, compareInput, true);
    } else {
      void executeAudit(urlInput, undefined, true);
    }
  };

  const handleQuickExample = (domain: string) => {
    setCompareMode(false);
    setCompareInput("");
    setUrlInput(domain);
    void executeAudit(domain, undefined, true);
  };

  const handleQuickCompareExample = () => {
    setCompareMode(true);
    setUrlInput("github.com");
    setCompareInput("vercel.com");
    void executeAudit("github.com", "vercel.com", true);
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

  return (
    <div className="min-h-screen flex flex-col" style={{ backgroundColor: "var(--bg)" }}>
      {/* Top Navigation Bar (decorative divider uses --border) */}
      <header
        className="sticky top-0 z-30 border-b"
        style={{
          backgroundColor: "var(--surface)",
          borderColor: "var(--border)",
        }}
      >
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-2 px-3 py-2.5 sm:px-6">
          {/* Brand */}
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
            className="inline-flex min-h-11 items-center gap-2.5 rounded-md px-2 text-left cursor-pointer"
          >
            <span
              className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border"
              style={{
                backgroundColor: "var(--bg)",
                borderColor: "var(--border)",
                color: "var(--action)",
              }}
            >
              <Shield className="h-4 w-4" aria-hidden="true" />
            </span>
            <span className="text-base font-semibold tracking-tight">ShieldPeek</span>
            <span
              className="hidden md:inline-block rounded px-2 py-0.5 text-xs font-medium border"
              style={{
                backgroundColor: "var(--bg)",
                color: "var(--muted)",
                borderColor: "var(--border)",
              }}
            >
              {t.meta.statelessBadge}
            </span>
          </button>

          {/* Right Controls: Mode + EN/ID + Dark/Light (>= 44x44px, --border-strong boundaries) */}
          <div className="flex items-center gap-1.5 sm:gap-2">
            <button
              type="button"
              onClick={() => setCompareMode((prev) => !prev)}
              aria-pressed={compareMode}
              className="hidden md:inline-flex min-h-11 items-center gap-1.5 rounded-md px-3.5 text-xs font-medium transition cursor-pointer border"
              style={{
                backgroundColor: compareMode ? "var(--action)" : "var(--bg)",
                color: compareMode ? "var(--action-fg)" : "var(--text)",
                borderColor: compareMode ? "var(--action)" : "var(--border-strong)",
              }}
            >
              <Columns2 className="h-4 w-4" aria-hidden="true" />
              {compareMode ? t.hero.disableCompare : t.hero.enableCompare}
            </button>

            {/* EN / ID Segmented Language Control (gap + no overflow-hidden so 4-sided focus ring is unclipped) */}
            <div
              className="inline-flex items-center gap-1 rounded-md border p-0.5"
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
                    className="relative focus-visible:z-10 inline-flex min-h-11 min-w-11 items-center justify-center rounded-[5px] px-3 text-xs font-semibold uppercase transition cursor-pointer"
                    style={{
                      backgroundColor: active ? "var(--action)" : "transparent",
                      color: active ? "var(--action-fg)" : "var(--text)",
                    }}
                  >
                    {lang}
                  </button>
                );
              })}
            </div>

            {/* Light / Dark Mode Toggle */}
            <button
              type="button"
              onClick={handleToggleTheme}
              aria-label={
                theme === "dark"
                  ? `Switch to ${t.nav.themeLight} theme`
                  : `Switch to ${t.nav.themeDark} theme`
              }
              className="control-field inline-flex min-h-11 min-w-11 items-center justify-center gap-1.5 rounded-md px-3 text-xs font-medium transition cursor-pointer"
            >
              {theme === "dark" ? (
                <>
                  <Sun className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span className="hidden sm:inline">{t.nav.themeLight}</span>
                </>
              ) : (
                <>
                  <Moon className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span className="hidden sm:inline">{t.nav.themeDark}</span>
                </>
              )}
            </button>
          </div>
        </div>
      </header>

      {/* Main Content Container */}
      <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-8 sm:px-6 sm:py-12">
        <section className="mx-auto max-w-3xl">
          <h1
            className="text-2xl font-bold tracking-tight sm:text-4xl leading-tight"
            style={{ color: "var(--text)" }}
          >
            {t.hero.titleStart} {t.hero.titleHighlight}
          </h1>

          <p
            className="mt-2.5 max-w-2xl text-sm sm:text-base leading-relaxed"
            style={{ color: "var(--muted)" }}
          >
            {t.hero.subtitle}
          </p>

          {/* Scan Form Panel */}
          <form
            onSubmit={handleSubmit}
            className="mt-6 surface-panel rounded-lg p-4 sm:p-5"
          >
            <div className="mb-3 flex items-center justify-between gap-2">
              <span
                className="text-xs font-semibold uppercase tracking-wide"
                style={{ color: "var(--muted)" }}
              >
                {compareMode ? t.nav.compareMode : t.nav.singleScan}
              </span>

              <button
                type="button"
                onClick={() => setCompareMode((prev) => !prev)}
                aria-pressed={compareMode}
                className="inline-flex min-h-11 items-center gap-1.5 rounded-md px-3.5 text-xs font-semibold transition cursor-pointer border"
                style={{
                  backgroundColor: compareMode ? "var(--action)" : "var(--bg)",
                  color: compareMode ? "var(--action-fg)" : "var(--text)",
                  borderColor: compareMode ? "var(--action)" : "var(--border-strong)",
                }}
              >
                <ArrowLeftRight className="h-3.5 w-3.5" aria-hidden="true" />
                {compareMode ? t.hero.disableCompare : t.hero.enableCompare}
              </button>
            </div>

            <div className="flex flex-col gap-2.5 sm:flex-row">
              {/* Primary Domain Input (--border-strong boundary) */}
              <div className="relative flex-1 min-w-0">
                <Globe
                  className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2"
                  style={{ color: "var(--muted)" }}
                  aria-hidden="true"
                />
                <input
                  type="text"
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  placeholder={t.hero.primaryPlaceholder}
                  aria-label={t.hero.primaryPlaceholder}
                  required
                  className="control-field w-full min-h-11 rounded-md py-2.5 pl-10 pr-3.5 text-sm font-code transition"
                />
              </div>

              {/* Optional Compare Domain Input (--border-strong boundary) */}
              {compareMode && (
                <div className="relative flex-1 min-w-0">
                  <Columns2
                    className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2"
                    style={{ color: "var(--muted)" }}
                    aria-hidden="true"
                  />
                  <input
                    type="text"
                    value={compareInput}
                    onChange={(e) => setCompareInput(e.target.value)}
                    placeholder={t.hero.comparePlaceholder}
                    aria-label={t.hero.comparePlaceholder}
                    required={compareMode}
                    className="control-field w-full min-h-11 rounded-md py-2.5 pl-10 pr-3.5 text-sm font-code transition"
                  />
                </div>
              )}

              {/* Submit Action */}
              <button
                type="submit"
                disabled={loading}
                className="btn-action inline-flex min-h-11 items-center justify-center gap-2 rounded-md px-5 py-2.5 text-sm font-semibold transition disabled:opacity-60 cursor-pointer shrink-0"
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
              </button>
            </div>

            {/* Quick 1-Click Examples (--border-strong boundaries, >= 44px touch height) */}
            <div className="mt-3.5 flex flex-wrap items-center gap-2 text-xs">
              <span className="font-medium" style={{ color: "var(--muted)" }}>
                {t.hero.quickExamples}
              </span>
              {QUICK_EXAMPLES.map((domain) => (
                <button
                  key={domain}
                  type="button"
                  disabled={loading}
                  onClick={() => handleQuickExample(domain)}
                  className="control-field inline-flex min-h-11 items-center rounded-md px-3.5 font-code text-xs transition cursor-pointer"
                >
                  {domain}
                </button>
              ))}
              <button
                type="button"
                disabled={loading}
                onClick={handleQuickCompareExample}
                className="inline-flex min-h-11 items-center gap-1.5 rounded-md px-3.5 font-code text-xs font-medium transition cursor-pointer border"
                style={{
                  backgroundColor: "var(--bg)",
                  borderColor: "var(--action)",
                  color: "var(--action)",
                }}
              >
                <ArrowLeftRight className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                github.com vs vercel.com
              </button>
            </div>
          </form>
        </section>

        {/* Error Alert */}
        {errorMessage && (
          <div
            className="mx-auto mt-6 max-w-3xl surface-panel rounded-lg p-4 flex items-start gap-3 border-l-4"
            style={{
              borderLeftColor: "var(--danger)",
            }}
            role="alert"
          >
            <AlertCircle
              className="h-5 w-5 shrink-0 mt-0.5"
              style={{ color: "var(--danger)" }}
              aria-hidden="true"
            />
            <div className="text-xs sm:text-sm min-w-0">
              <div className="font-semibold" style={{ color: "var(--danger)" }}>
                {t.errors.scanFailed}
              </div>
              <div className="mt-1 break-words" style={{ color: "var(--text)" }}>
                {errorMessage}
              </div>
            </div>
          </div>
        )}

        {/* Loading State Skeleton */}
        {loading && (
          <div className="mt-8 space-y-4 animate-pulse" aria-busy="true">
            <div className="surface-panel rounded-lg p-6 h-40" />
            <div className="surface-panel rounded-lg p-6 h-72" />
          </div>
        )}

        {/* Active Scan Results */}
        {!loading && primaryReport && (
          <div className="mt-8">
            {secondaryReport ? (
              <CompareView
                reportA={primaryReport}
                reportB={secondaryReport}
                locale={locale}
                shareUrl={currentShareUrl}
                defaultTab={initialReportTab}
              />
            ) : (
              <ReportView
                key={primaryReport.finalUrl + primaryReport.scannedAt}
                report={primaryReport}
                locale={locale}
                shareUrl={currentShareUrl}
                defaultTab={initialReportTab}
              />
            )}
          </div>
        )}

        {/* Clean Audit Scope Overview */}
        {!loading && !primaryReport && !errorMessage && (
          <section
            aria-label="Audit scope"
            className="mx-auto mt-10 max-w-3xl surface-panel rounded-lg divide-y"
            style={{ borderColor: "var(--border)" }}
          >
            {[
              {
                title: t.features.headersTitle,
                desc: t.features.headersDesc,
              },
              {
                title: t.features.tlsTitle,
                desc: t.features.tlsDesc,
              },
              {
                title: t.features.dnsTitle,
                desc: t.features.dnsDesc,
              },
              {
                title: t.features.fixesTitle,
                desc: t.features.fixesDesc,
              },
            ].map((item) => (
              <div
                key={item.title}
                className="p-4 sm:p-5 grid gap-1.5 sm:grid-cols-3 sm:gap-4"
                style={{ borderColor: "var(--border)" }}
              >
                <h2 className="text-sm font-semibold" style={{ color: "var(--text)" }}>
                  {item.title}
                </h2>
                <p
                  className="text-xs sm:text-sm leading-relaxed sm:col-span-2"
                  style={{ color: "var(--muted)" }}
                >
                  {item.desc}
                </p>
              </div>
            ))}
          </section>
        )}
      </main>

      {/* Footer */}
      <footer
        className="mt-12 border-t py-6 text-xs"
        style={{
          backgroundColor: "var(--surface)",
          borderColor: "var(--border)",
          color: "var(--muted)",
        }}
      >
        <div className="mx-auto max-w-6xl px-4 sm:px-6 flex flex-col sm:flex-row items-center justify-between gap-2">
          <div>{t.footer.builtWith}</div>
          <div>{t.footer.privacyNote}</div>
        </div>
      </footer>
    </div>
  );
}
