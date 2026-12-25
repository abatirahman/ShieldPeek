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
  Lock,
  Moon,
  Search,
  Shield,
  ShieldCheck,
  Sparkles,
  Sun,
  Wrench,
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

export function ShieldPeekDashboard() {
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

  const initialParamUrl = searchParams.get("url")?.trim() ?? "";
  const initialParamCompare = searchParams.get("compare")?.trim() ?? "";

  const [urlInput, setUrlInput] = useState<string>(() => initialParamUrl);
  const [compareMode, setCompareMode] = useState<boolean>(() =>
    Boolean(initialParamCompare)
  );
  const [compareInput, setCompareInput] = useState<string>(() => initialParamCompare);

  const [loading, setLoading] = useState<boolean>(() => Boolean(initialParamUrl));
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [primaryReport, setPrimaryReport] = useState<ScanReport | null>(null);
  const [secondaryReport, setSecondaryReport] = useState<ScanReport | null>(null);

  const initialAutoScanDone = useRef(false);
  const t = translations[locale];

  // Synchronize external DOM attributes with active theme and locale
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

  // Auto-run scan when opening a shared URL (/?url=example.com or /?url=a.com&compare=b.com)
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
    <div className="min-h-screen flex flex-col">
      {/* Top Navigation Bar */}
      <header
        className="sticky top-0 z-30 backdrop-blur-md border-b"
        style={{
          backgroundColor:
            theme === "dark" ? "rgba(9, 13, 22, 0.82)" : "rgba(248, 250, 252, 0.85)",
          borderColor: "var(--border-subtle)",
        }}
      >
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-3 px-4 py-3 sm:px-6">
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
            className="flex items-center gap-2.5 text-left cursor-pointer"
          >
            <div
              className="flex h-9 w-9 items-center justify-center rounded-xl"
              style={{
                backgroundColor: "var(--accent-blue-soft)",
                border: "1px solid rgba(59, 130, 246, 0.35)",
                color: "var(--accent-blue)",
              }}
            >
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-base font-bold tracking-tight">ShieldPeek</span>
                <span
                  className="hidden sm:inline-block rounded-full px-2 py-0.5 text-[10px] font-mono font-semibold"
                  style={{
                    backgroundColor: "var(--bg-elevated)",
                    color: "var(--text-secondary)",
                    border: "1px solid var(--border-subtle)",
                  }}
                >
                  {t.meta.statelessBadge}
                </span>
              </div>
            </div>
          </button>

          {/* Right Controls: Mode + EN/ID + Dark/Light */}
          <div className="flex items-center gap-2">
            {/* Compare Mode Quick Switch */}
            <button
              type="button"
              onClick={() => setCompareMode((prev) => !prev)}
              className="hidden md:inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition cursor-pointer"
              style={{
                backgroundColor: compareMode
                  ? "var(--accent-blue-soft)"
                  : "var(--bg-surface)",
                color: compareMode ? "var(--accent-blue)" : "var(--text-secondary)",
                border: "1px solid var(--border-subtle)",
              }}
            >
              <Columns2 className="h-3.5 w-3.5" />
              {compareMode ? t.hero.disableCompare : t.hero.enableCompare}
            </button>

            {/* EN / ID Language Switcher */}
            <div
              className="inline-flex items-center rounded-lg p-0.5 text-xs font-semibold"
              style={{
                backgroundColor: "var(--bg-surface)",
                border: "1px solid var(--border-subtle)",
              }}
              role="group"
              aria-label="Language switcher"
            >
              {(["en", "id"] as const).map((lang) => (
                <button
                  key={lang}
                  type="button"
                  onClick={() => handleChangeLocale(lang)}
                  className="rounded-md px-2.5 py-1 uppercase transition cursor-pointer"
                  style={{
                    backgroundColor:
                      locale === lang ? "var(--accent-blue)" : "transparent",
                    color: locale === lang ? "#ffffff" : "var(--text-secondary)",
                  }}
                >
                  {lang}
                </button>
              ))}
            </div>

            {/* Light / Dark Mode Toggle */}
            <button
              type="button"
              onClick={handleToggleTheme}
              aria-label="Toggle color theme"
              className="inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium transition cursor-pointer"
              style={{
                backgroundColor: "var(--bg-surface)",
                border: "1px solid var(--border-subtle)",
                color: "var(--text-primary)",
              }}
            >
              {theme === "dark" ? (
                <>
                  <Sun className="h-3.5 w-3.5 text-amber-400" />
                  <span className="hidden sm:inline">{t.nav.themeLight}</span>
                </>
              ) : (
                <>
                  <Moon className="h-3.5 w-3.5 text-slate-700" />
                  <span className="hidden sm:inline">{t.nav.themeDark}</span>
                </>
              )}
            </button>
          </div>
        </div>
      </header>

      {/* Main Content Container */}
      <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-8 sm:px-6 sm:py-12">
        {/* Hero Section & Scan Bar */}
        <section className="mx-auto max-w-3xl text-center">
          <div
            className="inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-medium"
            style={{
              backgroundColor: "var(--accent-blue-soft)",
              color: "var(--accent-blue)",
              border: "1px solid rgba(59, 130, 246, 0.25)",
            }}
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            {t.hero.eyebrow}
          </div>

          <h1 className="mt-4 text-3xl font-extrabold tracking-tight sm:text-5xl leading-tight">
            {t.hero.titleStart}{" "}
            <span style={{ color: "var(--accent-blue)" }}>{t.hero.titleHighlight}</span>
          </h1>

          <p
            className="mx-auto mt-3 max-w-2xl text-sm sm:text-base leading-relaxed"
            style={{ color: "var(--text-secondary)" }}
          >
            {t.hero.subtitle}
          </p>

          {/* Scan Form Card */}
          <form
            onSubmit={handleSubmit}
            className="mt-7 surface-card rounded-2xl p-3 sm:p-4 shadow-lg text-left"
          >
            <div className="mb-2.5 flex items-center justify-between px-1">
              <span
                className="text-xs font-medium"
                style={{ color: "var(--text-secondary)" }}
              >
                {compareMode ? t.nav.compareMode : t.nav.singleScan}
              </span>

              <button
                type="button"
                onClick={() => setCompareMode((prev) => !prev)}
                className="inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-semibold transition cursor-pointer"
                style={{
                  backgroundColor: compareMode
                    ? "var(--accent-blue-soft)"
                    : "var(--bg-elevated)",
                  color: compareMode ? "var(--accent-blue)" : "var(--text-secondary)",
                }}
              >
                <ArrowLeftRight className="h-3.5 w-3.5" />
                {compareMode ? t.hero.disableCompare : t.hero.enableCompare}
              </button>
            </div>

            <div className="flex flex-col gap-2.5 sm:flex-row">
              {/* Primary Domain Input */}
              <div className="relative flex-1">
                <Globe
                  className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2"
                  style={{ color: "var(--text-muted)" }}
                />
                <input
                  type="text"
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  placeholder={t.hero.primaryPlaceholder}
                  aria-label={t.hero.primaryPlaceholder}
                  required
                  className="w-full rounded-xl py-3 pl-10 pr-3.5 text-sm font-mono outline-none transition"
                  style={{
                    backgroundColor: "var(--bg-elevated)",
                    border: "1px solid var(--border-strong)",
                    color: "var(--text-primary)",
                  }}
                />
              </div>

              {/* Optional Compare Domain Input */}
              {compareMode && (
                <div className="relative flex-1">
                  <Columns2
                    className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2"
                    style={{ color: "var(--text-muted)" }}
                  />
                  <input
                    type="text"
                    value={compareInput}
                    onChange={(e) => setCompareInput(e.target.value)}
                    placeholder={t.hero.comparePlaceholder}
                    aria-label={t.hero.comparePlaceholder}
                    required={compareMode}
                    className="w-full rounded-xl py-3 pl-10 pr-3.5 text-sm font-mono outline-none transition"
                    style={{
                      backgroundColor: "var(--bg-elevated)",
                      border: "1px solid var(--border-strong)",
                      color: "var(--text-primary)",
                    }}
                  />
                </div>
              )}

              {/* Submit Action */}
              <button
                type="submit"
                disabled={loading}
                className="inline-flex items-center justify-center gap-2 rounded-xl px-6 py-3 text-sm font-semibold text-white transition disabled:opacity-60 cursor-pointer shrink-0"
                style={{ backgroundColor: "var(--accent-blue)" }}
              >
                {loading ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" />
                    {t.hero.scanningButton}
                  </>
                ) : (
                  <>
                    <Search className="h-4 w-4" />
                    {compareMode ? t.hero.compareButton : t.hero.scanButton}
                  </>
                )}
              </button>
            </div>

            {/* Quick 1-Click Examples */}
            <div className="mt-3 flex flex-wrap items-center gap-2 px-1 text-xs">
              <span style={{ color: "var(--text-muted)" }}>{t.hero.quickExamples}</span>
              {QUICK_EXAMPLES.map((domain) => (
                <button
                  key={domain}
                  type="button"
                  disabled={loading}
                  onClick={() => handleQuickExample(domain)}
                  className="rounded-lg px-2.5 py-1 font-mono text-xs transition hover:opacity-90 cursor-pointer"
                  style={{
                    backgroundColor: "var(--bg-elevated)",
                    border: "1px solid var(--border-subtle)",
                    color: "var(--text-secondary)",
                  }}
                >
                  {domain}
                </button>
              ))}
              <button
                type="button"
                disabled={loading}
                onClick={handleQuickCompareExample}
                className="inline-flex items-center gap-1 rounded-lg px-2.5 py-1 font-mono text-xs transition hover:opacity-90 cursor-pointer"
                style={{
                  backgroundColor: "var(--accent-blue-soft)",
                  color: "var(--accent-blue)",
                }}
              >
                <ArrowLeftRight className="h-3 w-3" />
                github.com vs vercel.com
              </button>
            </div>
          </form>
        </section>

        {/* Error Alert */}
        {errorMessage && (
          <div
            className="mx-auto mt-8 max-w-3xl rounded-2xl p-4 flex items-start gap-3"
            style={{
              backgroundColor: "var(--accent-rose-soft)",
              border: "1px solid rgba(239, 68, 68, 0.35)",
              color: "var(--accent-rose)",
            }}
            role="alert"
          >
            <AlertCircle className="h-5 w-5 shrink-0 mt-0.5" />
            <div className="text-xs sm:text-sm">
              <div className="font-semibold">{t.errors.scanFailed}</div>
              <div className="mt-0.5 opacity-90">{errorMessage}</div>
            </div>
          </div>
        )}

        {/* Loading State Skeleton */}
        {loading && (
          <div className="mt-10 space-y-4 animate-pulse">
            <div className="surface-card rounded-2xl p-6 h-44" />
            <div className="surface-card rounded-2xl p-6 h-72" />
          </div>
        )}

        {/* Active Scan Results (Single or Side-by-Side Compare) */}
        {!loading && primaryReport && (
          <div className="mt-10">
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

        {/* Initial Feature Grid when no scan has been run yet */}
        {!loading && !primaryReport && !errorMessage && (
          <section className="mt-12 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {[
              {
                icon: ShieldCheck,
                title: t.features.headersTitle,
                desc: t.features.headersDesc,
                accent: "var(--accent-blue)",
              },
              {
                icon: Lock,
                title: t.features.tlsTitle,
                desc: t.features.tlsDesc,
                accent: "var(--accent-emerald)",
              },
              {
                icon: Globe,
                title: t.features.dnsTitle,
                desc: t.features.dnsDesc,
                accent: "var(--accent-blue)",
              },
              {
                icon: Wrench,
                title: t.features.fixesTitle,
                desc: t.features.fixesDesc,
                accent: "var(--accent-emerald)",
              },
            ].map((feat) => {
              const Icon = feat.icon;
              return (
                <div key={feat.title} className="surface-card rounded-2xl p-5 space-y-2.5">
                  <div
                    className="flex h-9 w-9 items-center justify-center rounded-xl"
                    style={{
                      backgroundColor: "var(--bg-elevated)",
                      color: feat.accent,
                      border: "1px solid var(--border-subtle)",
                    }}
                  >
                    <Icon className="h-4 w-4" />
                  </div>
                  <h2 className="text-sm font-bold">{feat.title}</h2>
                  <p
                    className="text-xs leading-relaxed"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    {feat.desc}
                  </p>
                </div>
              );
            })}
          </section>
        )}
      </main>

      {/* Footer */}
      <footer
        className="mt-12 border-t py-6 text-center text-xs"
        style={{
          borderColor: "var(--border-subtle)",
          color: "var(--text-muted)",
        }}
      >
        <div className="mx-auto max-w-6xl px-4 flex flex-col sm:flex-row items-center justify-between gap-2">
          <div className="inline-flex items-center gap-1.5">
            <Sparkles className="h-3.5 w-3.5 text-blue-400" />
            <span>{t.footer.builtWith}</span>
          </div>
          <div>{t.footer.privacyNote}</div>
        </div>
      </footer>
    </div>
  );
}
