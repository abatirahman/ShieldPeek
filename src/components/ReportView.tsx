"use client";

import React, { useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowUpDown,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Code2,
  Cookie,
  Copy,
  Download,
  ExternalLink,
  FileJson,
  FileText,
  Globe,
  HelpCircle,
  Lock,
  Search,
  Server,
  Share2,
  ShieldAlert,
  ShieldCheck,
  Wrench,
  XCircle,
} from "lucide-react";
import { FIX_STACK_ORDER } from "@/lib/audit/fixes";
import { generateJsonReport, generateMarkdownReport } from "@/lib/audit/export";
import type {
  AuditStatus,
  DnsRecordCheck,
  FindingSeverity,
  FixStackId,
  LetterGrade,
  ScanCompleteness,
  ScanReport,
} from "@/lib/audit/types";
import { translations, type Locale } from "@/lib/i18n/translations";

interface ReportViewProps {
  report: ScanReport;
  locale: Locale;
  shareUrl?: string;
}

type ReportTab = "headers" | "tls_dns" | "fixes" | "raw";

export function getGradePalette(
  grade: LetterGrade | null,
  completeness: ScanCompleteness = "complete"
): {
  bg: string;
  border: string;
  text: string;
  ring: string;
} {
  if (completeness !== "complete" || grade === null) {
    return {
      bg: "var(--accent-amber-soft)",
      border: "rgba(245, 158, 11, 0.38)",
      text: "var(--accent-amber)",
      ring: "#f59e0b",
    };
  }
  if (grade === "A+" || grade === "A") {
    return {
      bg: "var(--accent-emerald-soft)",
      border: "rgba(16, 185, 129, 0.38)",
      text: "var(--accent-emerald)",
      ring: "#10b981",
    };
  }
  if (grade === "B") {
    return {
      bg: "var(--accent-blue-soft)",
      border: "rgba(59, 130, 246, 0.38)",
      text: "var(--accent-blue)",
      ring: "#3b82f6",
    };
  }
  if (grade === "C") {
    return {
      bg: "var(--accent-amber-soft)",
      border: "rgba(245, 158, 11, 0.38)",
      text: "var(--accent-amber)",
      ring: "#f59e0b",
    };
  }
  return {
    bg: "var(--accent-rose-soft)",
    border: "rgba(239, 68, 68, 0.38)",
    text: "var(--accent-rose)",
    ring: "#ef4444",
  };
}

function StatusBadge({ status, locale }: { status: AuditStatus; locale: Locale }) {
  const t = translations[locale];
  if (status === "pass") {
    return (
      <span
        className="inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-semibold tracking-wide"
        style={{
          backgroundColor: "var(--accent-emerald-soft)",
          color: "var(--accent-emerald)",
          border: "1px solid rgba(16, 185, 129, 0.28)",
        }}
      >
        <CheckCircle2 className="h-3.5 w-3.5" />
        {t.status.pass}
      </span>
    );
  }
  if (status === "warn") {
    return (
      <span
        className="inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-semibold tracking-wide"
        style={{
          backgroundColor: "var(--accent-amber-soft)",
          color: "var(--accent-amber)",
          border: "1px solid rgba(245, 158, 11, 0.28)",
        }}
      >
        <AlertTriangle className="h-3.5 w-3.5" />
        {t.status.warn}
      </span>
    );
  }
  if (status === "unchecked") {
    return (
      <span
        className="inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-semibold tracking-wide"
        style={{
          backgroundColor: "var(--bg-elevated)",
          color: "var(--text-secondary)",
          border: "1px solid var(--border-strong)",
        }}
      >
        <HelpCircle className="h-3.5 w-3.5" />
        {t.status.unchecked}
      </span>
    );
  }
  return (
    <span
      className="inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-semibold tracking-wide"
      style={{
        backgroundColor: "var(--accent-rose-soft)",
        color: "var(--accent-rose)",
        border: "1px solid rgba(239, 68, 68, 0.28)",
      }}
    >
      <XCircle className="h-3.5 w-3.5" />
      {t.status.fail}
    </span>
  );
}

function SeverityPill({ severity, locale }: { severity: FindingSeverity; locale: Locale }) {
  const t = translations[locale];
  const label = t.severity[severity];
  const styles =
    severity === "high"
      ? { bg: "var(--accent-rose-soft)", color: "var(--accent-rose)" }
      : severity === "medium"
        ? { bg: "var(--accent-amber-soft)", color: "var(--accent-amber)" }
        : severity === "low"
          ? { bg: "var(--accent-blue-soft)", color: "var(--accent-blue)" }
          : { bg: "var(--bg-elevated)", color: "var(--text-secondary)" };

  return (
    <span
      className="inline-flex items-center rounded px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide"
      style={{
        backgroundColor: styles.bg,
        color: styles.color,
      }}
    >
      {t.severity.label}: {label}
    </span>
  );
}

function DnsStatusBadge({
  status,
  locale,
}: {
  status: DnsRecordCheck["status"];
  locale: Locale;
}) {
  const t = translations[locale];
  if (status === "present") {
    return (
      <span
        className="inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-xs font-semibold"
        style={{
          backgroundColor: "var(--accent-emerald-soft)",
          color: "var(--accent-emerald)",
        }}
      >
        <CheckCircle2 className="h-3.5 w-3.5" />
        {t.status.present}
      </span>
    );
  }
  if (status === "unchecked") {
    return (
      <span
        className="inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-xs font-semibold"
        style={{
          backgroundColor: "var(--bg-canvas)",
          color: "var(--text-secondary)",
          border: "1px solid var(--border-strong)",
        }}
      >
        <HelpCircle className="h-3.5 w-3.5" />
        {t.status.unchecked}
      </span>
    );
  }
  return (
    <span
      className="inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-xs font-semibold"
      style={{
        backgroundColor: "var(--accent-amber-soft)",
        color: "var(--accent-amber)",
      }}
    >
      <AlertTriangle className="h-3.5 w-3.5" />
      {t.status.missing}
    </span>
  );
}

function triggerFileDownload(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}

export function ReportView({ report, locale, shareUrl }: ReportViewProps) {
  const t = translations[locale];
  const [activeTab, setActiveTab] = useState<ReportTab>("headers");
  const [expandedHeaders, setExpandedHeaders] = useState<Record<string, boolean>>(() => {
    const initial: Record<string, boolean> = {};
    const firstIssue = report.headers.find(
      (h) => h.status === "fail" || h.status === "warn"
    );
    if (firstIssue) {
      initial[firstIssue.key] = true;
    }
    return initial;
  });
  const [selectedStack, setSelectedStack] = useState<FixStackId>("nginx");
  const [copiedShare, setCopiedShare] = useState(false);
  const [copiedFix, setCopiedFix] = useState(false);
  const [copiedRaw, setCopiedRaw] = useState(false);
  const [copiedHeaderKey, setCopiedHeaderKey] = useState<string | null>(null);
  const [rawSearch, setRawSearch] = useState("");
  const [rawSortAsc, setRawSortAsc] = useState(true);

  const palette = getGradePalette(report.grade, report.completeness);
  const passedCount = report.headers.filter((h) => h.status === "pass").length;
  const activeLeaks = report.leaks.filter((l) => l.status !== "pass");
  const localizedUnchecked =
    locale === "id" ? report.uncheckedItemsId : report.uncheckedItems;

  const formattedScanTime = useMemo(() => {
    const ts = Date.parse(report.scannedAt);
    if (!Number.isFinite(ts)) return report.scannedAt;
    return new Date(ts).toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
  }, [report.scannedAt]);

  const toggleHeaderRow = (key: string) => {
    setExpandedHeaders((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const handleCopyShareLink = async () => {
    const link =
      shareUrl ||
      (typeof window !== "undefined"
        ? `${window.location.origin}/?url=${encodeURIComponent(report.hostname)}`
        : "");
    if (!link) return;
    await navigator.clipboard.writeText(link);
    setCopiedShare(true);
    setTimeout(() => setCopiedShare(false), 2000);
  };

  const handleExportMd = () => {
    const md = generateMarkdownReport(report);
    const safeHost = report.hostname.replace(/[^a-z0-9.-]/gi, "_");
    triggerFileDownload(`shieldpeek-${safeHost}.md`, md, "text/markdown;charset=utf-8");
  };

  const handleExportJson = () => {
    const json = generateJsonReport(report);
    const safeHost = report.hostname.replace(/[^a-z0-9.-]/gi, "_");
    triggerFileDownload(`shieldpeek-${safeHost}.json`, json, "application/json;charset=utf-8");
  };

  const handleCopyFix = async () => {
    const snippet = report.fixes[selectedStack];
    if (!snippet) return;
    await navigator.clipboard.writeText(snippet.code);
    setCopiedFix(true);
    setTimeout(() => setCopiedFix(false), 2000);
  };

  const filteredRawHeaders = useMemo(() => {
    const q = rawSearch.trim().toLowerCase();
    const list = report.rawHeaders.filter(
      (entry) =>
        !q ||
        entry.name.toLowerCase().includes(q) ||
        entry.value.toLowerCase().includes(q)
    );
    return [...list].sort((a, b) =>
      rawSortAsc ? a.name.localeCompare(b.name) : b.name.localeCompare(a.name)
    );
  }, [report.rawHeaders, rawSearch, rawSortAsc]);

  const handleCopyAllRaw = async () => {
    const formatted = filteredRawHeaders.map((h) => `${h.name}: ${h.value}`).join("\n");
    await navigator.clipboard.writeText(formatted);
    setCopiedRaw(true);
    setTimeout(() => setCopiedRaw(false), 2000);
  };

  const certLifespanPercent = useMemo(() => {
    if (!report.tls.validFrom || !report.tls.validTo) return 0;
    const start = Date.parse(report.tls.validFrom);
    const end = Date.parse(report.tls.validTo);
    const refNow = Date.parse(report.scannedAt);
    if (
      !Number.isFinite(start) ||
      !Number.isFinite(end) ||
      !Number.isFinite(refNow) ||
      end <= start
    ) {
      return 0;
    }
    const remainingRatio = ((end - refNow) / (end - start)) * 100;
    return Math.max(0, Math.min(100, Math.round(remainingRatio)));
  }, [report.tls.validFrom, report.tls.validTo, report.scannedAt]);

  return (
    <div className="space-y-6">
      {/* Executive Summary Card */}
      <section className="surface-card rounded-2xl p-5 sm:p-6 shadow-sm">
        <div className="flex flex-col gap-6 lg:flex-row lg:items-center lg:justify-between">
          {/* Left: Grade / Completeness + Score + Target Info */}
          <div className="flex flex-col gap-4 sm:flex-row sm:items-center">
            <div
              className="flex min-h-24 min-w-28 px-3 shrink-0 flex-col items-center justify-center rounded-2xl font-bold text-center"
              style={{
                backgroundColor: palette.bg,
                border: `1.5px solid ${palette.border}`,
                color: palette.text,
              }}
            >
              {report.completeness === "unscored" ? (
                <span className="text-sm uppercase tracking-wider">
                  {t.summary.unscoredBadge}
                </span>
              ) : report.completeness === "incomplete" ? (
                <>
                  <span className="text-sm uppercase tracking-wider">
                    {t.summary.incompleteBadge}
                  </span>
                  <span className="mt-1.5 text-xs font-mono opacity-90">
                    {report.score}
                    {t.summary.outOf100}
                    {report.scoreIsProvisional ? ` · ${t.summary.provisionalBadge}` : ""}
                  </span>
                </>
              ) : (
                <>
                  <span className="text-4xl tracking-tight leading-none">
                    {report.grade}
                  </span>
                  <span className="mt-1.5 text-xs font-mono opacity-90">
                    {report.score}
                    {t.summary.outOf100}
                  </span>
                </>
              )}
            </div>

            <div className="min-w-0 space-y-1.5">
              <div className="flex flex-wrap items-center gap-2">
                <span
                  className="text-xs font-semibold uppercase tracking-wider"
                  style={{ color: "var(--text-muted)" }}
                >
                  {t.summary.executiveSummary}
                </span>
                <span
                  className="rounded-full px-2 py-0.5 text-xs font-mono"
                  style={{
                    backgroundColor: "var(--bg-elevated)",
                    color: "var(--text-secondary)",
                    border: "1px solid var(--border-subtle)",
                  }}
                >
                  {report.statusCode !== null
                    ? `HTTP ${report.statusCode}`
                    : t.summary.noHttpStatus}
                </span>
                {report.completeness !== "unscored" && (
                  <span
                    className="rounded-full px-2 py-0.5 text-xs font-medium"
                    style={{
                      backgroundColor:
                        report.missingOrWeakCount === 0
                          ? "var(--accent-emerald-soft)"
                          : "var(--accent-amber-soft)",
                      color:
                        report.missingOrWeakCount === 0
                          ? "var(--accent-emerald)"
                          : "var(--accent-amber)",
                    }}
                  >
                    {passedCount}/8 {t.summary.passedHeaders}
                  </span>
                )}
              </div>

              <h2 className="truncate text-xl sm:text-2xl font-bold tracking-tight">
                {report.hostname}
              </h2>

              <div
                className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs font-mono"
                style={{ color: "var(--text-secondary)" }}
              >
                <a
                  href={report.finalUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 hover:underline break-all"
                >
                  {report.finalUrl}
                  <ExternalLink className="h-3 w-3 shrink-0" />
                </a>
                <span>·</span>
                <span>
                  {report.redirects.length > 0
                    ? `${report.redirects.length} ${t.summary.redirectsFollowed}`
                    : t.summary.directConnection}
                </span>
                <span>·</span>
                <span>
                  {t.summary.scannedAtLabel}: {formattedScanTime}
                </span>
              </div>
            </div>
          </div>

          {/* Right: Share & Export Actions */}
          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={handleCopyShareLink}
              className="inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium transition cursor-pointer"
              style={{
                backgroundColor: "var(--bg-elevated)",
                border: "1px solid var(--border-strong)",
                color: "var(--text-primary)",
              }}
            >
              {copiedShare ? (
                <>
                  <Check className="h-3.5 w-3.5 text-emerald-500" />
                  {t.summary.copiedLink}
                </>
              ) : (
                <>
                  <Share2 className="h-3.5 w-3.5" />
                  {t.summary.copyShareLink}
                </>
              )}
            </button>

            <button
              type="button"
              onClick={handleExportMd}
              className="inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium transition cursor-pointer"
              style={{
                backgroundColor: "var(--bg-elevated)",
                border: "1px solid var(--border-subtle)",
                color: "var(--text-primary)",
              }}
            >
              <FileText className="h-3.5 w-3.5 text-blue-400" />
              {t.summary.exportMd}
            </button>

            <button
              type="button"
              onClick={handleExportJson}
              className="inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium transition cursor-pointer"
              style={{
                backgroundColor: "var(--bg-elevated)",
                border: "1px solid var(--border-subtle)",
                color: "var(--text-primary)",
              }}
            >
              <FileJson className="h-3.5 w-3.5 text-emerald-400" />
              {t.summary.exportJson}
            </button>
          </div>
        </div>

        {/* Incomplete / Unscored Notice Banner */}
        {report.completeness !== "complete" && localizedUnchecked.length > 0 && (
          <div
            className="mt-5 rounded-xl p-4 text-xs space-y-1.5"
            style={{
              backgroundColor: "var(--accent-amber-soft)",
              border: "1px solid rgba(245, 158, 11, 0.35)",
              color: "var(--accent-amber)",
            }}
            role="status"
          >
            <div className="font-semibold flex items-center gap-1.5">
              <AlertTriangle className="h-4 w-4 shrink-0" />
              <span>
                {report.completeness === "unscored"
                  ? t.summary.unscoredNoticeTitle
                  : t.summary.incompleteNoticeTitle}
              </span>
            </div>
            <ul className="list-disc pl-5 space-y-0.5">
              {localizedUnchecked.map((msg, idx) => (
                <li key={idx}>{msg}</li>
              ))}
            </ul>
          </div>
        )}

        {/* 4 Telemetry Sub-Cards */}
        <div className="mt-6 grid grid-cols-2 gap-3 lg:grid-cols-4">
          <div className="elevated-card rounded-xl p-3.5">
            <div
              className="flex items-center gap-1.5 text-xs font-medium"
              style={{ color: "var(--text-secondary)" }}
            >
              <ShieldCheck className="h-3.5 w-3.5 text-blue-400" />
              {t.summary.securityScore}
            </div>
            <div className="mt-1.5 flex flex-wrap items-baseline gap-2">
              {report.score !== null ? (
                <>
                  <span className="text-lg font-bold font-mono">{report.score}/100</span>
                  {report.scoreIsProvisional && (
                    <span
                      className="rounded px-1.5 py-0.5 text-[11px] font-semibold"
                      style={{
                        backgroundColor: "var(--accent-amber-soft)",
                        color: "var(--accent-amber)",
                      }}
                    >
                      {t.summary.provisionalBadge} (≤ -10)
                    </span>
                  )}
                  <span className="text-xs" style={{ color: "var(--text-muted)" }}>
                    ({report.breakdown.headerPoints}h
                    {report.breakdown.leakDeduction > 0
                      ? ` -${report.breakdown.leakDeduction}l`
                      : ""}
                    {report.breakdown.cookieDeduction > 0
                      ? ` -${report.breakdown.cookieDeduction}c`
                      : ""}
                    {report.breakdown.tlsBonusOrPenalty < 0
                      ? ` ${report.breakdown.tlsBonusOrPenalty}t`
                      : ""}
                    )
                  </span>
                </>
              ) : (
                <span className="text-base font-bold font-mono">
                  {t.summary.unscoredBadge}
                </span>
              )}
            </div>
          </div>

          <div className="elevated-card rounded-xl p-3.5">
            <div
              className="flex items-center gap-1.5 text-xs font-medium"
              style={{ color: "var(--text-secondary)" }}
            >
              <Clock className="h-3.5 w-3.5 text-blue-400" />
              {t.summary.responseTime}
            </div>
            <div className="mt-1.5 text-lg font-bold font-mono">{report.responseTimeMs} ms</div>
          </div>

          <div className="elevated-card rounded-xl p-3.5">
            <div
              className="flex items-center gap-1.5 text-xs font-medium"
              style={{ color: "var(--text-secondary)" }}
            >
              <Lock className="h-3.5 w-3.5 text-emerald-400" />
              {t.summary.tlsProtocol}
            </div>
            <div className="mt-1.5 truncate text-base font-bold font-mono">
              {report.tls.available && report.tls.protocol
                ? report.tls.protocol
                : report.tls.status === "unchecked"
                  ? t.status.unchecked
                  : t.summary.notApplicable}
            </div>
          </div>

          <div className="elevated-card rounded-xl p-3.5">
            <div
              className="flex items-center gap-1.5 text-xs font-medium"
              style={{ color: "var(--text-secondary)" }}
            >
              <Globe className="h-3.5 w-3.5 text-emerald-400" />
              {t.summary.certExpiry}
            </div>
            <div className="mt-1.5 text-base font-bold font-mono">
              {report.tls.available && report.tls.daysRemaining !== null ? (
                report.tls.isExpired ? (
                  <span style={{ color: "var(--accent-rose)" }}>{t.summary.expired}</span>
                ) : (
                  <span
                    style={{
                      color: report.tls.isExpiringSoon
                        ? "var(--accent-amber)"
                        : "var(--text-primary)",
                    }}
                  >
                    {report.tls.daysRemaining} {t.summary.daysLeft}
                  </span>
                )
              ) : report.tls.status === "unchecked" ? (
                t.status.unchecked
              ) : (
                t.summary.notApplicable
              )}
            </div>
          </div>
        </div>
      </section>

      {/* Navigation Tabs */}
      <div
        className="flex overflow-x-auto rounded-xl p-1 gap-1 surface-card"
        role="tablist"
        aria-label="Security audit sections"
      >
        {(
          [
            {
              id: "headers" as const,
              label: t.tabs.headersCookies,
              icon: ShieldCheck,
              badge: report.completeness === "unscored" ? "—" : `${passedCount}/8`,
            },
            {
              id: "tls_dns" as const,
              label: t.tabs.tlsDns,
              icon: Lock,
              badge: report.tls.protocol ?? "DNS",
            },
            {
              id: "fixes" as const,
              label: t.tabs.smartFixes,
              icon: Wrench,
              badge: String(report.missingOrWeakCount),
            },
            {
              id: "raw" as const,
              label: t.tabs.rawHeaders,
              icon: Code2,
              badge: String(report.rawHeaders.length),
            },
          ] as const
        ).map((tab) => {
          const Icon = tab.icon;
          const isActive = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={isActive}
              onClick={() => setActiveTab(tab.id)}
              className="flex flex-1 min-w-fit items-center justify-center gap-2 rounded-lg px-4 py-2.5 text-xs sm:text-sm font-medium transition cursor-pointer"
              style={{
                backgroundColor: isActive ? "var(--accent-blue)" : "transparent",
                color: isActive ? "#ffffff" : "var(--text-secondary)",
              }}
            >
              <Icon className="h-4 w-4 shrink-0" />
              <span className="whitespace-nowrap">{tab.label}</span>
              <span
                className="rounded-full px-2 py-0.5 text-[11px] font-mono"
                style={{
                  backgroundColor: isActive
                    ? "rgba(255, 255, 255, 0.2)"
                    : "var(--bg-elevated)",
                  color: isActive ? "#ffffff" : "var(--text-secondary)",
                }}
              >
                {tab.badge}
              </span>
            </button>
          );
        })}
      </div>

      {/* TAB 1: Security Headers & Cookies */}
      {activeTab === "headers" && (
        <div className="space-y-6">
          <section className="surface-card rounded-2xl overflow-hidden">
            <div className="p-5 border-b" style={{ borderColor: "var(--border-subtle)" }}>
              <h3 className="text-base font-semibold">{t.headersSection.coreHeadersTitle}</h3>
              <p className="mt-1 text-xs" style={{ color: "var(--text-secondary)" }}>
                {t.headersSection.coreHeadersSubtitle}
              </p>
            </div>

            <div className="divide-y" style={{ borderColor: "var(--border-subtle)" }}>
              {report.headers.map((item) => {
                const isOpen = Boolean(expandedHeaders[item.key]);
                const detail = t.headerDetails[item.key];
                const localizedFinding = locale === "id" ? item.findingId : item.finding;
                const localizedFix = locale === "id" ? item.fixId : item.fix;

                return (
                  <div key={item.key} style={{ borderColor: "var(--border-subtle)" }}>
                    <button
                      type="button"
                      onClick={() => toggleHeaderRow(item.key)}
                      className="flex w-full items-start sm:items-center justify-between gap-3 p-4 sm:px-5 text-left transition hover:opacity-95 cursor-pointer"
                    >
                      <div className="flex items-start sm:items-center gap-3 min-w-0">
                        <span className="mt-0.5 sm:mt-0" style={{ color: "var(--text-muted)" }}>
                          {isOpen ? (
                            <ChevronDown className="h-4 w-4" />
                          ) : (
                            <ChevronRight className="h-4 w-4" />
                          )}
                        </span>
                        <StatusBadge status={item.status} locale={locale} />
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-mono text-sm font-semibold break-all">
                              {item.headerName}
                            </span>
                            <SeverityPill severity={item.severity} locale={locale} />
                          </div>
                          <p
                            className="mt-0.5 text-xs line-clamp-2"
                            style={{ color: "var(--text-secondary)" }}
                          >
                            {localizedFinding}
                          </p>
                        </div>
                      </div>

                      <div className="shrink-0 text-right">
                        <span
                          className="font-mono text-xs font-semibold rounded-md px-2 py-1"
                          style={{
                            backgroundColor: "var(--bg-elevated)",
                            color: "var(--text-secondary)",
                          }}
                        >
                          {item.status === "unchecked"
                            ? "—"
                            : `${item.score}/${item.maxScore} ${t.headersSection.points}`}
                        </span>
                      </div>
                    </button>

                    {isOpen && (
                      <div
                        className="px-5 pb-5 pt-2 space-y-3 text-xs"
                        style={{ backgroundColor: "var(--bg-elevated)" }}
                      >
                        <div className="grid gap-3 md:grid-cols-2">
                          <div>
                            <div
                              className="font-semibold uppercase tracking-wider text-[11px]"
                              style={{ color: "var(--text-muted)" }}
                            >
                              {t.headersSection.prevents}
                            </div>
                            <div className="mt-1 font-medium text-sm">{detail.attackVector}</div>
                          </div>
                          <div>
                            <div
                              className="font-semibold uppercase tracking-wider text-[11px]"
                              style={{ color: "var(--text-muted)" }}
                            >
                              {t.headersSection.whyItMatters}
                            </div>
                            <p
                              className="mt-1 leading-relaxed"
                              style={{ color: "var(--text-secondary)" }}
                            >
                              {detail.whyItMatters}
                            </p>
                          </div>
                        </div>

                        <div>
                          <div
                            className="font-semibold uppercase tracking-wider text-[11px]"
                            style={{ color: "var(--text-muted)" }}
                          >
                            {t.findingFields.rawEvidence}
                          </div>
                          <div
                            className="mt-1 rounded-lg p-3 font-mono text-xs break-all"
                            style={{
                              backgroundColor: "var(--bg-code)",
                              color: item.value ? "#e2e8f0" : "#94a3b8",
                              border: "1px solid var(--border-subtle)",
                            }}
                          >
                            {item.rawEvidence}
                          </div>
                        </div>

                        <div>
                          <div
                            className="font-semibold uppercase tracking-wider text-[11px]"
                            style={{ color: "var(--text-muted)" }}
                          >
                            {t.findingFields.fixLabel}
                          </div>
                          <p
                            className="mt-1 leading-relaxed"
                            style={{ color: "var(--text-primary)" }}
                          >
                            {localizedFix}
                          </p>
                        </div>

                        <div>
                          <div className="flex items-center justify-between">
                            <span
                              className="font-semibold uppercase tracking-wider text-[11px]"
                              style={{ color: "var(--text-muted)" }}
                            >
                              {t.headersSection.recommendedValue}
                            </span>
                            <button
                              type="button"
                              onClick={async () => {
                                await navigator.clipboard.writeText(
                                  `${item.headerName}: ${item.recommendedValue}`
                                );
                                setCopiedHeaderKey(item.key);
                                setTimeout(() => setCopiedHeaderKey(null), 1500);
                              }}
                              className="inline-flex items-center gap-1 text-[11px] font-medium hover:underline cursor-pointer"
                              style={{ color: "var(--accent-blue)" }}
                            >
                              {copiedHeaderKey === item.key ? (
                                <>
                                  <Check className="h-3 w-3" />
                                  {t.fixesSection.copiedCode}
                                </>
                              ) : (
                                <>
                                  <Copy className="h-3 w-3" />
                                  {t.fixesSection.copyCode}
                                </>
                              )}
                            </button>
                          </div>
                          <div
                            className="mt-1 rounded-lg p-3 font-mono text-xs break-all"
                            style={{
                              backgroundColor: "var(--bg-code)",
                              color: "#93c5fd",
                              border: "1px solid var(--border-subtle)",
                            }}
                          >
                            {item.key === "content-security-policy" &&
                            item.status !== "pass"
                              ? `Content-Security-Policy-Report-Only: ${item.recommendedValue}`
                              : `${item.headerName}: ${item.recommendedValue}`}
                          </div>
                        </div>

                        <div className="pt-1">
                          <a
                            href={item.referenceUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1 text-xs font-medium hover:underline"
                            style={{ color: "var(--accent-blue)" }}
                          >
                            {t.findingFields.referenceLabel}: {item.referenceLabel}
                            <ExternalLink className="h-3 w-3" />
                          </a>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </section>

          {/* Info Leakage + Cookies Grid */}
          <div className="grid gap-6 lg:grid-cols-2">
            {/* Leakage Card */}
            <section className="surface-card rounded-2xl p-5">
              <div className="flex items-center gap-2">
                <Server className="h-4 w-4 text-blue-400" />
                <h3 className="text-base font-semibold">{t.headersSection.leakageTitle}</h3>
              </div>
              <p className="mt-1 text-xs" style={{ color: "var(--text-secondary)" }}>
                {t.headersSection.leakageSubtitle}
              </p>

              <div className="mt-4 space-y-3">
                {report.completeness === "unscored" ? (
                  <div className="elevated-card rounded-xl p-3.5 text-xs">
                    <StatusBadge status="unchecked" locale={locale} />
                  </div>
                ) : activeLeaks.length === 0 && report.leaks.length === 0 ? (
                  <div
                    className="flex items-start gap-2.5 rounded-xl p-3.5 text-xs"
                    style={{
                      backgroundColor: "var(--accent-emerald-soft)",
                      color: "var(--accent-emerald)",
                    }}
                  >
                    <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" />
                    <span>{t.headersSection.noLeaksDetected}</span>
                  </div>
                ) : (
                  <>
                    {activeLeaks.length === 0 && (
                      <div
                        className="flex items-start gap-2.5 rounded-xl p-3.5 text-xs"
                        style={{
                          backgroundColor: "var(--accent-emerald-soft)",
                          color: "var(--accent-emerald)",
                        }}
                      >
                        <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" />
                        <span>{t.headersSection.noLeaksDetected}</span>
                      </div>
                    )}
                    {report.leaks.map((leak, idx) => (
                      <div
                        key={`${leak.headerName}-${idx}`}
                        className="elevated-card rounded-xl p-3.5 space-y-2"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-mono text-xs font-semibold">
                            {leak.rawEvidence}
                          </span>
                          <div className="flex items-center gap-1.5">
                            <SeverityPill severity={leak.severity} locale={locale} />
                            <StatusBadge status={leak.status} locale={locale} />
                          </div>
                        </div>
                        <p className="text-xs" style={{ color: "var(--text-secondary)" }}>
                          {locale === "id" ? leak.descriptionId : leak.description}
                        </p>
                        {leak.status !== "pass" && (
                          <p className="text-xs font-medium">
                            {t.findingFields.fixLabel}:{" "}
                            {locale === "id" ? leak.fixId : leak.fix}
                          </p>
                        )}
                        <a
                          href={leak.referenceUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 text-[11px] font-medium hover:underline"
                          style={{ color: "var(--accent-blue)" }}
                        >
                          {leak.referenceLabel}
                          <ExternalLink className="h-3 w-3" />
                        </a>
                      </div>
                    ))}
                  </>
                )}
              </div>
            </section>

            {/* Cookies Card */}
            <section className="surface-card rounded-2xl p-5">
              <div className="flex items-center gap-2">
                <Cookie className="h-4 w-4 text-blue-400" />
                <h3 className="text-base font-semibold">{t.headersSection.cookiesTitle}</h3>
              </div>
              <p className="mt-1 text-xs" style={{ color: "var(--text-secondary)" }}>
                {t.headersSection.cookiesSubtitle}
              </p>

              <div className="mt-4 space-y-3">
                {report.completeness === "unscored" ? (
                  <div className="elevated-card rounded-xl p-3.5 text-xs">
                    <StatusBadge status="unchecked" locale={locale} />
                  </div>
                ) : report.cookies.length === 0 ? (
                  <div
                    className="flex items-start gap-2.5 rounded-xl p-3.5 text-xs elevated-card"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400 mt-0.5" />
                    <span>{t.headersSection.noCookiesDetected}</span>
                  </div>
                ) : (
                  report.cookies.map((cookie, idx) => {
                    const localizedIssues =
                      locale === "id" ? cookie.issuesId : cookie.issues;
                    return (
                      <div
                        key={`${cookie.name}-${idx}`}
                        className="elevated-card rounded-xl p-3.5 space-y-2"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-mono text-xs font-bold break-all">
                            {cookie.name}
                          </span>
                          <div className="flex items-center gap-1.5">
                            <SeverityPill severity={cookie.severity} locale={locale} />
                            <StatusBadge status={cookie.status} locale={locale} />
                          </div>
                        </div>

                        <div
                          className="rounded p-2 font-mono text-[11px] break-all"
                          style={{
                            backgroundColor: "var(--bg-code)",
                            color: "#cbd5e1",
                          }}
                        >
                          {cookie.rawEvidence}
                        </div>

                        {localizedIssues.length > 0 && (
                          <ul
                            className="list-disc pl-4 space-y-0.5 text-xs"
                            style={{ color: "var(--text-secondary)" }}
                          >
                            {localizedIssues.map((iss, i) => (
                              <li key={i}>{iss}</li>
                            ))}
                          </ul>
                        )}

                        {cookie.status !== "pass" && (
                          <p className="text-xs font-medium">
                            {t.findingFields.fixLabel}:{" "}
                            {locale === "id" ? cookie.fixId : cookie.fix}
                          </p>
                        )}

                        <a
                          href={cookie.referenceUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 text-[11px] font-medium hover:underline"
                          style={{ color: "var(--accent-blue)" }}
                        >
                          {cookie.referenceLabel}
                          <ExternalLink className="h-3 w-3" />
                        </a>
                      </div>
                    );
                  })
                )}
              </div>
            </section>
          </div>
        </div>
      )}

      {/* TAB 2: SSL/TLS & DNS */}
      {activeTab === "tls_dns" && (
        <div className="space-y-6">
          {/* SSL/TLS Certificate Card */}
          <section className="surface-card rounded-2xl p-5 sm:p-6">
            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
              <div>
                <h3 className="text-base font-semibold">{t.tlsSection.certInspectorTitle}</h3>
                <p className="mt-0.5 text-xs" style={{ color: "var(--text-secondary)" }}>
                  {t.tlsSection.certInspectorSubtitle}
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <SeverityPill severity={report.tls.severity} locale={locale} />
                <StatusBadge status={report.tls.status} locale={locale} />
                {report.tls.available && (
                  <span
                    className="inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-semibold"
                    style={{
                      backgroundColor: report.tls.authorized
                        ? "var(--accent-emerald-soft)"
                        : "var(--accent-rose-soft)",
                      color: report.tls.authorized
                        ? "var(--accent-emerald)"
                        : "var(--accent-rose)",
                    }}
                  >
                    {report.tls.authorized ? (
                      <CheckCircle2 className="h-3.5 w-3.5" />
                    ) : (
                      <ShieldAlert className="h-3.5 w-3.5" />
                    )}
                    {report.tls.authorized
                      ? t.tlsSection.trustedCert
                      : t.tlsSection.untrustedCert}
                  </span>
                )}
              </div>
            </div>

            <div
              className="mt-4 rounded-lg p-3 font-mono text-xs break-all"
              style={{
                backgroundColor: "var(--bg-code)",
                color: "#cbd5e1",
                border: "1px solid var(--border-subtle)",
              }}
            >
              {report.tls.rawEvidence}
            </div>

            {!report.tls.available ? (
              <div
                className="mt-4 rounded-xl p-4 text-xs space-y-2"
                style={{
                  backgroundColor:
                    report.tls.status === "unchecked"
                      ? "var(--bg-elevated)"
                      : "var(--accent-rose-soft)",
                  color:
                    report.tls.status === "unchecked"
                      ? "var(--text-secondary)"
                      : "var(--accent-rose)",
                }}
              >
                <p>{locale === "id" ? report.tls.explanationId : report.tls.explanation}</p>
                <p className="font-medium">
                  {t.findingFields.fixLabel}:{" "}
                  {locale === "id" ? report.tls.fixId : report.tls.fix}
                </p>
              </div>
            ) : (
              <div className="mt-5 space-y-5">
                {/* Validity Timeline Progress Bar */}
                <div className="elevated-card rounded-xl p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="font-medium">{t.tlsSection.validityTimeline}</span>
                    <span className="font-mono font-semibold">
                      {report.tls.daysRemaining !== null
                        ? report.tls.isExpired
                          ? t.summary.expired
                          : `${report.tls.daysRemaining} ${t.summary.daysLeft} (${certLifespanPercent}%)`
                        : t.summary.notApplicable}
                    </span>
                  </div>
                  <div
                    className="mt-2.5 h-2 w-full overflow-hidden rounded-full"
                    style={{ backgroundColor: "var(--bg-canvas)" }}
                  >
                    <div
                      className="h-full rounded-full transition-all"
                      style={{
                        width: `${certLifespanPercent}%`,
                        backgroundColor: report.tls.isExpired
                          ? "var(--accent-rose)"
                          : report.tls.isExpiringSoon
                            ? "var(--accent-amber)"
                            : "var(--accent-emerald)",
                      }}
                    />
                  </div>
                  <div
                    className="mt-2 flex justify-between text-[11px] font-mono"
                    style={{ color: "var(--text-muted)" }}
                  >
                    <span>
                      {t.tlsSection.validFrom}:{" "}
                      {report.tls.validFrom
                        ? new Date(report.tls.validFrom).toLocaleDateString()
                        : "N/A"}
                    </span>
                    <span>
                      {t.tlsSection.validTo}:{" "}
                      {report.tls.validTo
                        ? new Date(report.tls.validTo).toLocaleDateString()
                        : "N/A"}
                    </span>
                  </div>
                </div>

                {/* TLS Details Grid */}
                <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                  <div className="elevated-card rounded-xl p-3.5">
                    <div
                      className="text-[11px] uppercase tracking-wider"
                      style={{ color: "var(--text-muted)" }}
                    >
                      {t.tlsSection.protocol}
                    </div>
                    <div className="mt-1 font-mono text-sm font-semibold">
                      {report.tls.protocol ?? t.summary.notApplicable}
                    </div>
                  </div>

                  <div className="elevated-card rounded-xl p-3.5">
                    <div
                      className="text-[11px] uppercase tracking-wider"
                      style={{ color: "var(--text-muted)" }}
                    >
                      {t.tlsSection.cipherSuite}
                    </div>
                    <div className="mt-1 font-mono text-xs font-semibold break-all">
                      {report.tls.cipherName ?? t.summary.notApplicable}
                    </div>
                  </div>

                  <div className="elevated-card rounded-xl p-3.5">
                    <div
                      className="text-[11px] uppercase tracking-wider"
                      style={{ color: "var(--text-muted)" }}
                    >
                      {t.tlsSection.httpToHttps}
                    </div>
                    <div className="mt-1 text-xs font-semibold">
                      {report.tls.httpToHttpsStatus === "unchecked" ? (
                        <span style={{ color: "var(--text-secondary)" }}>
                          {t.status.unchecked}
                        </span>
                      ) : report.tls.redirectsHttpToHttps === true ? (
                        <span style={{ color: "var(--accent-emerald)" }}>
                          {t.tlsSection.enforced}
                        </span>
                      ) : report.tls.redirectsHttpToHttps === false ? (
                        <span style={{ color: "var(--accent-amber)" }}>
                          {t.tlsSection.notEnforced}
                        </span>
                      ) : (
                        <span style={{ color: "var(--text-secondary)" }}>
                          {t.summary.notApplicable}
                        </span>
                      )}
                    </div>
                  </div>

                  <div className="elevated-card rounded-xl p-3.5">
                    <div
                      className="text-[11px] uppercase tracking-wider"
                      style={{ color: "var(--text-muted)" }}
                    >
                      {t.tlsSection.issuer}
                    </div>
                    <div className="mt-1 text-xs font-semibold break-words">
                      {report.tls.issuer ?? t.summary.notApplicable}
                    </div>
                  </div>

                  <div className="elevated-card rounded-xl p-3.5">
                    <div
                      className="text-[11px] uppercase tracking-wider"
                      style={{ color: "var(--text-muted)" }}
                    >
                      {t.tlsSection.subject}
                    </div>
                    <div className="mt-1 font-mono text-xs font-semibold break-all">
                      {report.tls.subject ?? report.hostname}
                    </div>
                  </div>

                  <div className="elevated-card rounded-xl p-3.5">
                    <div
                      className="text-[11px] uppercase tracking-wider"
                      style={{ color: "var(--text-muted)" }}
                    >
                      {t.tlsSection.sanCount}
                    </div>
                    <div className="mt-1 font-mono text-xs font-semibold">
                      {report.tls.sanCount} SAN(s)
                    </div>
                    {report.tls.sanPreview.length > 0 && (
                      <div
                        className="mt-1 text-[11px] font-mono truncate"
                        style={{ color: "var(--text-secondary)" }}
                        title={report.tls.sanPreview.join(", ")}
                      >
                        {report.tls.sanPreview.slice(0, 3).join(", ")}
                        {report.tls.sanCount > 3 ? ` +${report.tls.sanCount - 3}` : ""}
                      </div>
                    )}
                  </div>
                </div>
              </div>
            )}

            <div className="mt-4">
              <a
                href={report.tls.referenceUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 text-xs font-medium hover:underline"
                style={{ color: "var(--accent-blue)" }}
              >
                {t.findingFields.referenceLabel}: {report.tls.referenceLabel}
                <ExternalLink className="h-3 w-3" />
              </a>
            </div>
          </section>

          {/* DNS Security Section */}
          <section className="surface-card rounded-2xl p-5 sm:p-6">
            <h3 className="text-base font-semibold">
              {t.tlsSection.dnsTitle}{" "}
              <span
                className="font-mono text-sm font-normal"
                style={{ color: "var(--text-secondary)" }}
              >
                ({report.dns.domain})
              </span>
            </h3>
            <p className="mt-0.5 text-xs" style={{ color: "var(--text-secondary)" }}>
              {t.tlsSection.dnsSubtitle}
            </p>

            <div className="mt-5 grid gap-4 lg:grid-cols-3">
              {(
                [
                  {
                    title: "CAA",
                    desc: t.tlsSection.caaDesc,
                    record: report.dns.caa,
                  },
                  {
                    title: "SPF (TXT)",
                    desc: t.tlsSection.spfDesc,
                    record: report.dns.spf,
                  },
                  {
                    title: "DMARC (_dmarc)",
                    desc: t.tlsSection.dmarcDesc,
                    record: report.dns.dmarc,
                  },
                ] as const
              ).map((dnsItem) => (
                <div
                  key={dnsItem.title}
                  className="elevated-card rounded-xl p-4 flex flex-col justify-between space-y-3"
                >
                  <div className="space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-sm font-bold">{dnsItem.title}</span>
                      <DnsStatusBadge status={dnsItem.record.status} locale={locale} />
                    </div>
                    <SeverityPill severity={dnsItem.record.severity} locale={locale} />
                    <p
                      className="text-xs leading-relaxed"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      {dnsItem.desc}
                    </p>
                    <p className="text-xs font-medium">
                      {locale === "id" ? dnsItem.record.detailId : dnsItem.record.detail}
                    </p>
                    {dnsItem.record.status === "missing" && (
                      <p className="text-xs" style={{ color: "var(--text-secondary)" }}>
                        <strong>{t.findingFields.fixLabel}:</strong>{" "}
                        {locale === "id" ? dnsItem.record.fixId : dnsItem.record.fix}
                      </p>
                    )}
                  </div>

                  <div className="space-y-2">
                    <div
                      className="rounded-lg p-2.5 font-mono text-[11px] break-all max-h-28 overflow-y-auto"
                      style={{
                        backgroundColor: "var(--bg-code)",
                        color: dnsItem.record.records.length > 0 ? "#a7f3d0" : "#94a3b8",
                        border: "1px solid var(--border-subtle)",
                      }}
                    >
                      {dnsItem.record.rawEvidence}
                    </div>
                    <a
                      href={dnsItem.record.referenceUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 text-[11px] font-medium hover:underline"
                      style={{ color: "var(--accent-blue)" }}
                    >
                      {dnsItem.record.referenceLabel}
                      <ExternalLink className="h-3 w-3" />
                    </a>
                  </div>
                </div>
              ))}
            </div>
          </section>
        </div>
      )}

      {/* TAB 3: Dynamic Smart Fixes */}
      {activeTab === "fixes" && (
        <section className="surface-card rounded-2xl p-5 sm:p-6 space-y-5">
          <div>
            <h3 className="text-base font-semibold">{t.fixesSection.title}</h3>
            <p className="mt-0.5 text-xs" style={{ color: "var(--text-secondary)" }}>
              {t.fixesSection.subtitle}
            </p>
          </div>

          {report.completeness === "unscored" ? (
            <div className="elevated-card rounded-xl p-5 text-xs">
              {locale === "id" ? report.httpOutcomeReasonId : report.httpOutcomeReason}
            </div>
          ) : report.missingOrWeakCount === 0 ? (
            <div
              className="flex items-center gap-3 rounded-xl p-5"
              style={{
                backgroundColor: "var(--accent-emerald-soft)",
                border: "1px solid rgba(16, 185, 129, 0.3)",
                color: "var(--accent-emerald)",
              }}
            >
              <CheckCircle2 className="h-6 w-6 shrink-0" />
              <div>
                <div className="font-semibold text-sm">
                  {t.fixesSection.allHeadersPassingTitle}
                </div>
                <div className="mt-0.5 text-xs opacity-90">
                  {t.fixesSection.allHeadersPassingDesc}
                </div>
              </div>
            </div>
          ) : (
            <>
              {report.fixes[selectedStack].targetedHeaders.includes(
                "Content-Security-Policy"
              ) && (
                <div
                  className="rounded-xl p-3.5 text-xs"
                  style={{
                    backgroundColor: "var(--accent-blue-soft)",
                    color: "var(--accent-blue)",
                  }}
                >
                  {t.findingFields.cspReportOnlyNote}
                </div>
              )}

              {/* Targeted Headers Pills */}
              <div className="flex flex-wrap items-center gap-1.5 text-xs">
                <span className="font-medium" style={{ color: "var(--text-secondary)" }}>
                  {t.fixesSection.targetingHeaders}
                </span>
                {report.fixes[selectedStack].targetedHeaders.map((hName) => (
                  <span
                    key={hName}
                    className="rounded-md px-2 py-0.5 font-mono text-[11px]"
                    style={{
                      backgroundColor: "var(--accent-blue-soft)",
                      color: "var(--accent-blue)",
                    }}
                  >
                    {hName}
                  </span>
                ))}
              </div>

              {/* 8-Stack Selector Pills */}
              <div className="flex flex-wrap gap-1.5">
                {FIX_STACK_ORDER.map((stackId) => {
                  const snippet = report.fixes[stackId];
                  const active = selectedStack === stackId;
                  return (
                    <button
                      key={stackId}
                      type="button"
                      onClick={() => setSelectedStack(stackId)}
                      className="rounded-lg px-3 py-1.5 text-xs font-medium transition cursor-pointer"
                      style={{
                        backgroundColor: active
                          ? "var(--accent-blue)"
                          : "var(--bg-elevated)",
                        color: active ? "#ffffff" : "var(--text-secondary)",
                        border: "1px solid var(--border-subtle)",
                      }}
                    >
                      {snippet.label}
                    </button>
                  );
                })}
              </div>

              {/* Code Viewer Card */}
              <div
                className="overflow-hidden rounded-xl"
                style={{
                  backgroundColor: "var(--bg-code)",
                  border: "1px solid var(--border-strong)",
                }}
              >
                <div
                  className="flex items-center justify-between px-4 py-2.5 border-b text-xs"
                  style={{
                    borderColor: "rgba(148, 163, 184, 0.16)",
                    color: "#94a3b8",
                  }}
                >
                  <span className="font-mono">
                    {t.fixesSection.configFileLabel}{" "}
                    <strong className="text-slate-200">
                      {report.fixes[selectedStack].filename}
                    </strong>
                  </span>

                  <button
                    type="button"
                    onClick={handleCopyFix}
                    className="inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium text-white transition cursor-pointer"
                    style={{ backgroundColor: "var(--accent-blue)" }}
                  >
                    {copiedFix ? (
                      <>
                        <Check className="h-3.5 w-3.5" />
                        {t.fixesSection.copiedCode}
                      </>
                    ) : (
                      <>
                        <Copy className="h-3.5 w-3.5" />
                        {t.fixesSection.copyCode}
                      </>
                    )}
                  </button>
                </div>

                <pre className="p-4 text-xs font-mono leading-relaxed text-slate-100 overflow-x-auto">
                  <code>{report.fixes[selectedStack].code}</code>
                </pre>
              </div>
            </>
          )}
        </section>
      )}

      {/* TAB 4: Raw HTTP Response Headers */}
      {activeTab === "raw" && (
        <section className="surface-card rounded-2xl p-5 sm:p-6 space-y-4">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <h3 className="text-base font-semibold">{t.rawSection.title}</h3>
              <p className="mt-0.5 text-xs" style={{ color: "var(--text-secondary)" }}>
                {t.rawSection.subtitle}
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => setRawSortAsc((prev) => !prev)}
                className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer"
                style={{
                  backgroundColor: "var(--bg-elevated)",
                  border: "1px solid var(--border-subtle)",
                  color: "var(--text-primary)",
                }}
              >
                <ArrowUpDown className="h-3.5 w-3.5" />
                {rawSortAsc ? t.rawSection.sortAsc : t.rawSection.sortDesc}
              </button>

              <button
                type="button"
                onClick={handleCopyAllRaw}
                className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer"
                style={{
                  backgroundColor: "var(--bg-elevated)",
                  border: "1px solid var(--border-subtle)",
                  color: "var(--text-primary)",
                }}
              >
                {copiedRaw ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-emerald-400" />
                    {t.fixesSection.copiedCode}
                  </>
                ) : (
                  <>
                    <Download className="h-3.5 w-3.5" />
                    {t.rawSection.copyRaw}
                  </>
                )}
              </button>
            </div>
          </div>

          <div className="relative">
            <Search
              className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2"
              style={{ color: "var(--text-muted)" }}
            />
            <input
              type="text"
              value={rawSearch}
              onChange={(e) => setRawSearch(e.target.value)}
              placeholder={t.rawSection.searchPlaceholder}
              className="w-full rounded-xl py-2.5 pl-10 pr-4 text-xs sm:text-sm outline-none transition"
              style={{
                backgroundColor: "var(--bg-elevated)",
                border: "1px solid var(--border-subtle)",
                color: "var(--text-primary)",
              }}
            />
          </div>

          <div
            className="overflow-x-auto rounded-xl border"
            style={{ borderColor: "var(--border-subtle)" }}
          >
            <table className="w-full text-left text-xs font-mono">
              <thead
                style={{
                  backgroundColor: "var(--bg-elevated)",
                  color: "var(--text-secondary)",
                }}
              >
                <tr>
                  <th className="px-4 py-3 font-semibold w-1/3">
                    {t.rawSection.headerColumn}
                  </th>
                  <th className="px-4 py-3 font-semibold">
                    {t.rawSection.valueColumn}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y" style={{ borderColor: "var(--border-subtle)" }}>
                {filteredRawHeaders.length === 0 ? (
                  <tr>
                    <td
                      colSpan={2}
                      className="px-4 py-6 text-center font-sans"
                      style={{ color: "var(--text-muted)" }}
                    >
                      {t.rawSection.noMatch}
                    </td>
                  </tr>
                ) : (
                  filteredRawHeaders.map((entry, idx) => (
                    <tr
                      key={`${entry.name}-${idx}`}
                      style={{ borderColor: "var(--border-subtle)" }}
                    >
                      <td className="px-4 py-2.5 font-semibold align-top break-all text-blue-400">
                        {entry.name}
                      </td>
                      <td
                        className="px-4 py-2.5 align-top break-all"
                        style={{ color: "var(--text-primary)" }}
                      >
                        {entry.value}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
