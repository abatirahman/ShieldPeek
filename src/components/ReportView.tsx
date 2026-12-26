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
  Info,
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
  defaultTab?: ReportTab;
}

type ReportTab = "headers" | "tls_dns" | "fixes" | "raw";

export function getGradePalette(
  grade: LetterGrade | null,
  completeness: ScanCompleteness = "complete"
): {
  border: string;
  text: string;
} {
  if (completeness !== "complete" || grade === null) {
    return {
      border: "var(--warning)",
      text: "var(--warning)",
    };
  }
  if (grade === "A+" || grade === "A") {
    return {
      border: "var(--pass)",
      text: "var(--pass)",
    };
  }
  if (grade === "B") {
    return {
      border: "var(--action)",
      text: "var(--action)",
    };
  }
  if (grade === "C") {
    return {
      border: "var(--warning)",
      text: "var(--warning)",
    };
  }
  return {
    border: "var(--danger)",
    text: "var(--danger)",
  };
}

export function GradeStatusIcon({
  grade,
  completeness,
}: {
  grade: LetterGrade | null;
  completeness: ScanCompleteness;
}) {
  if (completeness === "unscored") {
    return <HelpCircle className="h-4 w-4 shrink-0" aria-hidden="true" />;
  }
  if (completeness === "incomplete" || grade === null) {
    return <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />;
  }
  if (grade === "A+" || grade === "A" || grade === "B") {
    return <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />;
  }
  if (grade === "C") {
    return <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />;
  }
  return <XCircle className="h-4 w-4 shrink-0" aria-hidden="true" />;
}

export function StatusBadge({ status, locale }: { status: AuditStatus; locale: Locale }) {
  const t = translations[locale];
  if (status === "pass") {
    return (
      <span
        className="inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-semibold tracking-wide border shrink-0"
        style={{
          backgroundColor: "var(--bg)",
          color: "var(--pass)",
          borderColor: "var(--pass)",
        }}
      >
        <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        {t.status.pass}
      </span>
    );
  }
  if (status === "warn") {
    return (
      <span
        className="inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-semibold tracking-wide border shrink-0"
        style={{
          backgroundColor: "var(--bg)",
          color: "var(--warning)",
          borderColor: "var(--warning)",
        }}
      >
        <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        {t.status.warn}
      </span>
    );
  }
  if (status === "unchecked") {
    return (
      <span
        className="inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-semibold tracking-wide border shrink-0"
        style={{
          backgroundColor: "var(--bg)",
          color: "var(--muted)",
          borderColor: "var(--border-strong)",
        }}
      >
        <HelpCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        {t.status.unchecked}
      </span>
    );
  }
  return (
    <span
      className="inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-semibold tracking-wide border shrink-0"
      style={{
        backgroundColor: "var(--bg)",
        color: "var(--danger)",
        borderColor: "var(--danger)",
      }}
    >
      <XCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      {t.status.fail}
    </span>
  );
}

function SeverityPill({ severity, locale }: { severity: FindingSeverity; locale: Locale }) {
  const t = translations[locale];
  const label = t.severity[severity];

  if (severity === "high") {
    return (
      <span
        className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide border"
        style={{
          backgroundColor: "var(--bg)",
          color: "var(--danger)",
          borderColor: "var(--danger)",
        }}
      >
        <ShieldAlert className="h-3 w-3 shrink-0" aria-hidden="true" />
        {t.severity.label}: {label}
      </span>
    );
  }
  if (severity === "medium") {
    return (
      <span
        className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide border"
        style={{
          backgroundColor: "var(--bg)",
          color: "var(--warning)",
          borderColor: "var(--warning)",
        }}
      >
        <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden="true" />
        {t.severity.label}: {label}
      </span>
    );
  }
  if (severity === "low") {
    return (
      <span
        className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide border"
        style={{
          backgroundColor: "var(--bg)",
          color: "var(--action)",
          borderColor: "var(--action)",
        }}
      >
        <Info className="h-3 w-3 shrink-0" aria-hidden="true" />
        {t.severity.label}: {label}
      </span>
    );
  }

  return (
    <span
      className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide border"
      style={{
        backgroundColor: "var(--bg)",
        color: "var(--muted)",
        borderColor: "var(--border)",
      }}
    >
      <Info className="h-3 w-3 shrink-0" aria-hidden="true" />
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
        className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-xs font-semibold border"
        style={{
          backgroundColor: "var(--bg)",
          color: "var(--pass)",
          borderColor: "var(--pass)",
        }}
      >
        <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        {t.status.present}
      </span>
    );
  }
  if (status === "unchecked") {
    return (
      <span
        className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-xs font-semibold border"
        style={{
          backgroundColor: "var(--bg)",
          color: "var(--muted)",
          borderColor: "var(--border-strong)",
        }}
      >
        <HelpCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        {t.status.unchecked}
      </span>
    );
  }
  return (
    <span
      className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-xs font-semibold border"
      style={{
        backgroundColor: "var(--bg)",
        color: "var(--warning)",
        borderColor: "var(--warning)",
      }}
    >
      <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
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

export function ReportView({ report, locale, shareUrl, defaultTab = "headers" }: ReportViewProps) {
  const t = translations[locale];
  const [activeTab, setActiveTab] = useState<ReportTab>(defaultTab);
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
      <section className="surface-panel rounded-lg p-5 sm:p-6">
        <div className="flex flex-col gap-5 lg:flex-row lg:items-center lg:justify-between">
          {/* Left: Grade / Completeness + Score + Target Info */}
          <div className="flex flex-col gap-4 sm:flex-row sm:items-center min-w-0">
            <div
              className="flex min-h-24 min-w-28 px-3 shrink-0 flex-col items-center justify-center rounded-lg font-bold text-center border-2"
              style={{
                backgroundColor: "var(--bg)",
                borderColor: palette.border,
                color: palette.text,
              }}
            >
              {report.completeness === "unscored" ? (
                <div className="flex flex-col items-center gap-1">
                  <GradeStatusIcon
                    grade={report.grade}
                    completeness={report.completeness}
                  />
                  <span className="text-xs uppercase tracking-wider">
                    {t.summary.unscoredBadge}
                  </span>
                </div>
              ) : report.completeness === "incomplete" ? (
                <>
                  <div className="inline-flex items-center gap-1">
                    <GradeStatusIcon
                      grade={report.grade}
                      completeness={report.completeness}
                    />
                    <span className="text-xs uppercase tracking-wider">
                      {t.summary.incompleteBadge}
                    </span>
                  </div>
                  <span className="mt-1.5 text-xs tabular-nums" style={{ color: "var(--text)" }}>
                    {report.score}
                    {t.summary.outOf100}
                    {report.scoreIsProvisional ? ` · ${t.summary.provisionalBadge}` : ""}
                  </span>
                </>
              ) : (
                <>
                  <div className="inline-flex items-center gap-1.5">
                    <GradeStatusIcon
                      grade={report.grade}
                      completeness={report.completeness}
                    />
                    <span className="text-3xl tracking-tight leading-none">
                      {report.grade}
                    </span>
                  </div>
                  <span className="mt-1.5 text-xs tabular-nums" style={{ color: "var(--text)" }}>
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
                  style={{ color: "var(--muted)" }}
                >
                  {t.summary.executiveSummary}
                </span>
                <span
                  className="rounded px-2 py-0.5 text-xs font-medium tabular-nums border"
                  style={{
                    backgroundColor: "var(--bg)",
                    color: "var(--text)",
                    borderColor: "var(--border)",
                  }}
                >
                  {report.statusCode !== null
                    ? `HTTP ${report.statusCode}`
                    : t.summary.noHttpStatus}
                </span>
                {report.completeness !== "unscored" && (
                  <span
                    className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-xs font-semibold tabular-nums border"
                    style={{
                      backgroundColor: "var(--bg)",
                      color:
                        report.missingOrWeakCount === 0
                          ? "var(--pass)"
                          : "var(--warning)",
                      borderColor:
                        report.missingOrWeakCount === 0
                          ? "var(--pass)"
                          : "var(--warning)",
                    }}
                  >
                    {report.missingOrWeakCount === 0 ? (
                      <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    ) : (
                      <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    )}
                    {passedCount}/8 {t.summary.passedHeaders}
                  </span>
                )}
              </div>

              <h2 className="break-all text-lg sm:text-2xl font-bold tracking-tight font-code">
                {report.hostname}
              </h2>

              <div
                className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs"
                style={{ color: "var(--muted)" }}
              >
                <a
                  href={report.finalUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex min-h-11 items-center gap-1.5 py-1.5 font-code hover:underline break-all"
                  style={{ color: "var(--action)" }}
                >
                  <span>{report.finalUrl}</span>
                  <ExternalLink className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                </a>
                <span aria-hidden="true">·</span>
                <span>
                  {report.redirects.length > 0
                    ? `${report.redirects.length} ${t.summary.redirectsFollowed}`
                    : t.summary.directConnection}
                </span>
                <span aria-hidden="true">·</span>
                <span className="tabular-nums">
                  {t.summary.scannedAtLabel}: {formattedScanTime}
                </span>
              </div>
            </div>
          </div>

          {/* Right: Share & Export Actions (all >= 44px height) */}
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleCopyShareLink}
              className="btn-surface inline-flex min-h-11 items-center gap-1.5 rounded-md px-3.5 text-xs font-semibold transition cursor-pointer"
            >
              {copiedShare ? (
                <>
                  <Check
                    className="h-4 w-4 shrink-0"
                    style={{ color: "var(--pass)" }}
                    aria-hidden="true"
                  />
                  {t.summary.copiedLink}
                </>
              ) : (
                <>
                  <Share2 className="h-4 w-4 shrink-0" aria-hidden="true" />
                  {t.summary.copyShareLink}
                </>
              )}
            </button>

            <button
              type="button"
              onClick={handleExportMd}
              className="btn-surface inline-flex min-h-11 items-center gap-1.5 rounded-md px-3.5 text-xs font-semibold transition cursor-pointer"
            >
              <FileText
                className="h-4 w-4 shrink-0"
                style={{ color: "var(--action)" }}
                aria-hidden="true"
              />
              {t.summary.exportMd}
            </button>

            <button
              type="button"
              onClick={handleExportJson}
              className="btn-surface inline-flex min-h-11 items-center gap-1.5 rounded-md px-3.5 text-xs font-semibold transition cursor-pointer"
            >
              <FileJson
                className="h-4 w-4 shrink-0"
                style={{ color: "var(--action)" }}
                aria-hidden="true"
              />
              {t.summary.exportJson}
            </button>
          </div>
        </div>

        {/* Incomplete / Unscored Notice Banner (High contrast on --bg with semantic left border) */}
        {report.completeness !== "complete" && localizedUnchecked.length > 0 && (
          <div
            className="mt-5 inset-panel rounded-md p-4 text-xs space-y-1.5 border-l-4"
            style={{ borderLeftColor: "var(--warning)" }}
            role="status"
          >
            <div
              className="font-semibold flex items-center gap-1.5"
              style={{ color: "var(--warning)" }}
            >
              <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>
                {report.completeness === "unscored"
                  ? t.summary.unscoredNoticeTitle
                  : t.summary.incompleteNoticeTitle}
              </span>
            </div>
            <ul className="list-disc pl-5 space-y-0.5" style={{ color: "var(--text)" }}>
              {localizedUnchecked.map((msg, idx) => (
                <li key={idx}>{msg}</li>
              ))}
            </ul>
          </div>
        )}

        {/* 4 Telemetry Sub-Cards */}
        <div className="mt-5 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div className="inset-panel rounded-md p-3.5">
            <div
              className="flex items-center gap-1.5 text-xs font-medium"
              style={{ color: "var(--muted)" }}
            >
              <ShieldCheck
                className="h-3.5 w-3.5 shrink-0"
                style={{ color: "var(--action)" }}
                aria-hidden="true"
              />
              {t.summary.securityScore}
            </div>
            <div className="mt-1.5 flex flex-wrap items-center gap-2">
              {report.score !== null ? (
                <>
                  <span className="text-lg font-bold tabular-nums">{report.score}/100</span>
                  {report.scoreIsProvisional && (
                    <span
                      className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-semibold border"
                      style={{
                        backgroundColor: "var(--surface)",
                        color: "var(--warning)",
                        borderColor: "var(--warning)",
                      }}
                    >
                      <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden="true" />
                      {t.summary.provisionalBadge} (≤ -10)
                    </span>
                  )}
                  <span className="text-xs tabular-nums" style={{ color: "var(--muted)" }}>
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
                <span className="inline-flex items-center gap-1 text-sm font-semibold">
                  <HelpCircle
                    className="h-4 w-4 shrink-0"
                    style={{ color: "var(--muted)" }}
                    aria-hidden="true"
                  />
                  {t.summary.unscoredBadge}
                </span>
              )}
            </div>
          </div>

          <div className="inset-panel rounded-md p-3.5">
            <div
              className="flex items-center gap-1.5 text-xs font-medium"
              style={{ color: "var(--muted)" }}
            >
              <Clock
                className="h-3.5 w-3.5 shrink-0"
                style={{ color: "var(--action)" }}
                aria-hidden="true"
              />
              {t.summary.responseTime}
            </div>
            <div className="mt-1.5 text-lg font-bold tabular-nums">
              {report.responseTimeMs} ms
            </div>
          </div>

          <div className="inset-panel rounded-md p-3.5">
            <div
              className="flex items-center gap-1.5 text-xs font-medium"
              style={{ color: "var(--muted)" }}
            >
              <Lock
                className="h-3.5 w-3.5 shrink-0"
                style={{ color: "var(--action)" }}
                aria-hidden="true"
              />
              {t.summary.tlsProtocol}
            </div>
            <div className="mt-1.5 break-words text-sm sm:text-base font-bold font-code">
              {report.tls.available && report.tls.protocol
                ? report.tls.protocol
                : report.tls.status === "unchecked"
                  ? t.status.unchecked
                  : t.summary.notApplicable}
            </div>
          </div>

          <div className="inset-panel rounded-md p-3.5">
            <div
              className="flex items-center gap-1.5 text-xs font-medium"
              style={{ color: "var(--muted)" }}
            >
              <Globe
                className="h-3.5 w-3.5 shrink-0"
                style={{ color: "var(--action)" }}
                aria-hidden="true"
              />
              {t.summary.certExpiry}
            </div>
            <div className="mt-1.5 text-sm font-bold tabular-nums">
              {report.tls.available && report.tls.daysRemaining !== null ? (
                report.tls.isExpired ? (
                  <span
                    className="inline-flex items-center gap-1"
                    style={{ color: "var(--danger)" }}
                  >
                    <XCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
                    {t.summary.expired}
                  </span>
                ) : report.tls.isExpiringSoon ? (
                  <span
                    className="inline-flex items-center gap-1"
                    style={{ color: "var(--warning)" }}
                  >
                    <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
                    {report.tls.daysRemaining} {t.summary.daysLeft}
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1">
                    <CheckCircle2
                      className="h-4 w-4 shrink-0"
                      style={{ color: "var(--pass)" }}
                      aria-hidden="true"
                    />
                    {report.tls.daysRemaining} {t.summary.daysLeft}
                  </span>
                )
              ) : report.tls.status === "unchecked" ? (
                <span
                  className="inline-flex items-center gap-1"
                  style={{ color: "var(--muted)" }}
                >
                  <HelpCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
                  {t.status.unchecked}
                </span>
              ) : (
                t.summary.notApplicable
              )}
            </div>
          </div>
        </div>
      </section>

      {/* Navigation Tabs (all >= 44px height, --border-strong boundaries, no clipping at 360px) */}
      <div
        className="grid grid-cols-1 sm:grid-cols-2 lg:flex rounded-lg p-1.5 gap-1.5 border"
        style={{
          backgroundColor: "var(--surface)",
          borderColor: "var(--border-strong)",
        }}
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
              className="flex flex-1 min-h-11 items-center justify-between sm:justify-center gap-2 rounded-md px-3.5 py-2 text-xs sm:text-sm font-semibold transition cursor-pointer border"
              style={{
                backgroundColor: isActive ? "var(--action)" : "var(--bg)",
                color: isActive ? "var(--action-fg)" : "var(--text)",
                borderColor: isActive ? "var(--action)" : "var(--border-strong)",
              }}
            >
              <span className="inline-flex items-center gap-2 min-w-0">
                <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span className="text-left">{tab.label}</span>
              </span>
              <span
                className="rounded px-2 py-0.5 text-xs font-semibold tabular-nums border shrink-0"
                style={{
                  backgroundColor: isActive ? "var(--surface)" : "var(--bg)",
                  color: "var(--text)",
                  borderColor: isActive ? "var(--border-strong)" : "var(--border)",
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
          <section className="surface-panel rounded-lg overflow-hidden">
            <div className="p-5 border-b" style={{ borderColor: "var(--border)" }}>
              <h3 className="text-base font-semibold">{t.headersSection.coreHeadersTitle}</h3>
              <p className="mt-1 text-xs" style={{ color: "var(--muted)" }}>
                {t.headersSection.coreHeadersSubtitle}
              </p>
            </div>

            <div className="divide-y" style={{ borderColor: "var(--border)" }}>
              {report.headers.map((item) => {
                const isOpen = Boolean(expandedHeaders[item.key]);
                const detail = t.headerDetails[item.key];
                const localizedFinding = locale === "id" ? item.findingId : item.finding;
                const localizedFix = locale === "id" ? item.fixId : item.fix;

                return (
                  <div key={item.key} style={{ borderColor: "var(--border)" }}>
                    <button
                      type="button"
                      aria-expanded={isOpen}
                      onClick={() => toggleHeaderRow(item.key)}
                      className="focus-inset flex w-full min-h-14 flex-col sm:flex-row sm:items-center justify-between gap-2.5 sm:gap-3 p-4 sm:px-5 text-left transition cursor-pointer"
                    >
                      <div className="flex flex-col sm:flex-row sm:items-center gap-2.5 sm:gap-3 min-w-0">
                        <div className="flex items-center justify-between sm:justify-start gap-2.5 shrink-0">
                          <div className="inline-flex items-center gap-2.5">
                            <span style={{ color: "var(--muted)" }}>
                              {isOpen ? (
                                <ChevronDown className="h-4 w-4" aria-hidden="true" />
                              ) : (
                                <ChevronRight className="h-4 w-4" aria-hidden="true" />
                              )}
                            </span>
                            <StatusBadge status={item.status} locale={locale} />
                          </div>

                          <span
                            className="sm:hidden text-xs font-semibold tabular-nums rounded px-2.5 py-1 border"
                            style={{
                              backgroundColor: "var(--bg)",
                              color: "var(--muted)",
                              borderColor: "var(--border)",
                            }}
                          >
                            {item.status === "unchecked"
                              ? "—"
                              : `${item.score}/${item.maxScore} ${t.headersSection.points}`}
                          </span>
                        </div>

                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-code text-sm font-semibold break-all">
                              {item.headerName}
                            </span>
                            <SeverityPill severity={item.severity} locale={locale} />
                          </div>
                          <p
                            className="mt-1 text-xs leading-relaxed"
                            style={{ color: "var(--muted)" }}
                          >
                            {localizedFinding}
                          </p>
                        </div>
                      </div>

                      <div className="hidden sm:block shrink-0 text-right">
                        <span
                          className="text-xs font-semibold tabular-nums rounded px-2.5 py-1 border"
                          style={{
                            backgroundColor: "var(--bg)",
                            color: "var(--muted)",
                            borderColor: "var(--border)",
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
                        className="px-4 sm:px-5 pb-5 pt-3 space-y-4 text-xs border-t"
                        style={{
                          backgroundColor: "var(--bg)",
                          borderColor: "var(--border)",
                        }}
                      >
                        <div className="grid gap-3 md:grid-cols-2">
                          <div>
                            <div
                              className="font-semibold uppercase tracking-wider text-[11px]"
                              style={{ color: "var(--muted)" }}
                            >
                              {t.headersSection.prevents}
                            </div>
                            <div className="mt-1 font-medium text-sm">{detail.attackVector}</div>
                          </div>
                          <div>
                            <div
                              className="font-semibold uppercase tracking-wider text-[11px]"
                              style={{ color: "var(--muted)" }}
                            >
                              {t.headersSection.whyItMatters}
                            </div>
                            <p
                              className="mt-1 leading-relaxed"
                              style={{ color: "var(--muted)" }}
                            >
                              {detail.whyItMatters}
                            </p>
                          </div>
                        </div>

                        <div>
                          <div
                            className="font-semibold uppercase tracking-wider text-[11px]"
                            style={{ color: "var(--muted)" }}
                          >
                            {t.findingFields.rawEvidence}
                          </div>
                          <div
                            className="mt-1.5 rounded-md p-3 font-code text-xs break-all border"
                            style={{
                              backgroundColor: "var(--surface)",
                              color: item.value ? "var(--text)" : "var(--muted)",
                              borderColor: "var(--border)",
                            }}
                          >
                            {item.rawEvidence}
                          </div>
                        </div>

                        <div>
                          <div
                            className="font-semibold uppercase tracking-wider text-[11px]"
                            style={{ color: "var(--muted)" }}
                          >
                            {t.findingFields.fixLabel}
                          </div>
                          <p
                            className="mt-1 leading-relaxed"
                            style={{ color: "var(--text)" }}
                          >
                            {localizedFix}
                          </p>
                        </div>

                        <div>
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span
                              className="font-semibold uppercase tracking-wider text-[11px]"
                              style={{ color: "var(--muted)" }}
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
                              className="btn-surface inline-flex min-h-11 items-center gap-1.5 rounded-md px-3.5 text-xs font-semibold cursor-pointer"
                            >
                              {copiedHeaderKey === item.key ? (
                                <>
                                  <Check
                                    className="h-3.5 w-3.5"
                                    style={{ color: "var(--pass)" }}
                                    aria-hidden="true"
                                  />
                                  {t.fixesSection.copiedCode}
                                </>
                              ) : (
                                <>
                                  <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                                  {t.fixesSection.copyCode}
                                </>
                              )}
                            </button>
                          </div>
                          <div
                            className="mt-1.5 rounded-md p-3 font-code text-xs break-all border"
                            style={{
                              backgroundColor: "var(--surface)",
                              color: "var(--text)",
                              borderColor: "var(--border)",
                            }}
                          >
                            {item.key === "content-security-policy" &&
                            item.status !== "pass"
                              ? `Content-Security-Policy-Report-Only: ${item.recommendedValue}`
                              : `${item.headerName}: ${item.recommendedValue}`}
                          </div>
                        </div>

                        <div>
                          <a
                            href={item.referenceUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex min-h-11 items-center gap-1.5 text-xs font-semibold hover:underline"
                            style={{ color: "var(--action)" }}
                          >
                            {t.findingFields.referenceLabel}: {item.referenceLabel}
                            <ExternalLink className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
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
            <section className="surface-panel rounded-lg p-5">
              <div className="flex items-center gap-2">
                <Server
                  className="h-4 w-4 shrink-0"
                  style={{ color: "var(--action)" }}
                  aria-hidden="true"
                />
                <h3 className="text-base font-semibold">{t.headersSection.leakageTitle}</h3>
              </div>
              <p className="mt-1 text-xs" style={{ color: "var(--muted)" }}>
                {t.headersSection.leakageSubtitle}
              </p>

              <div className="mt-4 space-y-3">
                {report.completeness === "unscored" && report.leaks.length === 0 ? (
                  <div className="inset-panel rounded-md p-3.5 text-xs">
                    <StatusBadge status="unchecked" locale={locale} />
                  </div>
                ) : activeLeaks.length === 0 && report.leaks.length === 0 ? (
                  <div
                    className="inset-panel flex items-start gap-2.5 rounded-md p-3.5 text-xs border-l-4"
                    style={{ borderLeftColor: "var(--pass)" }}
                  >
                    <CheckCircle2
                      className="h-4 w-4 shrink-0 mt-0.5"
                      style={{ color: "var(--pass)" }}
                      aria-hidden="true"
                    />
                    <span style={{ color: "var(--text)" }}>
                      {t.headersSection.noLeaksDetected}
                    </span>
                  </div>
                ) : (
                  <>
                    {activeLeaks.length === 0 && (
                      <div
                        className="inset-panel flex items-start gap-2.5 rounded-md p-3.5 text-xs border-l-4"
                        style={{ borderLeftColor: "var(--pass)" }}
                      >
                        <CheckCircle2
                          className="h-4 w-4 shrink-0 mt-0.5"
                          style={{ color: "var(--pass)" }}
                          aria-hidden="true"
                        />
                        <span style={{ color: "var(--text)" }}>
                          {t.headersSection.noLeaksDetected}
                        </span>
                      </div>
                    )}
                    {report.leaks.map((leak, idx) => (
                      <div
                        key={`${leak.headerName}-${idx}`}
                        className="inset-panel rounded-md p-3.5 space-y-2"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-code text-xs font-semibold break-all">
                            {leak.rawEvidence}
                          </span>
                          <div className="flex flex-wrap items-center gap-1.5">
                            <SeverityPill severity={leak.severity} locale={locale} />
                            <StatusBadge status={leak.status} locale={locale} />
                          </div>
                        </div>
                        <p className="text-xs" style={{ color: "var(--muted)" }}>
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
                          className="inline-flex min-h-11 items-center gap-1 text-xs font-semibold hover:underline"
                          style={{ color: "var(--action)" }}
                        >
                          {leak.referenceLabel}
                          <ExternalLink className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                        </a>
                      </div>
                    ))}
                  </>
                )}
              </div>
            </section>

            {/* Cookies Card */}
            <section className="surface-panel rounded-lg p-5">
              <div className="flex items-center gap-2">
                <Cookie
                  className="h-4 w-4 shrink-0"
                  style={{ color: "var(--action)" }}
                  aria-hidden="true"
                />
                <h3 className="text-base font-semibold">{t.headersSection.cookiesTitle}</h3>
              </div>
              <p className="mt-1 text-xs" style={{ color: "var(--muted)" }}>
                {t.headersSection.cookiesSubtitle}
              </p>

              <div className="mt-4 space-y-3">
                {report.completeness === "unscored" && report.cookies.length === 0 ? (
                  <div className="inset-panel rounded-md p-3.5 text-xs">
                    <StatusBadge status="unchecked" locale={locale} />
                  </div>
                ) : report.cookies.length === 0 ? (
                  <div className="inset-panel flex items-start gap-2.5 rounded-md p-3.5 text-xs">
                    <CheckCircle2
                      className="h-4 w-4 shrink-0 mt-0.5"
                      style={{ color: "var(--pass)" }}
                      aria-hidden="true"
                    />
                    <span style={{ color: "var(--muted)" }}>
                      {t.headersSection.noCookiesDetected}
                    </span>
                  </div>
                ) : (
                  report.cookies.map((cookie, idx) => {
                    const localizedIssues =
                      locale === "id" ? cookie.issuesId : cookie.issues;
                    return (
                      <div
                        key={`${cookie.name}-${idx}`}
                        className="inset-panel rounded-md p-3.5 space-y-2"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-code text-xs font-bold break-all">
                            {cookie.name}
                          </span>
                          <div className="flex flex-wrap items-center gap-1.5">
                            <SeverityPill severity={cookie.severity} locale={locale} />
                            <StatusBadge status={cookie.status} locale={locale} />
                          </div>
                        </div>

                        <div
                          className="rounded p-2.5 font-code text-xs break-all border"
                          style={{
                            backgroundColor: "var(--surface)",
                            color: "var(--text)",
                            borderColor: "var(--border)",
                          }}
                        >
                          {cookie.rawEvidence}
                        </div>

                        {localizedIssues.length > 0 && (
                          <ul
                            className="list-disc pl-4 space-y-0.5 text-xs"
                            style={{ color: "var(--muted)" }}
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
                          className="inline-flex min-h-11 items-center gap-1 text-xs font-semibold hover:underline"
                          style={{ color: "var(--action)" }}
                        >
                          {cookie.referenceLabel}
                          <ExternalLink className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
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
          <section className="surface-panel rounded-lg p-5 sm:p-6">
            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
              <div>
                <h3 className="text-base font-semibold">{t.tlsSection.certInspectorTitle}</h3>
                <p className="mt-0.5 text-xs" style={{ color: "var(--muted)" }}>
                  {t.tlsSection.certInspectorSubtitle}
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <SeverityPill severity={report.tls.severity} locale={locale} />
                <StatusBadge status={report.tls.status} locale={locale} />
                {report.tls.available && (
                  <span
                    className="inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-semibold border"
                    style={{
                      backgroundColor: "var(--bg)",
                      color: report.tls.authorized ? "var(--pass)" : "var(--danger)",
                      borderColor: report.tls.authorized
                        ? "var(--pass)"
                        : "var(--danger)",
                    }}
                  >
                    {report.tls.authorized ? (
                      <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    ) : (
                      <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    )}
                    {report.tls.authorized
                      ? t.tlsSection.trustedCert
                      : t.tlsSection.untrustedCert}
                  </span>
                )}
              </div>
            </div>

            <div
              className="mt-4 rounded-md p-3 font-code text-xs break-all border"
              style={{
                backgroundColor: "var(--bg)",
                color: "var(--text)",
                borderColor: "var(--border)",
              }}
            >
              {report.tls.rawEvidence}
            </div>

            {!report.tls.available ? (
              <div
                className="mt-4 inset-panel rounded-md p-4 text-xs space-y-2 border-l-4"
                style={{
                  borderLeftColor:
                    report.tls.status === "unchecked"
                      ? "var(--border)"
                      : "var(--danger)",
                }}
              >
                <p style={{ color: "var(--text)" }}>
                  {locale === "id" ? report.tls.explanationId : report.tls.explanation}
                </p>
                <p className="font-medium" style={{ color: "var(--muted)" }}>
                  {t.findingFields.fixLabel}:{" "}
                  {locale === "id" ? report.tls.fixId : report.tls.fix}
                </p>
              </div>
            ) : (
              <div className="mt-5 space-y-5">
                {/* Validity Timeline Progress Bar */}
                <div className="inset-panel rounded-md p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="font-medium">{t.tlsSection.validityTimeline}</span>
                    <span className="font-semibold tabular-nums">
                      {report.tls.daysRemaining !== null
                        ? report.tls.isExpired
                          ? t.summary.expired
                          : `${report.tls.daysRemaining} ${t.summary.daysLeft} (${certLifespanPercent}%)`
                        : t.summary.notApplicable}
                    </span>
                  </div>
                  <div
                    className="mt-2.5 h-2 w-full overflow-hidden rounded-full border"
                    style={{
                      backgroundColor: "var(--surface)",
                      borderColor: "var(--border)",
                    }}
                  >
                    <div
                      className="h-full rounded-full transition-all"
                      style={{
                        width: `${certLifespanPercent}%`,
                        backgroundColor: report.tls.isExpired
                          ? "var(--danger)"
                          : report.tls.isExpiringSoon
                            ? "var(--warning)"
                            : "var(--pass)",
                      }}
                    />
                  </div>
                  <div
                    className="mt-2 flex flex-wrap justify-between gap-2 text-xs tabular-nums"
                    style={{ color: "var(--muted)" }}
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
                  <div className="inset-panel rounded-md p-3.5">
                    <div
                      className="text-[11px] font-semibold uppercase tracking-wider"
                      style={{ color: "var(--muted)" }}
                    >
                      {t.tlsSection.protocol}
                    </div>
                    <div className="mt-1 font-code text-sm font-semibold">
                      {report.tls.protocol ?? t.summary.notApplicable}
                    </div>
                  </div>

                  <div className="inset-panel rounded-md p-3.5">
                    <div
                      className="text-[11px] font-semibold uppercase tracking-wider"
                      style={{ color: "var(--muted)" }}
                    >
                      {t.tlsSection.cipherSuite}
                    </div>
                    <div className="mt-1 font-code text-xs font-semibold break-all">
                      {report.tls.cipherName ?? t.summary.notApplicable}
                    </div>
                  </div>

                  <div className="inset-panel rounded-md p-3.5">
                    <div
                      className="text-[11px] font-semibold uppercase tracking-wider"
                      style={{ color: "var(--muted)" }}
                    >
                      {t.tlsSection.httpToHttps}
                    </div>
                    <div className="mt-1 text-xs font-semibold">
                      {report.tls.httpToHttpsStatus === "unchecked" ? (
                        <span
                          className="inline-flex items-center gap-1"
                          style={{ color: "var(--muted)" }}
                        >
                          <HelpCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                          {t.status.unchecked}
                        </span>
                      ) : report.tls.redirectsHttpToHttps === true ? (
                        <span
                          className="inline-flex items-center gap-1"
                          style={{ color: "var(--pass)" }}
                        >
                          <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                          {t.tlsSection.enforced}
                        </span>
                      ) : report.tls.redirectsHttpToHttps === false ? (
                        <span
                          className="inline-flex items-center gap-1"
                          style={{ color: "var(--warning)" }}
                        >
                          <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                          {t.tlsSection.notEnforced}
                        </span>
                      ) : (
                        <span
                          className="inline-flex items-center gap-1"
                          style={{ color: "var(--muted)" }}
                        >
                          <Info className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                          {t.summary.notApplicable}
                        </span>
                      )}
                    </div>
                  </div>

                  <div className="inset-panel rounded-md p-3.5">
                    <div
                      className="text-[11px] font-semibold uppercase tracking-wider"
                      style={{ color: "var(--muted)" }}
                    >
                      {t.tlsSection.issuer}
                    </div>
                    <div className="mt-1 text-xs font-semibold break-words">
                      {report.tls.issuer ?? t.summary.notApplicable}
                    </div>
                  </div>

                  <div className="inset-panel rounded-md p-3.5">
                    <div
                      className="text-[11px] font-semibold uppercase tracking-wider"
                      style={{ color: "var(--muted)" }}
                    >
                      {t.tlsSection.subject}
                    </div>
                    <div className="mt-1 font-code text-xs font-semibold break-all">
                      {report.tls.subject ?? report.hostname}
                    </div>
                  </div>

                  <div className="inset-panel rounded-md p-3.5">
                    <div
                      className="text-[11px] font-semibold uppercase tracking-wider"
                      style={{ color: "var(--muted)" }}
                    >
                      {t.tlsSection.sanCount}
                    </div>
                    <div className="mt-1 text-xs font-semibold tabular-nums">
                      {report.tls.sanCount} SAN(s)
                    </div>
                    {report.tls.sanPreview.length > 0 && (
                      <div
                        className="mt-1 text-[11px] font-code break-all"
                        style={{ color: "var(--muted)" }}
                      >
                        {report.tls.sanPreview.slice(0, 3).join(", ")}
                        {report.tls.sanCount > 3 ? ` +${report.tls.sanCount - 3}` : ""}
                      </div>
                    )}
                  </div>
                </div>
              </div>
            )}

            <div className="mt-3">
              <a
                href={report.tls.referenceUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex min-h-11 items-center gap-1.5 text-xs font-semibold hover:underline"
                style={{ color: "var(--action)" }}
              >
                {t.findingFields.referenceLabel}: {report.tls.referenceLabel}
                <ExternalLink className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              </a>
            </div>
          </section>

          {/* DNS Security Section */}
          <section className="surface-panel rounded-lg p-5 sm:p-6">
            <h3 className="text-base font-semibold">
              {t.tlsSection.dnsTitle}{" "}
              <span
                className="font-code text-sm font-normal break-all"
                style={{ color: "var(--muted)" }}
              >
                ({report.dns.domain})
              </span>
            </h3>
            <p className="mt-0.5 text-xs" style={{ color: "var(--muted)" }}>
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
                  className="inset-panel rounded-md p-4 flex flex-col justify-between space-y-3"
                >
                  <div className="space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-code text-sm font-bold">{dnsItem.title}</span>
                      <DnsStatusBadge status={dnsItem.record.status} locale={locale} />
                    </div>
                    <div>
                      <SeverityPill severity={dnsItem.record.severity} locale={locale} />
                    </div>
                    <p
                      className="text-xs leading-relaxed"
                      style={{ color: "var(--muted)" }}
                    >
                      {dnsItem.desc}
                    </p>
                    <p className="text-xs font-medium">
                      {locale === "id" ? dnsItem.record.detailId : dnsItem.record.detail}
                    </p>
                    {dnsItem.record.status === "missing" && (
                      <p className="text-xs" style={{ color: "var(--muted)" }}>
                        <strong style={{ color: "var(--text)" }}>
                          {t.findingFields.fixLabel}:
                        </strong>{" "}
                        {locale === "id" ? dnsItem.record.fixId : dnsItem.record.fix}
                      </p>
                    )}
                  </div>

                  <div className="space-y-1.5">
                    <div
                      className="rounded p-2.5 font-code text-xs break-all max-h-28 overflow-y-auto border"
                      style={{
                        backgroundColor: "var(--surface)",
                        color:
                          dnsItem.record.records.length > 0
                            ? "var(--text)"
                            : "var(--muted)",
                        borderColor: "var(--border)",
                      }}
                    >
                      {dnsItem.record.rawEvidence}
                    </div>
                    <a
                      href={dnsItem.record.referenceUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex min-h-11 items-center gap-1 text-xs font-semibold hover:underline"
                      style={{ color: "var(--action)" }}
                    >
                      {dnsItem.record.referenceLabel}
                      <ExternalLink className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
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
        <section className="surface-panel rounded-lg p-5 sm:p-6 space-y-5">
          <div>
            <h3 className="text-base font-semibold">{t.fixesSection.title}</h3>
            <p className="mt-0.5 text-xs" style={{ color: "var(--muted)" }}>
              {t.fixesSection.subtitle}
            </p>
          </div>

          {report.completeness === "unscored" ? (
            <div className="inset-panel rounded-md p-5 text-xs" style={{ color: "var(--muted)" }}>
              {locale === "id" ? report.httpOutcomeReasonId : report.httpOutcomeReason}
            </div>
          ) : report.missingOrWeakCount === 0 ? (
            <div
              className="inset-panel flex items-center gap-3 rounded-md p-5 border-l-4"
              style={{ borderLeftColor: "var(--pass)" }}
            >
              <CheckCircle2
                className="h-6 w-6 shrink-0"
                style={{ color: "var(--pass)" }}
                aria-hidden="true"
              />
              <div>
                <div className="font-semibold text-sm" style={{ color: "var(--pass)" }}>
                  {t.fixesSection.allHeadersPassingTitle}
                </div>
                <div className="mt-0.5 text-xs" style={{ color: "var(--muted)" }}>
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
                  className="inset-panel flex items-start gap-2.5 rounded-md p-3.5 text-xs border-l-4"
                  style={{ borderLeftColor: "var(--action)" }}
                >
                  <Info
                    className="h-4 w-4 shrink-0 mt-0.5"
                    style={{ color: "var(--action)" }}
                    aria-hidden="true"
                  />
                  <span style={{ color: "var(--text)" }}>
                    {t.findingFields.cspReportOnlyNote}
                  </span>
                </div>
              )}

              {/* Targeted Headers Pills */}
              <div className="flex flex-wrap items-center gap-1.5 text-xs">
                <span className="font-medium" style={{ color: "var(--muted)" }}>
                  {t.fixesSection.targetingHeaders}
                </span>
                {report.fixes[selectedStack].targetedHeaders.map((hName) => (
                  <span
                    key={hName}
                    className="rounded px-2 py-0.5 font-code text-xs border"
                    style={{
                      backgroundColor: "var(--bg)",
                      color: "var(--action)",
                      borderColor: "var(--border)",
                    }}
                  >
                    {hName}
                  </span>
                ))}
              </div>

              {/* 8-Stack Selector Buttons (all >= 44px touch height, --border-strong boundaries) */}
              <div className="flex flex-wrap gap-2" role="group" aria-label="Target configuration stack">
                {FIX_STACK_ORDER.map((stackId) => {
                  const snippet = report.fixes[stackId];
                  const active = selectedStack === stackId;
                  return (
                    <button
                      key={stackId}
                      type="button"
                      aria-pressed={active}
                      onClick={() => setSelectedStack(stackId)}
                      className="inline-flex min-h-11 items-center rounded-md px-3.5 text-xs font-semibold transition cursor-pointer border"
                      style={{
                        backgroundColor: active ? "var(--action)" : "var(--bg)",
                        color: active ? "var(--action-fg)" : "var(--text)",
                        borderColor: active ? "var(--action)" : "var(--border-strong)",
                      }}
                    >
                      {snippet.label}
                    </button>
                  );
                })}
              </div>

              {/* Code Viewer Card */}
              <div
                className="overflow-hidden rounded-lg border"
                style={{
                  backgroundColor: "var(--bg)",
                  borderColor: "var(--border)",
                }}
              >
                <div
                  className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 border-b text-xs"
                  style={{
                    backgroundColor: "var(--surface)",
                    borderColor: "var(--border)",
                    color: "var(--muted)",
                  }}
                >
                  <span>
                    {t.fixesSection.configFileLabel}{" "}
                    <strong className="font-code" style={{ color: "var(--text)" }}>
                      {report.fixes[selectedStack].filename}
                    </strong>
                  </span>

                  <button
                    type="button"
                    onClick={handleCopyFix}
                    className="btn-action inline-flex min-h-11 items-center gap-1.5 rounded-md px-3.5 text-xs font-semibold transition cursor-pointer"
                  >
                    {copiedFix ? (
                      <>
                        <Check className="h-4 w-4 shrink-0" aria-hidden="true" />
                        {t.fixesSection.copiedCode}
                      </>
                    ) : (
                      <>
                        <Copy className="h-4 w-4 shrink-0" aria-hidden="true" />
                        {t.fixesSection.copyCode}
                      </>
                    )}
                  </button>
                </div>

                <pre
                  className="p-4 text-xs font-code leading-relaxed overflow-x-auto"
                  style={{ color: "var(--text)" }}
                >
                  <code>{report.fixes[selectedStack].code}</code>
                </pre>
              </div>
            </>
          )}
        </section>
      )}

      {/* TAB 4: Raw HTTP Response Headers */}
      {activeTab === "raw" && (
        <section className="surface-panel rounded-lg p-5 sm:p-6 space-y-4">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <h3 className="text-base font-semibold">{t.rawSection.title}</h3>
              <p className="mt-0.5 text-xs" style={{ color: "var(--muted)" }}>
                {t.rawSection.subtitle}
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => setRawSortAsc((prev) => !prev)}
                className="btn-surface inline-flex min-h-11 items-center gap-1.5 rounded-md px-3.5 text-xs font-semibold cursor-pointer"
              >
                <ArrowUpDown className="h-4 w-4 shrink-0" aria-hidden="true" />
                {rawSortAsc ? t.rawSection.sortAsc : t.rawSection.sortDesc}
              </button>

              <button
                type="button"
                onClick={handleCopyAllRaw}
                className="btn-surface inline-flex min-h-11 items-center gap-1.5 rounded-md px-3.5 text-xs font-semibold cursor-pointer"
              >
                {copiedRaw ? (
                  <>
                    <Check
                      className="h-4 w-4 shrink-0"
                      style={{ color: "var(--pass)" }}
                      aria-hidden="true"
                    />
                    {t.fixesSection.copiedCode}
                  </>
                ) : (
                  <>
                    <Download className="h-4 w-4 shrink-0" aria-hidden="true" />
                    {t.rawSection.copyRaw}
                  </>
                )}
              </button>
            </div>
          </div>

          <div className="relative">
            <Search
              className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2"
              style={{ color: "var(--muted)" }}
              aria-hidden="true"
            />
            <input
              type="text"
              value={rawSearch}
              onChange={(e) => setRawSearch(e.target.value)}
              placeholder={t.rawSection.searchPlaceholder}
              aria-label={t.rawSection.searchPlaceholder}
              className="control-field w-full min-h-11 rounded-md py-2.5 pl-10 pr-4 text-xs sm:text-sm transition"
            />
          </div>

          <div
            className="overflow-x-auto rounded-lg border"
            style={{ borderColor: "var(--border)" }}
          >
            <table className="w-full text-left text-xs">
              <thead
                style={{
                  backgroundColor: "var(--bg)",
                  color: "var(--muted)",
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
              <tbody className="divide-y font-code" style={{ borderColor: "var(--border)" }}>
                {filteredRawHeaders.length === 0 ? (
                  <tr>
                    <td
                      colSpan={2}
                      className="px-4 py-6 text-center font-sans"
                      style={{ color: "var(--muted)" }}
                    >
                      {t.rawSection.noMatch}
                    </td>
                  </tr>
                ) : (
                  filteredRawHeaders.map((entry, idx) => (
                    <tr
                      key={`${entry.name}-${idx}`}
                      style={{ borderColor: "var(--border)" }}
                    >
                      <td
                        className="px-4 py-2.5 font-semibold align-top break-all"
                        style={{ color: "var(--action)" }}
                      >
                        {entry.name}
                      </td>
                      <td
                        className="px-4 py-2.5 align-top break-all"
                        style={{ color: "var(--text)" }}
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
