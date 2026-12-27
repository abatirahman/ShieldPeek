"use client";

import React, { useMemo, useState } from "react";
import { AnimatePresence, motion, useReducedMotion } from "motion/react";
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
import { ScoreRing } from "@/components/ScoreRing";
import { FIX_STACK_ORDER, generateSmartFixes } from "@/lib/audit/fixes";
import { generateJsonReport, generateMarkdownReport } from "@/lib/audit/export";
import { toReportOnlyCsp } from "@/lib/audit/scoring";
import { localizeEvidence } from "@/lib/i18n/evidence";
import type {
  AuditFinding,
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

export function getGradePalette(
  grade: LetterGrade | null,
  completeness: ScanCompleteness = "complete"
): {
  border: string;
  text: string;
} {
  if (completeness !== "complete" || grade === null) {
    return { border: "var(--warning)", text: "var(--warning)" };
  }
  if (grade === "A+" || grade === "A") {
    return { border: "var(--pass)", text: "var(--pass)" };
  }
  if (grade === "B") {
    return { border: "var(--primary)", text: "var(--primary)" };
  }
  if (grade === "C") {
    return { border: "var(--warning)", text: "var(--warning)" };
  }
  return { border: "var(--danger)", text: "var(--danger)" };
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

export function CategoryChip({
  category,
  label,
}: {
  category: "headers" | "tls" | "dns" | "cookies" | "leaks" | "fixes";
  label: string;
}) {
  const styles: Record<
    "headers" | "tls" | "dns" | "cookies" | "leaks" | "fixes",
    { bg: string; fg: string; Icon: React.ComponentType<{ className?: string }> }
  > = {
    headers: { bg: "var(--primary)", fg: "#FFFFFF", Icon: ShieldCheck },
    tls: { bg: "var(--teal)", fg: "#1B1B3A", Icon: Lock },
    dns: { bg: "var(--sun)", fg: "#1B1B3A", Icon: Globe },
    cookies: { bg: "var(--coral)", fg: "#1B1B3A", Icon: Cookie },
    leaks: { bg: "var(--coral)", fg: "#1B1B3A", Icon: Server },
    fixes: { bg: "var(--primary)", fg: "#FFFFFF", Icon: Wrench },
  };
  const cfg = styles[category];
  const Icon = cfg.Icon;

  return (
    <span
      className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-bold tracking-wide shrink-0"
      style={{ backgroundColor: cfg.bg, color: cfg.fg }}
    >
      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      {label}
    </span>
  );
}

export function StatusBadge({ status, locale }: { status: AuditStatus; locale: Locale }) {
  const t = translations[locale];
  if (status === "pass") {
    return (
      <span
        className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-bold tracking-wide border shrink-0"
        style={{
          backgroundColor: "var(--surface)",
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
        className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-bold tracking-wide border shrink-0"
        style={{
          backgroundColor: "var(--surface)",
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
        className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-bold tracking-wide border shrink-0"
        style={{
          backgroundColor: "var(--surface)",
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
      className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-bold tracking-wide border shrink-0"
      style={{
        backgroundColor: "var(--surface)",
        color: "var(--danger)",
        borderColor: "var(--danger)",
      }}
    >
      <XCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      {t.status.fail}
    </span>
  );
}

function SeverityPill({
  severity,
  status,
  locale,
}: {
  severity: FindingSeverity;
  status?: AuditStatus;
  locale: Locale;
}) {
  // Hide "Severity: Info" on passing items
  if (status === "pass" && severity === "info") {
    return null;
  }

  const t = translations[locale];
  const label = t.severity[severity];

  if (severity === "high") {
    return (
      <span
        className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-bold uppercase tracking-wide border"
        style={{
          backgroundColor: "var(--surface)",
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
        className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-bold uppercase tracking-wide border"
        style={{
          backgroundColor: "var(--surface)",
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
        className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-bold uppercase tracking-wide border"
        style={{
          backgroundColor: "var(--surface)",
          color: "var(--primary)",
          borderColor: "var(--primary)",
        }}
      >
        <Info className="h-3 w-3 shrink-0" aria-hidden="true" />
        {t.severity.label}: {label}
      </span>
    );
  }

  return (
    <span
      className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-bold uppercase tracking-wide border"
      style={{
        backgroundColor: "var(--surface)",
        color: "var(--muted)",
        borderColor: "var(--border-strong)",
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
        className="inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-xs font-bold border"
        style={{
          backgroundColor: "var(--surface)",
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
        className="inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-xs font-bold border"
        style={{
          backgroundColor: "var(--surface)",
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
      className="inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-xs font-bold border"
      style={{
        backgroundColor: "var(--surface)",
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

export function ReportView({ report, locale, shareUrl }: ReportViewProps) {
  const t = translations[locale];
  const prefersReduced = useReducedMotion();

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
  const [cspMode, setCspMode] = useState<"report-only" | "enforce">("report-only");
  const [hstsIncludeSubDomains, setHstsIncludeSubDomains] = useState(false);
  const [hstsPreload, setHstsPreload] = useState(false);
  const [showAllPriorityFixes, setShowAllPriorityFixes] = useState(false);
  const [showRawHeaders, setShowRawHeaders] = useState(false);
  const [copiedShare, setCopiedShare] = useState(false);
  const [copiedFix, setCopiedFix] = useState(false);
  const [copiedRaw, setCopiedRaw] = useState(false);
  const [copiedHeaderKey, setCopiedHeaderKey] = useState<string | null>(null);
  const [rawSearch, setRawSearch] = useState("");
  const [rawSortAsc, setRawSortAsc] = useState(true);

  const passedCount = report.headers.filter((h) => h.status === "pass").length;
  const activeLeaks = report.leaks.filter((l) => l.status !== "pass");
  const localizedUnchecked =
    locale === "id" ? report.uncheckedItemsId : report.uncheckedItems;

  const priorityFindings = useMemo<AuditFinding[]>(() => {
    return report.findings.filter(
      (f) => f.status === "fail" || f.status === "warn"
    );
  }, [report.findings]);

  const visiblePriorityFindings = showAllPriorityFixes
    ? priorityFindings
    : priorityFindings.slice(0, 3);

  const dynamicFixes = useMemo(
    () =>
      generateSmartFixes(report.headers, {
        cspMode,
        hstsIncludeSubDomains,
        hstsPreload,
      }),
    [report.headers, cspMode, hstsIncludeSubDomains, hstsPreload]
  );

  const hasCspIssue = report.headers.some(
    (h) => h.key === "content-security-policy" && (h.status === "fail" || h.status === "warn")
  );
  const hasHstsIssue = report.headers.some(
    (h) => h.key === "strict-transport-security" && (h.status === "fail" || h.status === "warn")
  );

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
    const snippet = dynamicFixes[selectedStack];
    if (!snippet) return;
    await navigator.clipboard.writeText(snippet.code);
    setCopiedFix(true);
    setTimeout(() => setCopiedFix(false), 2000);
  };

  const handleJumpToDetail = (finding: AuditFinding) => {
    if (finding.id.startsWith("header:")) {
      const headerKey = finding.id.slice("header:".length);
      setExpandedHeaders((prev) => ({ ...prev, [headerKey]: true }));
      const el = document.getElementById(`detail-header-${headerKey}`);
      el?.scrollIntoView({ behavior: prefersReduced ? "auto" : "smooth", block: "start" });
      return;
    }
    const sectionEl = document.getElementById(`detail-category-${finding.category}`);
    sectionEl?.scrollIntoView({ behavior: prefersReduced ? "auto" : "smooth", block: "start" });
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

  const categoryLabel = (cat: AuditFinding["category"]) => {
    if (cat === "headers") return t.resultSections.headersCategory;
    if (cat === "tls") return t.resultSections.tlsCategory;
    if (cat === "dns") return t.resultSections.dnsCategory;
    if (cat === "leaks") return t.resultSections.serverLeaksCategory;
    return t.resultSections.cookiesCategory;
  };

  return (
    <div className="space-y-8">
      {/* 1. SCORE & SUMMARY */}
      <motion.section
        initial={prefersReduced ? false : { opacity: 0, y: 12 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: prefersReduced ? 0 : 0.25 }}
        className="surface-panel rounded-2xl p-5 sm:p-7 shadow-sm"
      >
        <div className="flex flex-col gap-6 lg:flex-row lg:items-center lg:justify-between">
          {/* Left: Score Ring + Target Info */}
          <div className="flex flex-col gap-5 sm:flex-row sm:items-center min-w-0">
            <ScoreRing
              score={report.score}
              grade={report.grade}
              completeness={report.completeness}
              provisional={report.scoreIsProvisional}
              incompleteLabel={t.summary.incompleteBadge}
              unscoredLabel={t.summary.unscoredBadge}
              provisionalLabel={t.summary.provisionalBadge}
            />

            <div className="min-w-0 space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <span
                  className="text-xs font-bold uppercase tracking-wider"
                  style={{ color: "var(--muted)" }}
                >
                  {t.summary.executiveSummary}
                </span>
                <span
                  className="rounded-full px-2.5 py-0.5 text-xs font-semibold tabular-nums border"
                  style={{
                    backgroundColor: "var(--bg)",
                    color: "var(--text)",
                    borderColor: "var(--border-strong)",
                  }}
                >
                  {report.statusCode !== null
                    ? `HTTP ${report.statusCode}`
                    : t.summary.noHttpStatus}
                </span>
                {report.completeness !== "unscored" && (
                  <span
                    className="inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-xs font-bold tabular-nums border"
                    style={{
                      backgroundColor: "var(--surface)",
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

              <h2 className="break-all text-xl sm:text-2xl font-extrabold tracking-tight">
                {report.hostname}
              </h2>

              <div
                className="flex flex-wrap items-center gap-x-3.5 gap-y-1 text-xs"
                style={{ color: "var(--muted)" }}
              >
                <a
                  href={report.finalUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex min-h-11 items-center gap-1.5 py-1.5 font-code font-medium hover:underline break-all"
                  style={{ color: "var(--primary)" }}
                >
                  <span>{report.finalUrl}</span>
                  <ExternalLink className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                </a>
                <span>
                  {report.redirects.length > 0
                    ? `${report.redirects.length} ${t.summary.redirectsFollowed}`
                    : t.summary.directConnection}
                </span>
                <span className="tabular-nums">
                  {t.summary.scannedAtLabel}: {formattedScanTime}
                </span>
              </div>
            </div>
          </div>

          {/* Right: Share & Export Actions (>= 44px touch targets) */}
          <div className="flex flex-wrap items-center gap-2">
            <motion.button
              type="button"
              whileTap={prefersReduced ? undefined : { scale: 0.97 }}
              onClick={handleCopyShareLink}
              className="btn-surface inline-flex min-h-11 items-center gap-1.5 rounded-xl px-4 text-xs font-bold transition cursor-pointer"
            >
              <AnimatePresence mode="wait" initial={false}>
                {copiedShare ? (
                  <motion.span
                    key="copied-share"
                    initial={prefersReduced ? false : { opacity: 0, scale: 0.9 }}
                    animate={{ opacity: 1, scale: 1 }}
                    exit={prefersReduced ? undefined : { opacity: 0 }}
                    transition={{ duration: 0.15 }}
                    className="inline-flex items-center gap-1.5"
                    style={{ color: "var(--pass)" }}
                  >
                    <Check className="h-4 w-4 shrink-0" aria-hidden="true" />
                    {t.summary.copiedLink}
                  </motion.span>
                ) : (
                  <motion.span
                    key="copy-share"
                    initial={prefersReduced ? false : { opacity: 0 }}
                    animate={{ opacity: 1 }}
                    exit={prefersReduced ? undefined : { opacity: 0 }}
                    transition={{ duration: 0.15 }}
                    className="inline-flex items-center gap-1.5"
                  >
                    <Share2 className="h-4 w-4 shrink-0" aria-hidden="true" />
                    {t.summary.copyShareLink}
                  </motion.span>
                )}
              </AnimatePresence>
            </motion.button>

            <motion.button
              type="button"
              whileTap={prefersReduced ? undefined : { scale: 0.97 }}
              onClick={handleExportMd}
              className="btn-surface inline-flex min-h-11 items-center gap-1.5 rounded-xl px-4 text-xs font-bold transition cursor-pointer"
            >
              <FileText
                className="h-4 w-4 shrink-0"
                style={{ color: "var(--primary)" }}
                aria-hidden="true"
              />
              {t.summary.exportMd}
            </motion.button>

            <motion.button
              type="button"
              whileTap={prefersReduced ? undefined : { scale: 0.97 }}
              onClick={handleExportJson}
              className="btn-surface inline-flex min-h-11 items-center gap-1.5 rounded-xl px-4 text-xs font-bold transition cursor-pointer"
            >
              <FileJson
                className="h-4 w-4 shrink-0"
                style={{ color: "var(--primary)" }}
                aria-hidden="true"
              />
              {t.summary.exportJson}
            </motion.button>
          </div>
        </div>

        {/* Incomplete / Unscored Notice Banner */}
        {report.completeness !== "complete" && localizedUnchecked.length > 0 && (
          <div
            className="mt-5 inset-panel rounded-xl p-4 text-xs space-y-1.5 border-l-4"
            style={{ borderLeftColor: "var(--warning)" }}
            role="status"
          >
            <div
              className="font-bold flex items-center gap-1.5"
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
        <div className="mt-6 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div className="inset-panel rounded-xl p-3.5">
            <div
              className="flex items-center gap-1.5 text-xs font-semibold"
              style={{ color: "var(--muted)" }}
            >
              <ShieldCheck
                className="h-4 w-4 shrink-0"
                style={{ color: "var(--primary)" }}
                aria-hidden="true"
              />
              {t.summary.securityScore}
            </div>
            <div className="mt-1.5 flex flex-wrap items-center gap-2">
              {report.score !== null ? (
                <>
                  <span className="text-lg font-extrabold tabular-nums">
                    {report.score}/100
                  </span>
                  {report.scoreIsProvisional && (
                    <span
                      className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-bold border"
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
                </>
              ) : (
                <span className="inline-flex items-center gap-1 text-sm font-bold">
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

          <div className="inset-panel rounded-xl p-3.5">
            <div
              className="flex items-center gap-1.5 text-xs font-semibold"
              style={{ color: "var(--muted)" }}
            >
              <Clock
                className="h-4 w-4 shrink-0"
                style={{ color: "var(--primary)" }}
                aria-hidden="true"
              />
              {t.summary.responseTime}
            </div>
            <div className="mt-1.5 text-lg font-extrabold tabular-nums">
              {report.responseTimeMs} ms
            </div>
          </div>

          <div className="inset-panel rounded-xl p-3.5">
            <div
              className="flex items-center gap-1.5 text-xs font-semibold"
              style={{ color: "var(--muted)" }}
            >
              <Lock
                className="h-4 w-4 shrink-0"
                style={{ color: "var(--primary)" }}
                aria-hidden="true"
              />
              {t.summary.tlsProtocol}
            </div>
            <div className="mt-1.5 break-words text-base font-bold font-code">
              {report.tls.available && report.tls.protocol
                ? report.tls.protocol
                : report.tls.status === "unchecked"
                  ? t.status.unchecked
                  : t.summary.notApplicable}
            </div>
          </div>

          <div className="inset-panel rounded-xl p-3.5">
            <div
              className="flex items-center gap-1.5 text-xs font-semibold"
              style={{ color: "var(--muted)" }}
            >
              <Globe
                className="h-4 w-4 shrink-0"
                style={{ color: "var(--primary)" }}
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

        <p
          className="mt-4 text-xs leading-relaxed"
          style={{ color: "var(--muted)" }}
        >
          {t.summary.scoreScopeNote}
        </p>
      </motion.section>

      {/* 2. PRIORITY FIXES */}
      <section className="surface-panel rounded-2xl p-5 sm:p-7 space-y-4 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-lg font-extrabold tracking-tight">
              {t.resultSections.priorityFixesTitle}
            </h3>
            <p className="mt-0.5 text-xs sm:text-sm" style={{ color: "var(--muted)" }}>
              {t.resultSections.priorityFixesSubtitle}
            </p>
          </div>
          <span
            className="rounded-full px-3 py-1 text-xs font-bold tabular-nums border"
            style={{
              backgroundColor: "var(--bg)",
              color: "var(--text)",
              borderColor: "var(--border-strong)",
            }}
          >
            {priorityFindings.length}
          </span>
        </div>

        {priorityFindings.length === 0 ? (
          <div
            className="inset-panel flex items-center gap-3 rounded-xl p-4 text-xs sm:text-sm border-l-4"
            style={{ borderLeftColor: "var(--pass)" }}
          >
            <CheckCircle2
              className="h-5 w-5 shrink-0"
              style={{ color: "var(--pass)" }}
              aria-hidden="true"
            />
            <span className="font-medium">{t.resultSections.noPriorityFixes}</span>
          </div>
        ) : (
          <div className="space-y-3">
            <div className="divide-y rounded-xl border overflow-hidden" style={{ borderColor: "var(--border)" }}>
              {visiblePriorityFindings.map((finding, idx) => (
                <motion.div
                  key={finding.id}
                  initial={prefersReduced ? false : { opacity: 0, y: 6 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{
                    duration: prefersReduced ? 0 : 0.18,
                    delay: prefersReduced ? 0 : Math.min(idx * 0.03, 0.15),
                  }}
                  className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 px-4 py-3"
                  style={{ backgroundColor: "var(--bg)", borderColor: "var(--border)" }}
                >
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <CategoryChip
                        category={finding.category}
                        label={categoryLabel(finding.category)}
                      />
                      <SeverityPill
                        severity={finding.severity}
                        status={finding.status}
                        locale={locale}
                      />
                      <StatusBadge status={finding.status} locale={locale} />
                      <span className="font-code text-xs sm:text-sm font-bold break-all">
                        {locale === "id" ? finding.titleId : finding.title}
                      </span>
                    </div>
                    <p className="text-xs leading-relaxed" style={{ color: "var(--muted)" }}>
                      {locale === "id" ? finding.explanationId : finding.explanation}
                    </p>
                  </div>

                  <button
                    type="button"
                    onClick={() => handleJumpToDetail(finding)}
                    className="btn-surface inline-flex min-h-11 items-center gap-1 rounded-xl px-3.5 text-xs font-bold shrink-0 self-start sm:self-center cursor-pointer"
                  >
                    <span>{t.resultSections.viewDetail}</span>
                    <ChevronRight className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  </button>
                </motion.div>
              ))}
            </div>

            {priorityFindings.length > 3 && (
              <div>
                <button
                  type="button"
                  onClick={() => setShowAllPriorityFixes((prev) => !prev)}
                  className="btn-surface inline-flex min-h-11 items-center gap-1.5 rounded-xl px-4 text-xs font-bold cursor-pointer"
                >
                  {showAllPriorityFixes
                    ? t.resultSections.showTopFixes
                    : `${t.resultSections.showAllFixes} (${priorityFindings.length})`}
                </button>
              </div>
            )}
          </div>
        )}
      </section>

      {/* 3. CATEGORY DETAILS */}
      <section className="space-y-6">
        <div className="px-1">
          <h3 className="text-lg font-extrabold tracking-tight">
            {t.resultSections.categoryDetailsTitle}
          </h3>
          <p className="mt-0.5 text-xs sm:text-sm" style={{ color: "var(--muted)" }}>
            {t.resultSections.categoryDetailsSubtitle}
          </p>
        </div>

        {/* Category 1: HTTP Security Headers (Primary #4F2BD9) */}
        <div className="surface-panel rounded-2xl overflow-hidden shadow-sm">
          <div
            className="p-5 border-b flex flex-wrap items-center justify-between gap-3"
            style={{ borderColor: "var(--border)" }}
          >
            <div className="space-y-1">
              <CategoryChip category="headers" label={t.resultSections.headersCategory} />
              <h4 className="text-base font-bold pt-1">
                {t.headersSection.coreHeadersTitle}
              </h4>
              <p className="text-xs" style={{ color: "var(--muted)" }}>
                {t.headersSection.coreHeadersSubtitle}
              </p>
            </div>
          </div>

          <div className="divide-y" style={{ borderColor: "var(--border)" }}>
            {report.headers.map((item) => {
              const isOpen = Boolean(expandedHeaders[item.key]);
              const detail = t.headerDetails[item.key];
              const localizedFinding = locale === "id" ? item.findingId : item.finding;
              const localizedFix = locale === "id" ? item.fixId : item.fix;

              return (
                <div
                  key={item.key}
                  id={`detail-header-${item.key}`}
                  style={{ borderColor: "var(--border)" }}
                >
                  <button
                    type="button"
                    aria-expanded={isOpen}
                    onClick={() => toggleHeaderRow(item.key)}
                    className="focus-inset flex w-full min-h-14 flex-col sm:flex-row sm:items-center justify-between gap-2.5 sm:gap-3 p-4 sm:px-5 text-left transition cursor-pointer hover:bg-[#FFF8EC]/60"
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
                          className="sm:hidden text-xs font-bold tabular-nums rounded-full px-2.5 py-1 border"
                          style={{
                            backgroundColor: "var(--bg)",
                            color: "var(--muted)",
                            borderColor: "var(--border-strong)",
                          }}
                        >
                          {item.status === "unchecked"
                            ? "—"
                            : `${item.score}/${item.maxScore} ${t.headersSection.points}`}
                        </span>
                      </div>

                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-code text-sm font-bold break-all">
                            {item.headerName}
                          </span>
                          <SeverityPill
                            severity={item.severity}
                            status={item.status}
                            locale={locale}
                          />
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
                        className="text-xs font-bold tabular-nums rounded-full px-2.5 py-1 border"
                        style={{
                          backgroundColor: "var(--bg)",
                          color: "var(--muted)",
                          borderColor: "var(--border-strong)",
                        }}
                      >
                        {item.status === "unchecked"
                          ? "—"
                          : `${item.score}/${item.maxScore} ${t.headersSection.points}`}
                      </span>
                    </div>
                  </button>

                  <AnimatePresence initial={false}>
                    {isOpen && (
                      <motion.div
                        key="drawer"
                        initial={prefersReduced ? false : { opacity: 0, height: 0 }}
                        animate={{ opacity: 1, height: "auto" }}
                        exit={prefersReduced ? undefined : { opacity: 0, height: 0 }}
                        transition={{ duration: prefersReduced ? 0 : 0.2, ease: "easeOut" }}
                        className="overflow-hidden"
                      >
                        <div
                          className="px-4 sm:px-5 pb-5 pt-4 space-y-4 text-xs border-t"
                          style={{
                            backgroundColor: "var(--bg)",
                            borderColor: "var(--border)",
                          }}
                        >
                          <div className="grid gap-3 md:grid-cols-2">
                            <div>
                              <div
                                className="font-bold uppercase tracking-wider text-[11px]"
                                style={{ color: "var(--muted)" }}
                              >
                                {t.headersSection.prevents}
                              </div>
                              <div className="mt-1 font-semibold text-sm">
                                {detail.attackVector}
                              </div>
                            </div>
                            <div>
                              <div
                                className="font-bold uppercase tracking-wider text-[11px]"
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
                              className="font-bold uppercase tracking-wider text-[11px]"
                              style={{ color: "var(--muted)" }}
                            >
                              {t.findingFields.rawEvidence}
                            </div>
                            <div
                              className="mt-1.5 rounded-lg p-3 font-code text-xs break-all border"
                              style={{
                                backgroundColor: "var(--surface)",
                                color: item.value ? "var(--text)" : "var(--muted)",
                                borderColor: "var(--border)",
                              }}
                            >
                              {localizeEvidence(item.rawEvidence, locale)}
                            </div>
                          </div>

                          <div>
                            <div
                              className="font-bold uppercase tracking-wider text-[11px]"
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
                                className="font-bold uppercase tracking-wider text-[11px]"
                                style={{ color: "var(--muted)" }}
                              >
                                {t.headersSection.recommendedValue}
                              </span>
                              <motion.button
                                type="button"
                                whileTap={prefersReduced ? undefined : { scale: 0.97 }}
                                onClick={async () => {
                                  const copyText =
                                    item.key === "content-security-policy"
                                      ? `Content-Security-Policy-Report-Only: ${toReportOnlyCsp(item.recommendedValue)}`
                                      : `${item.headerName}: ${item.recommendedValue}`;
                                  await navigator.clipboard.writeText(copyText);
                                  setCopiedHeaderKey(item.key);
                                  setTimeout(() => setCopiedHeaderKey(null), 1500);
                                }}
                                className="btn-surface inline-flex min-h-11 items-center gap-1.5 rounded-xl px-3.5 text-xs font-bold cursor-pointer"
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
                              </motion.button>
                            </div>
                            <div
                              className="mt-1.5 rounded-lg p-3 font-code text-xs break-all border"
                              style={{
                                backgroundColor: "var(--surface)",
                                color: "var(--text)",
                                borderColor: "var(--border)",
                              }}
                            >
                              {item.key === "content-security-policy"
                                ? `Content-Security-Policy-Report-Only: ${toReportOnlyCsp(item.recommendedValue)}`
                                : `${item.headerName}: ${item.recommendedValue}`}
                            </div>
                          </div>

                          <div>
                            <a
                              href={item.referenceUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex min-h-11 items-center gap-1.5 text-xs font-bold hover:underline"
                              style={{ color: "var(--primary)" }}
                            >
                              {t.findingFields.referenceLabel}: {item.referenceLabel}
                              <ExternalLink className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                            </a>
                          </div>
                        </div>
                      </motion.div>
                    )}
                  </AnimatePresence>
                </div>
              );
            })}
          </div>
        </div>

        {/* Category 2: Cookies & Server Info Leakage (Coral #FF6B4A) */}
        <div className="grid gap-6 lg:grid-cols-2">
          <div id="detail-category-leaks" className="surface-panel rounded-2xl p-5 space-y-3 shadow-sm">
            <CategoryChip category="leaks" label={t.resultSections.serverLeaksCategory} />
            <div>
              <h4 className="text-base font-bold">{t.headersSection.leakageTitle}</h4>
              <p className="mt-0.5 text-xs" style={{ color: "var(--muted)" }}>
                {t.headersSection.leakageSubtitle}
              </p>
            </div>

            <div className="space-y-3">
              {report.completeness === "unscored" && report.leaks.length === 0 ? (
                <div className="inset-panel rounded-xl p-3.5 text-xs">
                  <StatusBadge status="unchecked" locale={locale} />
                </div>
              ) : activeLeaks.length === 0 && report.leaks.length === 0 ? (
                <div
                  className="inset-panel flex items-start gap-2.5 rounded-xl p-3.5 text-xs border-l-4"
                  style={{ borderLeftColor: "var(--pass)" }}
                >
                  <CheckCircle2
                    className="h-4 w-4 shrink-0 mt-0.5"
                    style={{ color: "var(--pass)" }}
                    aria-hidden="true"
                  />
                  <span>{t.headersSection.noLeaksDetected}</span>
                </div>
              ) : (
                <>
                  {activeLeaks.length === 0 && (
                    <div
                      className="inset-panel flex items-start gap-2.5 rounded-xl p-3.5 text-xs border-l-4"
                      style={{ borderLeftColor: "var(--pass)" }}
                    >
                      <CheckCircle2
                        className="h-4 w-4 shrink-0 mt-0.5"
                        style={{ color: "var(--pass)" }}
                        aria-hidden="true"
                      />
                      <span>{t.headersSection.noLeaksDetected}</span>
                    </div>
                  )}
                  {report.leaks.map((leak, idx) => (
                    <div
                      key={`${leak.headerName}-${idx}`}
                      className="inset-panel rounded-xl p-3.5 space-y-2"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-code text-xs font-bold break-all">
                          {localizeEvidence(leak.rawEvidence, locale)}
                        </span>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <SeverityPill
                            severity={leak.severity}
                            status={leak.status}
                            locale={locale}
                          />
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
                        className="inline-flex min-h-11 items-center gap-1 text-xs font-bold hover:underline"
                        style={{ color: "var(--primary)" }}
                      >
                        {leak.referenceLabel}
                        <ExternalLink className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      </a>
                    </div>
                  ))}
                </>
              )}
            </div>
          </div>

          <div id="detail-category-cookies" className="surface-panel rounded-2xl p-5 space-y-3 shadow-sm">
            <CategoryChip category="cookies" label={t.resultSections.cookiesCategory} />
            <div>
              <h4 className="text-base font-bold">{t.headersSection.cookiesTitle}</h4>
              <p className="mt-0.5 text-xs" style={{ color: "var(--muted)" }}>
                {t.headersSection.cookiesSubtitle}
              </p>
            </div>

            <div className="space-y-3">
              {report.completeness === "unscored" && report.cookies.length === 0 ? (
                <div className="inset-panel rounded-xl p-3.5 text-xs">
                  <StatusBadge status="unchecked" locale={locale} />
                </div>
              ) : report.cookies.length === 0 ? (
                <div className="inset-panel flex items-start gap-2.5 rounded-xl p-3.5 text-xs">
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
                      className="inset-panel rounded-xl p-3.5 space-y-2"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-code text-xs font-bold break-all">
                          {cookie.name}
                        </span>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <SeverityPill
                            severity={cookie.severity}
                            status={cookie.status}
                            locale={locale}
                          />
                          <StatusBadge status={cookie.status} locale={locale} />
                        </div>
                      </div>

                      <div
                        className="rounded-lg p-2.5 font-code text-xs break-all border"
                        style={{
                          backgroundColor: "var(--surface)",
                          color: "var(--text)",
                          borderColor: "var(--border)",
                        }}
                      >
                        {localizeEvidence(cookie.rawEvidence, locale)}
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
                        className="inline-flex min-h-11 items-center gap-1 text-xs font-bold hover:underline"
                        style={{ color: "var(--primary)" }}
                      >
                        {cookie.referenceLabel}
                        <ExternalLink className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      </a>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </div>

        {/* Category 3: SSL / TLS (Teal #0FB5A6) */}
        <div id="detail-category-tls" className="surface-panel rounded-2xl p-5 sm:p-6 space-y-4 shadow-sm">
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <div className="space-y-1.5">
              <CategoryChip category="tls" label={t.resultSections.tlsCategory} />
              <h4 className="text-base font-bold pt-0.5">
                {t.tlsSection.certInspectorTitle}
              </h4>
              <p className="text-xs" style={{ color: "var(--muted)" }}>
                {t.tlsSection.certInspectorSubtitle}
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <SeverityPill
                severity={report.tls.severity}
                status={report.tls.status}
                locale={locale}
              />
              <StatusBadge status={report.tls.status} locale={locale} />
              {report.tls.available && (
                <span
                  className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-bold border"
                  style={{
                    backgroundColor: "var(--surface)",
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
            className="rounded-lg p-3 font-code text-xs break-all border"
            style={{
              backgroundColor: "var(--bg)",
              color: "var(--text)",
              borderColor: "var(--border)",
            }}
          >
            {localizeEvidence(report.tls.rawEvidence, locale)}
          </div>

          {!report.tls.available ? (
            <div
              className="inset-panel rounded-xl p-4 text-xs space-y-2 border-l-4"
              style={{
                borderLeftColor:
                  report.tls.status === "unchecked"
                    ? "var(--border-strong)"
                    : "var(--danger)",
              }}
            >
              <p>{locale === "id" ? report.tls.explanationId : report.tls.explanation}</p>
              <p className="font-medium" style={{ color: "var(--muted)" }}>
                {t.findingFields.fixLabel}:{" "}
                {locale === "id" ? report.tls.fixId : report.tls.fix}
              </p>
            </div>
          ) : (
            <div className="space-y-4">
              <div className="inset-panel rounded-xl p-4">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="font-bold">{t.tlsSection.validityTimeline}</span>
                  <span className="font-bold tabular-nums">
                    {report.tls.daysRemaining !== null
                      ? report.tls.isExpired
                        ? t.summary.expired
                        : `${report.tls.daysRemaining} ${t.summary.daysLeft} (${certLifespanPercent}%)`
                      : t.summary.notApplicable}
                  </span>
                </div>
                <div
                  className="mt-2.5 h-2.5 w-full overflow-hidden rounded-full border"
                  style={{
                    backgroundColor: "var(--surface)",
                    borderColor: "var(--border-strong)",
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

              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                <div className="inset-panel rounded-xl p-3.5">
                  <div
                    className="text-[11px] font-bold uppercase tracking-wider"
                    style={{ color: "var(--muted)" }}
                  >
                    {t.tlsSection.protocol}
                  </div>
                  <div className="mt-1 font-code text-sm font-bold">
                    {report.tls.protocol ?? t.summary.notApplicable}
                  </div>
                </div>

                <div className="inset-panel rounded-xl p-3.5">
                  <div
                    className="text-[11px] font-bold uppercase tracking-wider"
                    style={{ color: "var(--muted)" }}
                  >
                    {t.tlsSection.cipherSuite}
                  </div>
                  <div className="mt-1 font-code text-xs font-bold break-all">
                    {report.tls.cipherName ?? t.summary.notApplicable}
                  </div>
                </div>

                <div className="inset-panel rounded-xl p-3.5">
                  <div
                    className="text-[11px] font-bold uppercase tracking-wider"
                    style={{ color: "var(--muted)" }}
                  >
                    {t.tlsSection.httpToHttps}
                  </div>
                  <div className="mt-1 text-xs font-bold">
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

                <div className="inset-panel rounded-xl p-3.5">
                  <div
                    className="text-[11px] font-bold uppercase tracking-wider"
                    style={{ color: "var(--muted)" }}
                  >
                    {t.tlsSection.issuer}
                  </div>
                  <div className="mt-1 text-xs font-bold break-words">
                    {report.tls.issuer ?? t.summary.notApplicable}
                  </div>
                </div>

                <div className="inset-panel rounded-xl p-3.5">
                  <div
                    className="text-[11px] font-bold uppercase tracking-wider"
                    style={{ color: "var(--muted)" }}
                  >
                    {t.tlsSection.subject}
                  </div>
                  <div className="mt-1 font-code text-xs font-bold break-all">
                    {report.tls.subject ?? report.hostname}
                  </div>
                </div>

                <div className="inset-panel rounded-xl p-3.5">
                  <div
                    className="text-[11px] font-bold uppercase tracking-wider"
                    style={{ color: "var(--muted)" }}
                  >
                    {t.tlsSection.sanCount}
                  </div>
                  <div className="mt-1 text-xs font-bold tabular-nums">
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

          <div>
            <a
              href={report.tls.referenceUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex min-h-11 items-center gap-1.5 text-xs font-bold hover:underline"
              style={{ color: "var(--primary)" }}
            >
              {t.findingFields.referenceLabel}: {report.tls.referenceLabel}
              <ExternalLink className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            </a>
          </div>
        </div>

        {/* Category 4: DNS Security (Sun #FFC93C) */}
        <div id="detail-category-dns" className="surface-panel rounded-2xl p-5 sm:p-6 space-y-4 shadow-sm">
          <div className="space-y-1.5">
            <CategoryChip category="dns" label={t.resultSections.dnsCategory} />
            <h4 className="text-base font-bold pt-0.5">
              {t.tlsSection.dnsTitle}{" "}
              <span
                className="font-code text-sm font-normal break-all"
                style={{ color: "var(--muted)" }}
              >
                ({report.dns.domain})
              </span>
            </h4>
            <p className="text-xs" style={{ color: "var(--muted)" }}>
              {t.tlsSection.dnsSubtitle}
            </p>
          </div>

          <div className="grid gap-4 lg:grid-cols-3">
            {(
              [
                { title: "CAA", desc: t.tlsSection.caaDesc, record: report.dns.caa },
                { title: "SPF (TXT)", desc: t.tlsSection.spfDesc, record: report.dns.spf },
                { title: "DMARC (_dmarc)", desc: t.tlsSection.dmarcDesc, record: report.dns.dmarc },
              ] as const
            ).map((dnsItem) => (
              <div
                key={dnsItem.title}
                className="inset-panel rounded-xl p-4 flex flex-col justify-between space-y-3"
              >
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-code text-sm font-bold">{dnsItem.title}</span>
                    <DnsStatusBadge status={dnsItem.record.status} locale={locale} />
                  </div>
                  <div>
                    <SeverityPill
                      severity={dnsItem.record.severity}
                      status={dnsItem.record.status === "present" ? "pass" : undefined}
                      locale={locale}
                    />
                  </div>
                  <p className="text-xs leading-relaxed" style={{ color: "var(--muted)" }}>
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
                    className="rounded-lg p-2.5 font-code text-xs break-all max-h-28 overflow-y-auto border"
                    style={{
                      backgroundColor: "var(--surface)",
                      color:
                        dnsItem.record.records.length > 0
                          ? "var(--text)"
                          : "var(--muted)",
                      borderColor: "var(--border)",
                    }}
                  >
                    {localizeEvidence(dnsItem.record.rawEvidence, locale)}
                  </div>
                  <a
                    href={dnsItem.record.referenceUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex min-h-11 items-center gap-1 text-xs font-bold hover:underline"
                    style={{ color: "var(--primary)" }}
                  >
                    {dnsItem.record.referenceLabel}
                    <ExternalLink className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  </a>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Collapsible Raw HTTP Response Headers */}
        <div className="surface-panel rounded-2xl overflow-hidden shadow-sm">
          <button
            type="button"
            aria-expanded={showRawHeaders}
            onClick={() => setShowRawHeaders((prev) => !prev)}
            className="focus-inset flex w-full min-h-14 items-center justify-between gap-3 p-5 text-left cursor-pointer"
          >
            <div className="flex items-center gap-2.5 min-w-0">
              <Code2
                className="h-4 w-4 shrink-0"
                style={{ color: "var(--primary)" }}
                aria-hidden="true"
              />
              <span className="text-sm sm:text-base font-bold">
                {t.resultSections.rawHeadersToggle}
              </span>
              <span
                className="rounded-full px-2.5 py-0.5 text-xs font-bold tabular-nums border"
                style={{
                  backgroundColor: "var(--bg)",
                  color: "var(--text)",
                  borderColor: "var(--border-strong)",
                }}
              >
                {report.rawHeaders.length}
              </span>
            </div>
            <span className="inline-flex items-center gap-1.5 text-xs font-bold shrink-0" style={{ color: "var(--primary)" }}>
              {showRawHeaders
                ? t.resultSections.hideRawHeaders
                : t.resultSections.showRawHeaders}
              <ChevronDown
                className={`h-4 w-4 transition-transform ${showRawHeaders ? "rotate-180" : ""}`}
                aria-hidden="true"
              />
            </span>
          </button>

          <AnimatePresence initial={false}>
            {showRawHeaders && (
              <motion.div
                key="raw-headers-drawer"
                initial={prefersReduced ? false : { opacity: 0, height: 0 }}
                animate={{ opacity: 1, height: "auto" }}
                exit={prefersReduced ? undefined : { opacity: 0, height: 0 }}
                transition={{ duration: prefersReduced ? 0 : 0.2 }}
                className="overflow-hidden border-t"
                style={{ borderColor: "var(--border)" }}
              >
                <div className="p-5 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="text-xs" style={{ color: "var(--muted)" }}>
                      {t.rawSection.subtitle}
                    </p>
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() => setRawSortAsc((prev) => !prev)}
                        className="btn-surface inline-flex min-h-11 items-center gap-1.5 rounded-xl px-3.5 text-xs font-bold cursor-pointer"
                      >
                        <ArrowUpDown className="h-4 w-4 shrink-0" aria-hidden="true" />
                        {rawSortAsc ? t.rawSection.sortAsc : t.rawSection.sortDesc}
                      </button>

                      <button
                        type="button"
                        onClick={handleCopyAllRaw}
                        className="btn-surface inline-flex min-h-11 items-center gap-1.5 rounded-xl px-3.5 text-xs font-bold cursor-pointer"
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
                      className="control-field w-full min-h-11 rounded-xl py-2.5 pl-10 pr-4 text-xs sm:text-sm transition"
                    />
                  </div>

                  <div
                    className="overflow-x-auto rounded-xl border"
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
                          <th className="px-4 py-3 font-bold w-1/3">
                            {t.rawSection.headerColumn}
                          </th>
                          <th className="px-4 py-3 font-bold">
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
                                style={{ color: "var(--primary)" }}
                              >
                                {entry.name}
                              </td>
                              <td className="px-4 py-2.5 align-top break-all">
                                {entry.value}
                              </td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>
              </motion.div>
            )}
          </AnimatePresence>
        </div>
      </section>

      {/* 4. CONFIG SNIPPETS (8-Stack Smart Fix Generator) */}
      <section className="surface-panel rounded-2xl p-5 sm:p-7 space-y-5 shadow-sm">
        <div className="flex items-start gap-3">
          <span
            className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl"
            style={{ backgroundColor: "var(--primary)", color: "#FFFFFF" }}
          >
            <Wrench className="h-5 w-5" aria-hidden="true" />
          </span>
          <div>
            <h3 className="text-lg font-extrabold tracking-tight">{t.fixesSection.title}</h3>
            <p className="mt-0.5 text-xs sm:text-sm" style={{ color: "var(--muted)" }}>
              {t.fixesSection.subtitle}
            </p>
          </div>
        </div>

        {report.completeness === "unscored" ? (
          <div className="inset-panel rounded-xl p-5 text-xs" style={{ color: "var(--muted)" }}>
            {locale === "id" ? report.httpOutcomeReasonId : report.httpOutcomeReason}
          </div>
        ) : report.missingOrWeakCount === 0 ? (
          <div
            className="inset-panel flex items-center gap-3 rounded-xl p-5 border-l-4"
            style={{ borderLeftColor: "var(--pass)" }}
          >
            <CheckCircle2
              className="h-6 w-6 shrink-0"
              style={{ color: "var(--pass)" }}
              aria-hidden="true"
            />
            <div>
              <div className="font-bold text-sm" style={{ color: "var(--pass)" }}>
                {t.fixesSection.allHeadersPassingTitle}
              </div>
              <div className="mt-0.5 text-xs" style={{ color: "var(--muted)" }}>
                {t.fixesSection.allHeadersPassingDesc}
              </div>
            </div>
          </div>
        ) : (
          <>
            {/* Rollout Mode Controls (CSP Report-Only default + HSTS opt-ins with warnings) */}
            {(hasCspIssue || hasHstsIssue) && (
              <div className="inset-panel rounded-xl p-4 space-y-4">
                {hasCspIssue && (
                  <div className="space-y-2">
                    <div className="text-xs font-bold" style={{ color: "var(--text)" }}>
                      {t.fixesSection.cspModeLabel}
                    </div>
                    <div
                      className="inline-flex flex-wrap items-center gap-1.5 rounded-xl border-[1.5px] p-1"
                      style={{
                        backgroundColor: "var(--surface)",
                        borderColor: "var(--border-strong)",
                      }}
                      role="group"
                      aria-label={t.fixesSection.cspModeLabel}
                    >
                      {(
                        [
                          { id: "report-only", label: t.fixesSection.cspReportOnlyLabel },
                          { id: "enforce", label: t.fixesSection.cspEnforceLabel },
                        ] as const
                      ).map((opt) => {
                        const active = cspMode === opt.id;
                        return (
                          <button
                            key={opt.id}
                            type="button"
                            aria-pressed={active}
                            onClick={() => setCspMode(opt.id)}
                            className="inline-flex min-h-11 items-center rounded-lg px-3.5 text-xs font-bold transition cursor-pointer"
                            style={{
                              backgroundColor: active
                                ? opt.id === "enforce"
                                  ? "var(--danger)"
                                  : "var(--primary)"
                                : "transparent",
                              color: active ? "#FFFFFF" : "var(--text)",
                            }}
                          >
                            {opt.label}
                          </button>
                        );
                      })}
                    </div>
                    {cspMode === "enforce" && (
                      <div
                        role="alert"
                        className="flex items-start gap-2 rounded-lg p-3 text-xs border-l-4"
                        style={{
                          backgroundColor: "var(--surface)",
                          borderLeftColor: "var(--danger)",
                          color: "var(--danger)",
                        }}
                      >
                        <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
                        <span className="font-semibold">{t.fixesSection.cspEnforceWarning}</span>
                      </div>
                    )}
                  </div>
                )}

                {hasHstsIssue && (
                  <div className="space-y-2.5">
                    <p className="text-xs leading-relaxed" style={{ color: "var(--muted)" }}>
                      {t.fixesSection.hstsRolloutNote}
                    </p>

                    <div className="space-y-2">
                      <label className="flex min-h-11 items-start gap-2.5 text-xs cursor-pointer">
                        <input
                          type="checkbox"
                          checked={hstsIncludeSubDomains || hstsPreload}
                          disabled={hstsPreload}
                          onChange={(e) => setHstsIncludeSubDomains(e.target.checked)}
                          className="mt-0.5 h-4 w-4 shrink-0 accent-[#4F2BD9]"
                        />
                        <span className="space-y-0.5">
                          <span className="block font-bold" style={{ color: "var(--text)" }}>
                            {t.fixesSection.hstsIncludeSubDomainsLabel}
                          </span>
                          {(hstsIncludeSubDomains || hstsPreload) && (
                            <span className="block font-semibold" style={{ color: "var(--warning)" }}>
                              {t.fixesSection.hstsIncludeSubDomainsWarning}
                            </span>
                          )}
                        </span>
                      </label>

                      <label className="flex min-h-11 items-start gap-2.5 text-xs cursor-pointer">
                        <input
                          type="checkbox"
                          checked={hstsPreload}
                          onChange={(e) => setHstsPreload(e.target.checked)}
                          className="mt-0.5 h-4 w-4 shrink-0 accent-[#4F2BD9]"
                        />
                        <span className="space-y-0.5">
                          <span className="block font-bold" style={{ color: "var(--text)" }}>
                            {t.fixesSection.hstsPreloadLabel}
                          </span>
                          {hstsPreload && (
                            <span className="block font-semibold" style={{ color: "var(--danger)" }}>
                              {t.fixesSection.hstsPreloadWarning}
                            </span>
                          )}
                        </span>
                      </label>
                    </div>
                  </div>
                )}
              </div>
            )}

            <div className="flex flex-wrap items-center gap-1.5 text-xs">
              <span className="font-bold" style={{ color: "var(--muted)" }}>
                {t.fixesSection.targetingHeaders}
              </span>
              {dynamicFixes[selectedStack].targetedHeaders.map((hName) => (
                <span
                  key={hName}
                  className="rounded-full px-2.5 py-0.5 font-code text-xs font-semibold border"
                  style={{
                    backgroundColor: "var(--bg)",
                    color: "var(--primary)",
                    borderColor: "var(--border-strong)",
                  }}
                >
                  {hName}
                </span>
              ))}
            </div>

            <div
              className="flex flex-wrap gap-2"
              role="group"
              aria-label="Target configuration stack"
            >
              {FIX_STACK_ORDER.map((stackId) => {
                const snippet = dynamicFixes[stackId];
                const active = selectedStack === stackId;
                return (
                  <motion.button
                    key={stackId}
                    type="button"
                    whileTap={prefersReduced ? undefined : { scale: 0.97 }}
                    aria-pressed={active}
                    onClick={() => setSelectedStack(stackId)}
                    className="inline-flex min-h-11 items-center rounded-xl px-3.5 text-xs font-bold transition cursor-pointer border-[1.5px]"
                    style={{
                      backgroundColor: active ? "var(--primary)" : "var(--surface)",
                      color: active ? "var(--primary-fg)" : "var(--text)",
                      borderColor: active ? "var(--primary)" : "var(--border-strong)",
                    }}
                  >
                    {snippet.label}
                  </motion.button>
                );
              })}
            </div>

            <div
              className="overflow-hidden rounded-2xl border-[1.5px]"
              style={{
                backgroundColor: "#1B1B3A",
                borderColor: "var(--text)",
              }}
            >
              <div
                className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 border-b text-xs"
                style={{
                  backgroundColor: "var(--bg)",
                  borderColor: "var(--border)",
                  color: "var(--muted)",
                }}
              >
                <span>
                  {t.fixesSection.configFileLabel}{" "}
                  <strong className="font-code" style={{ color: "var(--text)" }}>
                    {dynamicFixes[selectedStack].filename}
                  </strong>
                </span>

                <motion.button
                  type="button"
                  whileTap={prefersReduced ? undefined : { scale: 0.97 }}
                  onClick={handleCopyFix}
                  className="btn-primary inline-flex min-h-11 items-center gap-1.5 rounded-xl px-4 text-xs font-bold transition cursor-pointer"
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
                </motion.button>
              </div>

              <pre
                className="p-4 text-xs font-code leading-relaxed overflow-x-auto"
                style={{ color: "#FFF8EC" }}
              >
                <code>{dynamicFixes[selectedStack].code}</code>
              </pre>
            </div>
          </>
        )}
      </section>
    </div>
  );
}
