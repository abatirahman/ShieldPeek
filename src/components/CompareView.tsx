"use client";

import React, { useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  HelpCircle,
  Info,
  Share2,
  Trophy,
  XCircle,
} from "lucide-react";
import {
  getGradePalette,
  GradeStatusIcon,
  ReportView,
} from "@/components/ReportView";
import type { AuditStatus, DnsRecordCheck, ScanReport } from "@/lib/audit/types";
import { translations, type Locale } from "@/lib/i18n/translations";

interface CompareViewProps {
  reportA: ScanReport;
  reportB: ScanReport;
  locale: Locale;
  shareUrl: string;
  defaultTab?: "headers" | "tls_dns" | "fixes" | "raw";
}

function statusRank(status: AuditStatus): number | null {
  if (status === "unchecked") return null;
  if (status === "pass") return 2;
  if (status === "warn") return 1;
  return 0;
}

function MiniStatusPill({ status, locale }: { status: AuditStatus; locale: Locale }) {
  const t = translations[locale];
  if (status === "pass") {
    return (
      <span
        className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-semibold border"
        style={{
          backgroundColor: "var(--bg)",
          color: "var(--pass)",
          borderColor: "var(--pass)",
        }}
      >
        <CheckCircle2 className="h-3 w-3 shrink-0" aria-hidden="true" />
        {t.status.pass}
      </span>
    );
  }
  if (status === "warn") {
    return (
      <span
        className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-semibold border"
        style={{
          backgroundColor: "var(--bg)",
          color: "var(--warning)",
          borderColor: "var(--warning)",
        }}
      >
        <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden="true" />
        {t.status.warn}
      </span>
    );
  }
  if (status === "unchecked") {
    return (
      <span
        className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-semibold border"
        style={{
          backgroundColor: "var(--bg)",
          color: "var(--muted)",
          borderColor: "var(--border-strong)",
        }}
      >
        <HelpCircle className="h-3 w-3 shrink-0" aria-hidden="true" />
        {t.status.unchecked}
      </span>
    );
  }
  return (
    <span
      className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-semibold border"
      style={{
        backgroundColor: "var(--bg)",
        color: "var(--danger)",
        borderColor: "var(--danger)",
      }}
    >
      <XCircle className="h-3 w-3 shrink-0" aria-hidden="true" />
      {t.status.fail}
    </span>
  );
}

function DnsMiniPill({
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
        className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-semibold border"
        style={{
          backgroundColor: "var(--bg)",
          color: "var(--pass)",
          borderColor: "var(--pass)",
        }}
      >
        <CheckCircle2 className="h-3 w-3 shrink-0" aria-hidden="true" />
        {t.status.present}
      </span>
    );
  }
  if (status === "unchecked") {
    return (
      <span
        className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-semibold border"
        style={{
          backgroundColor: "var(--bg)",
          color: "var(--muted)",
          borderColor: "var(--border-strong)",
        }}
      >
        <HelpCircle className="h-3 w-3 shrink-0" aria-hidden="true" />
        {t.status.unchecked}
      </span>
    );
  }
  return (
    <span
      className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-semibold border"
      style={{
        backgroundColor: "var(--bg)",
        color: "var(--warning)",
        borderColor: "var(--warning)",
      }}
    >
      <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden="true" />
      {t.status.missing}
    </span>
  );
}

function LeadBadge({ locale }: { locale: Locale }) {
  const t = translations[locale];
  return (
    <span
      className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide border"
      style={{
        backgroundColor: "var(--bg)",
        color: "var(--pass)",
        borderColor: "var(--pass)",
      }}
    >
      <CheckCircle2 className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
      {t.compare.leadBadge}
    </span>
  );
}

function formatReportEvaluation(rep: ScanReport, locale: Locale): string {
  const t = translations[locale];
  if (rep.completeness === "unscored" || rep.score === null) {
    return t.summary.unscoredBadge;
  }
  if (rep.completeness === "incomplete" || rep.scoreIsProvisional || rep.grade === null) {
    const prov = rep.scoreIsProvisional ? `, ${t.summary.provisionalBadge}` : "";
    return `${t.summary.incompleteBadge} (${rep.score}/100${prov})`;
  }
  return `${rep.grade} (${rep.score}/100)`;
}

export function canDeclareOverallWinner(reportA: ScanReport, reportB: ScanReport): boolean {
  return (
    reportA.completeness === "complete" &&
    reportB.completeness === "complete" &&
    !reportA.scoreIsProvisional &&
    !reportB.scoreIsProvisional &&
    reportA.score !== null &&
    reportB.score !== null &&
    reportA.grade !== null &&
    reportB.grade !== null
  );
}

export function CompareView({
  reportA,
  reportB,
  locale,
  shareUrl,
  defaultTab,
}: CompareViewProps) {
  const t = translations[locale];
  const [deepDiveTarget, setDeepDiveTarget] = useState<"A" | "B">("A");
  const [copiedShare, setCopiedShare] = useState(false);

  const canDeclareWinner = canDeclareOverallWinner(reportA, reportB);

  const winner: "A" | "B" | "TIE" | "NONE" = !canDeclareWinner
    ? "NONE"
    : (reportA.score ?? 0) > (reportB.score ?? 0)
      ? "A"
      : (reportB.score ?? 0) > (reportA.score ?? 0)
        ? "B"
        : "TIE";

  const bothHttpScored =
    reportA.completeness !== "unscored" && reportB.completeness !== "unscored";
  const leaksA = reportA.leaks.filter((l) => l.status !== "pass").length;
  const leaksB = reportB.leaks.filter((l) => l.status !== "pass").length;
  const weakCookiesA = reportA.cookies.filter((c) => c.status !== "pass").length;
  const weakCookiesB = reportB.cookies.filter((c) => c.status !== "pass").length;

  const handleCopyShare = async () => {
    await navigator.clipboard.writeText(shareUrl);
    setCopiedShare(true);
    setTimeout(() => setCopiedShare(false), 2000);
  };

  return (
    <div className="space-y-8">
      {/* Header Bar */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-xl font-bold tracking-tight">{t.compare.title}</h2>
          <p className="text-xs sm:text-sm" style={{ color: "var(--muted)" }}>
            {t.compare.subtitle}
          </p>
        </div>

        <button
          type="button"
          onClick={handleCopyShare}
          className="btn-surface inline-flex min-h-11 items-center gap-1.5 self-start rounded-md px-3.5 text-xs font-semibold cursor-pointer"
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
      </div>

      {/* Neutral Notice When No Overall Winner Can Be Declared */}
      {winner === "NONE" && (
        <div
          className="surface-panel flex items-start gap-2.5 rounded-lg p-4 text-xs border-l-4"
          style={{ borderLeftColor: "var(--warning)" }}
          role="status"
        >
          <Info
            className="h-4 w-4 shrink-0 mt-0.5"
            style={{ color: "var(--warning)" }}
            aria-hidden="true"
          />
          <span style={{ color: "var(--text)" }}>{t.compare.noWinnerNotice}</span>
        </div>
      )}

      {/* Side-by-Side Grade Summary Cards */}
      <div className="grid gap-4 md:grid-cols-2">
        {[
          { id: "A" as const, rep: reportA },
          { id: "B" as const, rep: reportB },
        ].map(({ id, rep }) => {
          const palette = getGradePalette(rep.grade, rep.completeness);
          const isWinner = winner === id;

          return (
            <div
              key={id}
              className="surface-panel rounded-lg p-4 sm:p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4"
              style={{
                borderColor: isWinner ? "var(--pass)" : undefined,
              }}
            >
              <div className="min-w-0 space-y-1.5">
                <div className="flex flex-wrap items-center gap-2">
                  {isWinner && (
                    <span
                      className="inline-flex items-center gap-1 rounded px-2.5 py-0.5 text-xs font-semibold border"
                      style={{
                        backgroundColor: "var(--bg)",
                        color: "var(--pass)",
                        borderColor: "var(--pass)",
                      }}
                    >
                      <Trophy className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      {t.compare.winner}
                    </span>
                  )}
                  {winner === "TIE" && (
                    <span
                      className="inline-flex items-center gap-1 rounded px-2.5 py-0.5 text-xs font-semibold border"
                      style={{
                        backgroundColor: "var(--bg)",
                        color: "var(--action)",
                        borderColor: "var(--action)",
                      }}
                    >
                      <Info className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      {t.compare.tied}
                    </span>
                  )}
                  <span className="text-xs tabular-nums" style={{ color: "var(--muted)" }}>
                    {rep.responseTimeMs} ms
                  </span>
                </div>
                <h3 className="break-all text-base sm:text-xl font-bold font-code">
                  {rep.hostname}
                </h3>
                <p
                  className="break-all text-xs font-code"
                  style={{ color: "var(--muted)" }}
                >
                  {rep.finalUrl}
                </p>
              </div>

              <div
                className="flex min-h-20 min-w-28 px-3 py-2 self-start lg:self-center shrink-0 flex-col items-center justify-center rounded-lg font-bold text-center border-2"
                style={{
                  backgroundColor: "var(--bg)",
                  borderColor: palette.border,
                  color: palette.text,
                }}
              >
                {rep.completeness === "unscored" ? (
                  <div className="flex flex-col items-center gap-1">
                    <GradeStatusIcon
                      grade={rep.grade}
                      completeness={rep.completeness}
                    />
                    <span className="text-xs uppercase">{t.summary.unscoredBadge}</span>
                  </div>
                ) : rep.completeness === "incomplete" || rep.scoreIsProvisional ? (
                  <>
                    <div className="inline-flex items-center gap-1">
                      <GradeStatusIcon
                        grade={rep.grade}
                        completeness={rep.completeness}
                      />
                      <span className="text-xs uppercase">{t.summary.incompleteBadge}</span>
                    </div>
                    <span
                      className="mt-1 text-xs tabular-nums"
                      style={{ color: "var(--text)" }}
                    >
                      {rep.score}/100
                      {rep.scoreIsProvisional ? ` · ${t.summary.provisionalBadge}` : ""}
                    </span>
                  </>
                ) : (
                  <>
                    <div className="inline-flex items-center gap-1">
                      <GradeStatusIcon
                        grade={rep.grade}
                        completeness={rep.completeness}
                      />
                      <span className="text-2xl leading-none">{rep.grade}</span>
                    </div>
                    <span
                      className="mt-1 text-xs tabular-nums"
                      style={{ color: "var(--text)" }}
                    >
                      {rep.score}/100
                    </span>
                  </>
                )}
              </div>
            </div>
          );
        })}
      </div>

      {/* Head-to-Head Comparison Matrix */}
      <section className="surface-panel overflow-hidden rounded-lg">
        <div className="overflow-x-auto focus-inset" tabIndex={0} role="region" aria-label={t.compare.title}>
          <table className="w-full min-w-[540px] text-left text-xs sm:text-sm">
            <thead
              style={{
                backgroundColor: "var(--bg)",
                color: "var(--muted)",
              }}
            >
              <tr>
                <th className="px-4 py-3.5 font-semibold w-2/5 align-top">
                  {t.compare.metricColumn}
                </th>
                <th className="px-4 py-3.5 font-code font-semibold w-[30%] break-all align-top">
                  {reportA.hostname}
                </th>
                <th className="px-4 py-3.5 font-code font-semibold w-[30%] break-all align-top">
                  {reportB.hostname}
                </th>
              </tr>
            </thead>
            <tbody className="divide-y" style={{ borderColor: "var(--border)" }}>
              {/* Overall Score Row (Lead badge ONLY when both scans are complete & non-provisional) */}
              <tr style={{ borderColor: "var(--border)" }}>
                <td className="px-4 py-3 font-medium">{t.compare.numericScore}</td>
                <td className="px-4 py-3 font-bold tabular-nums">
                  <div className="flex flex-wrap items-center gap-2">
                    <span>{formatReportEvaluation(reportA, locale)}</span>
                    {winner === "A" && <LeadBadge locale={locale} />}
                  </div>
                </td>
                <td className="px-4 py-3 font-bold tabular-nums">
                  <div className="flex flex-wrap items-center gap-2">
                    <span>{formatReportEvaluation(reportB, locale)}</span>
                    {winner === "B" && <LeadBadge locale={locale} />}
                  </div>
                </td>
              </tr>

              {/* Response Latency (Informational telemetry only — never declares a security winner) */}
              <tr style={{ borderColor: "var(--border)" }}>
                <td className="px-4 py-3 font-medium">{t.compare.responseLatency}</td>
                <td className="px-4 py-3 text-xs tabular-nums">
                  {reportA.responseTimeMs} ms
                </td>
                <td className="px-4 py-3 text-xs tabular-nums">
                  {reportB.responseTimeMs} ms
                </td>
              </tr>

              {/* 8 Core HTTP Headers (Unchecked cells never participate in row leads) */}
              {reportA.headers.map((hA) => {
                const hB = reportB.headers.find((x) => x.key === hA.key)!;
                const rankA = statusRank(hA.status);
                const rankB = statusRank(hB.status);
                const canCompare = rankA !== null && rankB !== null;
                return (
                  <tr key={hA.key} style={{ borderColor: "var(--border)" }}>
                    <td className="px-4 py-3 font-code text-xs font-medium">
                      {hA.headerName}
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap items-center gap-2">
                        <MiniStatusPill status={hA.status} locale={locale} />
                        {canCompare && rankA > rankB && <LeadBadge locale={locale} />}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap items-center gap-2">
                        <MiniStatusPill status={hB.status} locale={locale} />
                        {canCompare && rankB > rankA && <LeadBadge locale={locale} />}
                      </div>
                    </td>
                  </tr>
                );
              })}

              {/* TLS Protocol */}
              <tr style={{ borderColor: "var(--border)" }}>
                <td className="px-4 py-3 font-medium">{t.compare.tlsVersion}</td>
                <td className="px-4 py-3 font-code text-xs">
                  {reportA.tls.status === "unchecked"
                    ? t.status.unchecked
                    : (reportA.tls.protocol ?? "N/A")}
                </td>
                <td className="px-4 py-3 font-code text-xs">
                  {reportB.tls.status === "unchecked"
                    ? t.status.unchecked
                    : (reportB.tls.protocol ?? "N/A")}
                </td>
              </tr>

              {/* Certificate Days Left */}
              <tr style={{ borderColor: "var(--border)" }}>
                <td className="px-4 py-3 font-medium">{t.compare.certDaysLeft}</td>
                <td className="px-4 py-3 text-xs tabular-nums">
                  {reportA.tls.status === "unchecked"
                    ? t.status.unchecked
                    : reportA.tls.daysRemaining !== null
                      ? `${reportA.tls.daysRemaining}d`
                      : "N/A"}
                </td>
                <td className="px-4 py-3 text-xs tabular-nums">
                  {reportB.tls.status === "unchecked"
                    ? t.status.unchecked
                    : reportB.tls.daysRemaining !== null
                      ? `${reportB.tls.daysRemaining}d`
                      : "N/A"}
                </td>
              </tr>

              {/* Info Leaks (Only compared when both HTTP responses were checked) */}
              <tr style={{ borderColor: "var(--border)" }}>
                <td className="px-4 py-3 font-medium">{t.compare.infoLeaks}</td>
                <td className="px-4 py-3 text-xs tabular-nums">
                  <div className="flex flex-wrap items-center gap-2">
                    <span>
                      {reportA.completeness === "unscored"
                        ? t.status.unchecked
                        : leaksA === 0
                          ? t.compare.clean
                          : `${leaksA} ${t.compare.leaksCount}`}
                    </span>
                    {bothHttpScored && leaksA < leaksB && <LeadBadge locale={locale} />}
                  </div>
                </td>
                <td className="px-4 py-3 text-xs tabular-nums">
                  <div className="flex flex-wrap items-center gap-2">
                    <span>
                      {reportB.completeness === "unscored"
                        ? t.status.unchecked
                        : leaksB === 0
                          ? t.compare.clean
                          : `${leaksB} ${t.compare.leaksCount}`}
                    </span>
                    {bothHttpScored && leaksB < leaksA && <LeadBadge locale={locale} />}
                  </div>
                </td>
              </tr>

              {/* Weak Cookies (Only compared when both HTTP responses were checked) */}
              <tr style={{ borderColor: "var(--border)" }}>
                <td className="px-4 py-3 font-medium">{t.compare.insecureCookies}</td>
                <td className="px-4 py-3 text-xs tabular-nums">
                  <div className="flex flex-wrap items-center gap-2">
                    <span>
                      {reportA.completeness === "unscored"
                        ? t.status.unchecked
                        : weakCookiesA === 0
                          ? t.compare.clean
                          : `${weakCookiesA} ${t.compare.leaksCount}`}
                    </span>
                    {bothHttpScored && weakCookiesA < weakCookiesB && (
                      <LeadBadge locale={locale} />
                    )}
                  </div>
                </td>
                <td className="px-4 py-3 text-xs tabular-nums">
                  <div className="flex flex-wrap items-center gap-2">
                    <span>
                      {reportB.completeness === "unscored"
                        ? t.status.unchecked
                        : weakCookiesB === 0
                          ? t.compare.clean
                          : `${weakCookiesB} ${t.compare.leaksCount}`}
                    </span>
                    {bothHttpScored && weakCookiesB < weakCookiesA && (
                      <LeadBadge locale={locale} />
                    )}
                  </div>
                </td>
              </tr>

              {/* DNS Records (Unchecked cells never lose/win against present/missing) */}
              {(
                [
                  { label: t.compare.dnsCaa, key: "caa" as const },
                  { label: t.compare.dnsSpf, key: "spf" as const },
                  { label: t.compare.dnsDmarc, key: "dmarc" as const },
                ] as const
              ).map(({ label, key }) => {
                const sA = reportA.dns[key].status;
                const sB = reportB.dns[key].status;
                return (
                  <tr key={key} style={{ borderColor: "var(--border)" }}>
                    <td className="px-4 py-3 font-medium">{label}</td>
                    <td className="px-4 py-3 text-xs">
                      <div className="flex flex-wrap items-center gap-2">
                        <DnsMiniPill status={sA} locale={locale} />
                        {sA === "present" && sB === "missing" && (
                          <LeadBadge locale={locale} />
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-3 text-xs">
                      <div className="flex flex-wrap items-center gap-2">
                        <DnsMiniPill status={sB} locale={locale} />
                        {sB === "present" && sA === "missing" && (
                          <LeadBadge locale={locale} />
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* Deep Dive Toggle for Target A or Target B (>= 44px height, --border-strong boundaries, wraps long domains) */}
      <div className="space-y-4">
        <div className="flex flex-wrap items-stretch gap-2" role="group" aria-label="Target report selector">
          <button
            type="button"
            aria-pressed={deepDiveTarget === "A"}
            onClick={() => setDeepDiveTarget("A")}
            className="inline-flex min-h-11 max-w-full flex-wrap items-center gap-1.5 rounded-md px-4 py-2.5 text-left text-xs sm:text-sm font-semibold transition cursor-pointer border"
            style={{
              backgroundColor:
                deepDiveTarget === "A" ? "var(--action)" : "var(--surface)",
              color:
                deepDiveTarget === "A" ? "var(--action-fg)" : "var(--text)",
              borderColor:
                deepDiveTarget === "A" ? "var(--action)" : "var(--border-strong)",
            }}
          >
            <span>{t.compare.inspectTargetA}:</span>
            <span className="font-code break-all">{reportA.hostname}</span>
          </button>

          <button
            type="button"
            aria-pressed={deepDiveTarget === "B"}
            onClick={() => setDeepDiveTarget("B")}
            className="inline-flex min-h-11 max-w-full flex-wrap items-center gap-1.5 rounded-md px-4 py-2.5 text-left text-xs sm:text-sm font-semibold transition cursor-pointer border"
            style={{
              backgroundColor:
                deepDiveTarget === "B" ? "var(--action)" : "var(--surface)",
              color:
                deepDiveTarget === "B" ? "var(--action-fg)" : "var(--text)",
              borderColor:
                deepDiveTarget === "B" ? "var(--action)" : "var(--border-strong)",
            }}
          >
            <span>{t.compare.inspectTargetB}:</span>
            <span className="font-code break-all">{reportB.hostname}</span>
          </button>
        </div>

        <ReportView
          key={deepDiveTarget === "A" ? reportA.finalUrl : reportB.finalUrl}
          report={deepDiveTarget === "A" ? reportA : reportB}
          locale={locale}
          shareUrl={shareUrl}
          defaultTab={defaultTab}
        />
      </div>
    </div>
  );
}
