"use client";

import React, { useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  HelpCircle,
  Share2,
  Trophy,
  XCircle,
} from "lucide-react";
import { getGradePalette, ReportView } from "@/components/ReportView";
import type { AuditStatus, DnsRecordCheck, ScanReport } from "@/lib/audit/types";
import { translations, type Locale } from "@/lib/i18n/translations";

interface CompareViewProps {
  reportA: ScanReport;
  reportB: ScanReport;
  locale: Locale;
  shareUrl: string;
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
        className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-semibold"
        style={{
          backgroundColor: "var(--accent-emerald-soft)",
          color: "var(--accent-emerald)",
        }}
      >
        <CheckCircle2 className="h-3 w-3" />
        {t.status.pass}
      </span>
    );
  }
  if (status === "warn") {
    return (
      <span
        className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-semibold"
        style={{
          backgroundColor: "var(--accent-amber-soft)",
          color: "var(--accent-amber)",
        }}
      >
        <AlertTriangle className="h-3 w-3" />
        {t.status.warn}
      </span>
    );
  }
  if (status === "unchecked") {
    return (
      <span
        className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-semibold"
        style={{
          backgroundColor: "var(--bg-elevated)",
          color: "var(--text-secondary)",
        }}
      >
        <HelpCircle className="h-3 w-3" />
        {t.status.unchecked}
      </span>
    );
  }
  return (
    <span
      className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-semibold"
      style={{
        backgroundColor: "var(--accent-rose-soft)",
        color: "var(--accent-rose)",
      }}
    >
      <XCircle className="h-3 w-3" />
      {t.status.fail}
    </span>
  );
}

function formatDnsLabel(status: DnsRecordCheck["status"], locale: Locale): string {
  const t = translations[locale];
  if (status === "present") return t.status.present;
  if (status === "unchecked") return t.status.unchecked;
  return t.status.missing;
}

function formatReportEvaluation(rep: ScanReport, locale: Locale): string {
  const t = translations[locale];
  if (rep.completeness === "unscored" || rep.score === null) {
    return t.summary.unscoredBadge;
  }
  if (rep.completeness === "incomplete" || rep.grade === null) {
    const prov = rep.scoreIsProvisional ? `, ${t.summary.provisionalBadge}` : "";
    return `${t.summary.incompleteBadge} (${rep.score}/100${prov})`;
  }
  return `${rep.grade} (${rep.score}/100)`;
}

export function CompareView({
  reportA,
  reportB,
  locale,
  shareUrl,
}: CompareViewProps) {
  const t = translations[locale];
  const [deepDiveTarget, setDeepDiveTarget] = useState<"A" | "B">("A");
  const [copiedShare, setCopiedShare] = useState(false);

  const bothComplete =
    reportA.completeness === "complete" &&
    reportB.completeness === "complete" &&
    reportA.score !== null &&
    reportB.score !== null;

  const winner: "A" | "B" | "TIE" | "NONE" = !bothComplete
    ? "NONE"
    : (reportA.score ?? 0) > (reportB.score ?? 0)
      ? "A"
      : (reportB.score ?? 0) > (reportA.score ?? 0)
        ? "B"
        : "TIE";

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
          <p className="text-xs sm:text-sm" style={{ color: "var(--text-secondary)" }}>
            {t.compare.subtitle}
          </p>
        </div>

        <button
          type="button"
          onClick={handleCopyShare}
          className="inline-flex items-center gap-1.5 self-start rounded-lg px-3.5 py-2 text-xs font-medium cursor-pointer"
          style={{
            backgroundColor: "var(--bg-surface)",
            border: "1px solid var(--border-strong)",
            color: "var(--text-primary)",
          }}
        >
          {copiedShare ? (
            <>
              <Check className="h-3.5 w-3.5 text-emerald-400" />
              {t.summary.copiedLink}
            </>
          ) : (
            <>
              <Share2 className="h-3.5 w-3.5" />
              {t.summary.copyShareLink}
            </>
          )}
        </button>
      </div>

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
              className="surface-card rounded-2xl p-5 flex items-center justify-between gap-4"
              style={{
                borderColor: isWinner ? "rgba(16, 185, 129, 0.45)" : undefined,
              }}
            >
              <div className="min-w-0 space-y-1.5">
                <div className="flex flex-wrap items-center gap-2">
                  {isWinner && (
                    <span
                      className="inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-[11px] font-semibold"
                      style={{
                        backgroundColor: "var(--accent-emerald-soft)",
                        color: "var(--accent-emerald)",
                      }}
                    >
                      <Trophy className="h-3 w-3" />
                      {t.compare.winner}
                    </span>
                  )}
                  {winner === "TIE" && (
                    <span
                      className="inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-[11px] font-semibold"
                      style={{
                        backgroundColor: "var(--accent-blue-soft)",
                        color: "var(--accent-blue)",
                      }}
                    >
                      {t.compare.tied}
                    </span>
                  )}
                  <span className="text-xs font-mono" style={{ color: "var(--text-muted)" }}>
                    {rep.responseTimeMs} ms
                  </span>
                </div>
                <h3 className="truncate text-lg sm:text-xl font-bold">{rep.hostname}</h3>
                <p
                  className="truncate text-xs font-mono"
                  style={{ color: "var(--text-secondary)" }}
                >
                  {rep.finalUrl}
                </p>
              </div>

              <div
                className="flex min-h-20 min-w-24 px-2.5 shrink-0 flex-col items-center justify-center rounded-2xl font-bold text-center"
                style={{
                  backgroundColor: palette.bg,
                  border: `1.5px solid ${palette.border}`,
                  color: palette.text,
                }}
              >
                {rep.completeness === "unscored" ? (
                  <span className="text-xs uppercase">{t.summary.unscoredBadge}</span>
                ) : rep.completeness === "incomplete" ? (
                  <>
                    <span className="text-xs uppercase">{t.summary.incompleteBadge}</span>
                    <span className="mt-1 text-xs font-mono">{rep.score}/100</span>
                  </>
                ) : (
                  <>
                    <span className="text-3xl leading-none">{rep.grade}</span>
                    <span className="mt-1 text-xs font-mono">{rep.score}/100</span>
                  </>
                )}
              </div>
            </div>
          );
        })}
      </div>

      {/* Head-to-Head Comparison Matrix */}
      <section className="surface-card overflow-hidden rounded-2xl">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs sm:text-sm">
            <thead
              style={{
                backgroundColor: "var(--bg-elevated)",
                color: "var(--text-secondary)",
              }}
            >
              <tr>
                <th className="px-4 py-3.5 font-semibold w-2/5">
                  {t.compare.metricColumn}
                </th>
                <th className="px-4 py-3.5 font-mono font-semibold w-[30%]">
                  {reportA.hostname}
                </th>
                <th className="px-4 py-3.5 font-mono font-semibold w-[30%]">
                  {reportB.hostname}
                </th>
              </tr>
            </thead>
            <tbody className="divide-y" style={{ borderColor: "var(--border-subtle)" }}>
              {/* Overall Score Row */}
              <tr style={{ borderColor: "var(--border-subtle)" }}>
                <td className="px-4 py-3 font-medium">{t.compare.numericScore}</td>
                <td
                  className="px-4 py-3 font-mono font-bold"
                  style={{
                    backgroundColor:
                      bothComplete && (reportA.score ?? 0) > (reportB.score ?? 0)
                        ? "var(--accent-emerald-soft)"
                        : undefined,
                  }}
                >
                  {formatReportEvaluation(reportA, locale)}
                </td>
                <td
                  className="px-4 py-3 font-mono font-bold"
                  style={{
                    backgroundColor:
                      bothComplete && (reportB.score ?? 0) > (reportA.score ?? 0)
                        ? "var(--accent-emerald-soft)"
                        : undefined,
                  }}
                >
                  {formatReportEvaluation(reportB, locale)}
                </td>
              </tr>

              {/* Response Latency */}
              <tr style={{ borderColor: "var(--border-subtle)" }}>
                <td className="px-4 py-3 font-medium">{t.compare.responseLatency}</td>
                <td
                  className="px-4 py-3 font-mono text-xs"
                  style={{
                    backgroundColor:
                      reportA.responseTimeMs < reportB.responseTimeMs
                        ? "var(--accent-emerald-soft)"
                        : undefined,
                  }}
                >
                  {reportA.responseTimeMs} ms
                </td>
                <td
                  className="px-4 py-3 font-mono text-xs"
                  style={{
                    backgroundColor:
                      reportB.responseTimeMs < reportA.responseTimeMs
                        ? "var(--accent-emerald-soft)"
                        : undefined,
                  }}
                >
                  {reportB.responseTimeMs} ms
                </td>
              </tr>

              {/* 8 Core HTTP Headers */}
              {reportA.headers.map((hA) => {
                const hB = reportB.headers.find((x) => x.key === hA.key)!;
                const rankA = statusRank(hA.status);
                const rankB = statusRank(hB.status);
                const canCompare = rankA !== null && rankB !== null;
                return (
                  <tr key={hA.key} style={{ borderColor: "var(--border-subtle)" }}>
                    <td className="px-4 py-3 font-mono text-xs font-medium">
                      {hA.headerName}
                    </td>
                    <td
                      className="px-4 py-3"
                      style={{
                        backgroundColor:
                          canCompare && rankA > rankB
                            ? "var(--accent-emerald-soft)"
                            : undefined,
                      }}
                    >
                      <MiniStatusPill status={hA.status} locale={locale} />
                    </td>
                    <td
                      className="px-4 py-3"
                      style={{
                        backgroundColor:
                          canCompare && rankB > rankA
                            ? "var(--accent-emerald-soft)"
                            : undefined,
                      }}
                    >
                      <MiniStatusPill status={hB.status} locale={locale} />
                    </td>
                  </tr>
                );
              })}

              {/* TLS Protocol */}
              <tr style={{ borderColor: "var(--border-subtle)" }}>
                <td className="px-4 py-3 font-medium">{t.compare.tlsVersion}</td>
                <td className="px-4 py-3 font-mono text-xs">
                  {reportA.tls.status === "unchecked"
                    ? t.status.unchecked
                    : (reportA.tls.protocol ?? "N/A")}
                </td>
                <td className="px-4 py-3 font-mono text-xs">
                  {reportB.tls.status === "unchecked"
                    ? t.status.unchecked
                    : (reportB.tls.protocol ?? "N/A")}
                </td>
              </tr>

              {/* Certificate Days Left */}
              <tr style={{ borderColor: "var(--border-subtle)" }}>
                <td className="px-4 py-3 font-medium">{t.compare.certDaysLeft}</td>
                <td className="px-4 py-3 font-mono text-xs">
                  {reportA.tls.status === "unchecked"
                    ? t.status.unchecked
                    : reportA.tls.daysRemaining !== null
                      ? `${reportA.tls.daysRemaining}d`
                      : "N/A"}
                </td>
                <td className="px-4 py-3 font-mono text-xs">
                  {reportB.tls.status === "unchecked"
                    ? t.status.unchecked
                    : reportB.tls.daysRemaining !== null
                      ? `${reportB.tls.daysRemaining}d`
                      : "N/A"}
                </td>
              </tr>

              {/* Info Leaks */}
              <tr style={{ borderColor: "var(--border-subtle)" }}>
                <td className="px-4 py-3 font-medium">{t.compare.infoLeaks}</td>
                <td className="px-4 py-3 font-mono text-xs">
                  {reportA.completeness === "unscored"
                    ? t.status.unchecked
                    : leaksA === 0
                      ? t.compare.clean
                      : `${leaksA} ${t.compare.leaksCount}`}
                </td>
                <td className="px-4 py-3 font-mono text-xs">
                  {reportB.completeness === "unscored"
                    ? t.status.unchecked
                    : leaksB === 0
                      ? t.compare.clean
                      : `${leaksB} ${t.compare.leaksCount}`}
                </td>
              </tr>

              {/* Weak Cookies */}
              <tr style={{ borderColor: "var(--border-subtle)" }}>
                <td className="px-4 py-3 font-medium">{t.compare.insecureCookies}</td>
                <td className="px-4 py-3 font-mono text-xs">
                  {reportA.completeness === "unscored"
                    ? t.status.unchecked
                    : weakCookiesA === 0
                      ? t.compare.clean
                      : `${weakCookiesA} ${t.compare.leaksCount}`}
                </td>
                <td className="px-4 py-3 font-mono text-xs">
                  {reportB.completeness === "unscored"
                    ? t.status.unchecked
                    : weakCookiesB === 0
                      ? t.compare.clean
                      : `${weakCookiesB} ${t.compare.leaksCount}`}
                </td>
              </tr>

              {/* DNS Records */}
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
                  <tr key={key} style={{ borderColor: "var(--border-subtle)" }}>
                    <td className="px-4 py-3 font-medium">{label}</td>
                    <td
                      className="px-4 py-3 font-mono text-xs"
                      style={{
                        backgroundColor:
                          sA === "present" && sB === "missing"
                            ? "var(--accent-emerald-soft)"
                            : undefined,
                      }}
                    >
                      {formatDnsLabel(sA, locale)}
                    </td>
                    <td
                      className="px-4 py-3 font-mono text-xs"
                      style={{
                        backgroundColor:
                          sB === "present" && sA === "missing"
                            ? "var(--accent-emerald-soft)"
                            : undefined,
                      }}
                    >
                      {formatDnsLabel(sB, locale)}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* Deep Dive Toggle for Target A or Target B */}
      <div className="space-y-4">
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setDeepDiveTarget("A")}
            className="rounded-xl px-4 py-2 text-xs sm:text-sm font-semibold transition cursor-pointer"
            style={{
              backgroundColor:
                deepDiveTarget === "A" ? "var(--accent-blue)" : "var(--bg-surface)",
              color: deepDiveTarget === "A" ? "#ffffff" : "var(--text-secondary)",
              border: "1px solid var(--border-subtle)",
            }}
          >
            {t.compare.inspectTargetA}: {reportA.hostname}
          </button>

          <button
            type="button"
            onClick={() => setDeepDiveTarget("B")}
            className="rounded-xl px-4 py-2 text-xs sm:text-sm font-semibold transition cursor-pointer"
            style={{
              backgroundColor:
                deepDiveTarget === "B" ? "var(--accent-blue)" : "var(--bg-surface)",
              color: deepDiveTarget === "B" ? "#ffffff" : "var(--text-secondary)",
              border: "1px solid var(--border-subtle)",
            }}
          >
            {t.compare.inspectTargetB}: {reportB.hostname}
          </button>
        </div>

        <ReportView
          key={deepDiveTarget === "A" ? reportA.finalUrl : reportB.finalUrl}
          report={deepDiveTarget === "A" ? reportA : reportB}
          locale={locale}
          shareUrl={shareUrl}
        />
      </div>
    </div>
  );
}
