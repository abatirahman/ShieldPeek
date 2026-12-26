import type { AuditStatus, ScanReport } from "@/lib/audit/types";

function formatAuditStatus(status: AuditStatus): string {
  if (status === "pass") return "PASS";
  if (status === "warn") return "WARN";
  if (status === "unchecked") return "COULD NOT CHECK";
  return "FAIL";
}

function escapeMdCell(text: string): string {
  return text.replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

/**
 * Generates a clean, engineering-grade Markdown (.md) audit report for a scan.
 */
export function generateMarkdownReport(report: ScanReport): string {
  const lines: string[] = [];

  const provisionalSuffix = report.scoreIsProvisional ? " — **Provisional**" : "";
  const gradeSummary =
    report.completeness === "unscored"
      ? "**Unscored** (Main HTTP response could not be checked)"
      : report.completeness === "incomplete"
        ? `**Incomplete** (Verified HTTP score: ${report.score ?? 0}/100${provisionalSuffix} — letter grade withheld)`
        : `**${report.grade}** (${report.score}/100)`;

  const httpStatusDisplay =
    report.statusCode !== null ? `HTTP ${report.statusCode}` : "No HTTP response";

  lines.push(`# ShieldPeek Security Audit Report — \`${report.hostname}\``);
  lines.push("");
  lines.push(`- **Target Input:** \`${report.inputUrl}\``);
  lines.push(`- **Final Endpoint:** \`${report.finalUrl}\` (${httpStatusDisplay})`);
  lines.push(`- **Result Completeness:** \`${report.completeness.toUpperCase()}\``);
  lines.push(`- **Overall Evaluation:** ${gradeSummary}`);
  lines.push(`- **Response Time:** ${report.responseTimeMs} ms`);
  lines.push(`- **Scanned At:** ${report.scannedAt}`);
  lines.push("");

  if (report.scoreIsProvisional && report.provisionalReason) {
    lines.push(`> **Note:** ${report.provisionalReason}`);
    lines.push("");
  }

  if (report.uncheckedItems.length > 0) {
    lines.push("## Unchecked Items (Could Not Check)");
    lines.push("");
    for (const reason of report.uncheckedItems) {
      lines.push(`- ${reason}`);
    }
    lines.push("");
  }

  lines.push("## 1. Score Breakdown");
  lines.push("");
  if (report.completeness === "unscored") {
    lines.push(
      `- **Scoring Skipped:** ${report.httpOutcomeReason ?? "Main HTTP response could not be checked."}`
    );
  } else {
    lines.push(
      `- **Core HTTP Headers:** ${report.breakdown.headerPoints} / ${report.breakdown.maxHeaderPoints} pts`
    );
    lines.push(`- **Info-Leak Deduction:** -${report.breakdown.leakDeduction} pts`);
    lines.push(`- **Cookie Security Deduction:** -${report.breakdown.cookieDeduction} pts`);
    if (report.breakdown.tlsBonusOrPenalty !== 0) {
      lines.push(`- **Transport Penalty (Non-HTTPS):** ${report.breakdown.tlsBonusOrPenalty} pts`);
    }
  }
  lines.push("");

  lines.push("## 2. HTTP Security Headers (8 Core Controls)");
  lines.push("");
  lines.push("| Header | Status | Severity | Score | Raw Evidence | Reference |");
  lines.push("| :--- | :---: | :---: | :---: | :--- | :--- |");
  for (const h of report.headers) {
    const ev = escapeMdCell(h.rawEvidence.slice(0, 90)) + (h.rawEvidence.length > 90 ? "…" : "");
    lines.push(
      `| **${h.headerName}** | **${formatAuditStatus(h.status)}** | ${h.severity.toUpperCase()} | ${h.score}/${h.maxScore} | \`${ev}\` | [${escapeMdCell(h.referenceLabel)}](${h.referenceUrl}) |`
    );
  }
  lines.push("");

  lines.push("## 3. Server Leakage & Cookie Security");
  lines.push("");
  const activeLeaks = report.leaks.filter((l) => l.status !== "pass");
  if (report.completeness === "unscored") {
    lines.push("- **Server & Cookie Audit:** Skipped because main HTTP response could not be checked.");
  } else if (activeLeaks.length === 0) {
    lines.push("- **Server Info Leakage:** None detected (0 version-leaking headers).");
  } else {
    for (const leak of activeLeaks) {
      lines.push(
        `- **Leak [${leak.status.toUpperCase()} · ${leak.severity.toUpperCase()}] \`${leak.rawEvidence}\`** — ${leak.description} ([${leak.referenceLabel}](${leak.referenceUrl}))`
      );
    }
  }

  if (report.completeness !== "unscored") {
    if (report.cookies.length === 0) {
      lines.push("- **Set-Cookie Audit:** No cookies set on initial response.");
    } else {
      lines.push("");
      lines.push("### Audited Cookies");
      for (const c of report.cookies) {
        lines.push(
          `- **\`${c.name}\`** [${formatAuditStatus(c.status)} · ${c.severity.toUpperCase()}] — \`${c.rawEvidence}\`${
            c.issues.length > 0 ? ` — ${c.issues.join(" ")}` : ""
          } ([${c.referenceLabel}](${c.referenceUrl}))`
        );
      }
    }
  }
  lines.push("");

  lines.push("## 4. SSL / TLS Certificate & Transport");
  lines.push("");
  lines.push(`- **Check Status:** ${formatAuditStatus(report.tls.status)} (${report.tls.severity.toUpperCase()})`);
  lines.push(`- **Raw Evidence:** \`${report.tls.rawEvidence}\``);
  if (report.tls.available) {
    lines.push(`- **Protocol:** \`${report.tls.protocol ?? "Unknown"}\``);
    lines.push(`- **Cipher Suite:** \`${report.tls.cipherName ?? "Unknown"}\``);
    lines.push(`- **Issuer:** ${report.tls.issuer ?? "Unknown"}`);
    lines.push(`- **Subject:** ${report.tls.subject ?? report.hostname}`);
    lines.push(`- **Valid From:** ${report.tls.validFrom ?? "N/A"}`);
    lines.push(
      `- **Expires On:** ${report.tls.validTo ?? "N/A"} (${report.tls.daysRemaining ?? "N/A"} days remaining)`
    );
    lines.push(`- **SAN Count:** ${report.tls.sanCount}`);
    lines.push(
      `- **Trusted CA Chain:** ${
        report.tls.authorized ? "Yes" : `No (${report.tls.authorizationError ?? "untrusted"})`
      }`
    );
  }
  lines.push(
    `- **HTTP → HTTPS Redirect:** ${
      report.tls.httpToHttpsStatus === "unchecked"
        ? "Could not check (port 80 timed out)"
        : report.tls.redirectsHttpToHttps === true
          ? "Enforced"
          : report.tls.redirectsHttpToHttps === false
            ? "Not Enforced"
            : "Port 80 closed (HTTPS-only)"
    }`
  );
  lines.push(`- **Reference:** [${report.tls.referenceLabel}](${report.tls.referenceUrl})`);
  lines.push("");

  lines.push("## 5. DNS Security Records");
  lines.push("");
  lines.push(
    `- **CAA (${report.dns.domain}):** ${report.dns.caa.status.toUpperCase()} — ${report.dns.caa.detail}`
  );
  lines.push(
    `- **SPF (${report.dns.domain}):** ${report.dns.spf.status.toUpperCase()} — ${report.dns.spf.detail}`
  );
  lines.push(
    `- **DMARC (_dmarc.${report.dns.domain}):** ${report.dns.dmarc.status.toUpperCase()} — ${report.dns.dmarc.detail}`
  );
  lines.push("");

  if (report.missingOrWeakCount > 0) {
    lines.push("## 6. Recommended Remediation (Nginx & Next.js)");
    lines.push("");
    lines.push("### Nginx");
    lines.push("```nginx");
    lines.push(report.fixes.nginx.code);
    lines.push("```");
    lines.push("");
    lines.push("### Next.js (`next.config.ts`)");
    lines.push("```ts");
    lines.push(report.fixes.nextjs.code);
    lines.push("```");
    lines.push("");
  }

  lines.push("---");
  lines.push("_Generated by **ShieldPeek** — Live Web Security Header, SSL/TLS & DNS Auditor (no scan history stored)._");

  return lines.join("\n");
}

function redactCookieHeaderValue(rawCookie: string): string {
  const trimmed = rawCookie.trim();
  const segments = trimmed.split(";").map((s) => s.trim()).filter(Boolean);
  const nameVal = segments[0] ?? "";
  const eqIndex = nameVal.indexOf("=");
  const name = eqIndex > 0 ? nameVal.slice(0, eqIndex).trim() : nameVal || "unnamed_cookie";
  const rawValue = eqIndex >= 0 ? nameVal.slice(eqIndex + 1) : "";
  const maskedVal = !rawValue
    ? "<empty>"
    : rawValue.length <= 4
      ? `<redacted (${rawValue.length} chars)>`
      : `${rawValue.slice(0, 2)}… (${rawValue.length} chars)`;
  const attrSummary = segments.slice(1).join("; ");
  return `${name}=${maskedVal}${attrSummary ? `; ${attrSummary}` : ""}`;
}

/**
 * Generates a formatted JSON (.json) audit report string with Set-Cookie values redacted.
 */
export function generateJsonReport(report: ScanReport): string {
  const sanitizedReport: ScanReport = {
    ...report,
    rawHeaders: report.rawHeaders.map((entry) =>
      entry.name.toLowerCase() === "set-cookie"
        ? { name: entry.name, value: redactCookieHeaderValue(entry.value) }
        : entry
    ),
  };

  return JSON.stringify(
    {
      generator: "ShieldPeek/1.0",
      exportedAt: new Date().toISOString(),
      report: sanitizedReport,
    },
    null,
    2
  );
}
