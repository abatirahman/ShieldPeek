import type { ScanReport } from "@/lib/audit/types";

function statusEmoji(status: "pass" | "warn" | "fail"): string {
  if (status === "pass") return "PASS";
  if (status === "warn") return "WARN";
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

  lines.push(`# ShieldPeek Security Audit Report — \`${report.hostname}\``);
  lines.push("");
  lines.push(`- **Target Input:** \`${report.inputUrl}\``);
  lines.push(`- **Final Endpoint:** \`${report.finalUrl}\` (HTTP ${report.statusCode})`);
  lines.push(`- **Overall Grade:** **${report.grade}** (${report.score}/100)`);
  lines.push(`- **Response Time:** ${report.responseTimeMs} ms`);
  lines.push(`- **Scanned At:** ${report.scannedAt}`);
  lines.push("");

  lines.push("## 1. Score Breakdown");
  lines.push("");
  lines.push(
    `- **Core HTTP Headers:** ${report.breakdown.headerPoints} / ${report.breakdown.maxHeaderPoints} pts`
  );
  lines.push(`- **Info-Leak Deduction:** -${report.breakdown.leakDeduction} pts`);
  lines.push(`- **Cookie Security Deduction:** -${report.breakdown.cookieDeduction} pts`);
  if (report.breakdown.tlsBonusOrPenalty !== 0) {
    lines.push(`- **Transport Penalty (Non-HTTPS):** ${report.breakdown.tlsBonusOrPenalty} pts`);
  }
  lines.push("");

  lines.push("## 2. HTTP Security Headers (8 Core Controls)");
  lines.push("");
  lines.push("| Header | Status | Score | Current Value | Attack Vector Mitigated |");
  lines.push("| :--- | :---: | :---: | :--- | :--- |");
  for (const h of report.headers) {
    const val = h.value ? `\`${escapeMdCell(h.value.slice(0, 90))}${h.value.length > 90 ? "…" : ""}\`` : "_Not set_";
    lines.push(
      `| **${h.headerName}** | **${statusEmoji(h.status)}** | ${h.score}/${h.maxScore} | ${val} | ${escapeMdCell(h.attackVector)} |`
    );
  }
  lines.push("");

  lines.push("## 3. Server Leakage & Cookie Security");
  lines.push("");
  const activeLeaks = report.leaks.filter((l) => l.status !== "pass");
  if (activeLeaks.length === 0) {
    lines.push("- **Server Info Leakage:** None detected (0 version-leaking headers).");
  } else {
    for (const leak of activeLeaks) {
      lines.push(
        `- **Leak [${leak.status.toUpperCase()}] \`${leak.headerName}: ${leak.value}\`** — ${leak.description}`
      );
    }
  }

  if (report.cookies.length === 0) {
    lines.push("- **Set-Cookie Audit:** No cookies set on initial response.");
  } else {
    lines.push("");
    lines.push("### Audited Cookies");
    for (const c of report.cookies) {
      lines.push(
        `- **\`${c.name}\`** [${c.status.toUpperCase()}] — Secure: \`${c.secure}\`, HttpOnly: \`${c.httpOnly}\`, SameSite: \`${c.sameSite ?? "missing"}\`${
          c.issues.length > 0 ? ` (${c.issues.join(" ")})` : ""
        }`
      );
    }
  }
  lines.push("");

  lines.push("## 4. SSL / TLS Certificate & Transport");
  lines.push("");
  if (!report.tls.available) {
    lines.push(`- **Status:** Unavailable (${report.tls.error ?? "No TLS handshake"})`);
  } else {
    lines.push(`- **Protocol:** \`${report.tls.protocol ?? "Unknown"}\``);
    lines.push(`- **Cipher Suite:** \`${report.tls.cipherName ?? "Unknown"}\``);
    lines.push(`- **Issuer:** ${report.tls.issuer ?? "Unknown"}`);
    lines.push(`- **Subject:** ${report.tls.subject ?? report.hostname}`);
    lines.push(`- **Valid From:** ${report.tls.validFrom ?? "N/A"}`);
    lines.push(`- **Expires On:** ${report.tls.validTo ?? "N/A"} (${report.tls.daysRemaining ?? "N/A"} days remaining)`);
    lines.push(`- **SAN Count:** ${report.tls.sanCount}`);
    lines.push(`- **Trusted CA Chain:** ${report.tls.authorized ? "Yes" : `No (${report.tls.authorizationError ?? "untrusted"})`}`);
    lines.push(
      `- **HTTP → HTTPS Redirect:** ${
        report.tls.redirectsHttpToHttps === null
          ? "Unverified"
          : report.tls.redirectsHttpToHttps
            ? "Enforced"
            : "Not Enforced"
      }`
    );
  }
  lines.push("");

  lines.push("## 5. DNS Security Records");
  lines.push("");
  lines.push(`- **CAA (${report.dns.domain}):** ${report.dns.caa.status.toUpperCase()} — ${report.dns.caa.detail}`);
  lines.push(`- **SPF (${report.dns.domain}):** ${report.dns.spf.status.toUpperCase()} — ${report.dns.spf.detail}`);
  lines.push(`- **DMARC (_dmarc.${report.dns.domain}):** ${report.dns.dmarc.status.toUpperCase()} — ${report.dns.dmarc.detail}`);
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
  lines.push("_Generated by **ShieldPeek** — Stateless Web Security Header, SSL/TLS & DNS Auditor._");

  return lines.join("\n");
}

/**
 * Generates a formatted JSON (.json) audit report string.
 */
export function generateJsonReport(report: ScanReport): string {
  return JSON.stringify(
    {
      generator: "ShieldPeek/1.0",
      exportedAt: new Date().toISOString(),
      report,
    },
    null,
    2
  );
}
