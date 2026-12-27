import { describe, expect, it } from "vitest";
import { buildUncheckedHeaders, evaluateSecurityPosture } from "@/lib/audit/scoring";
import { FIX_STACK_ORDER, generateSmartFixes } from "@/lib/audit/fixes";
import { generateJsonReport, generateMarkdownReport } from "@/lib/audit/export";
import type { ScanReport } from "@/lib/audit/types";

describe("Dynamic Smart Fix Generator & Report Exporter (Phase 1)", () => {
  it("generates remediation configs ONLY for missing or weak headers and omits passing ones", () => {
    const evaluation = evaluateSecurityPosture({
      headers: {
        "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
        "Content-Security-Policy": "default-src 'self'; script-src 'self'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Resource-Policy": "same-origin",
      },
      isHttps: true,
    });

    const fixes = generateSmartFixes(evaluation.headers);

    expect(FIX_STACK_ORDER).toHaveLength(8);

    for (const stackId of FIX_STACK_ORDER) {
      const snippet = fixes[stackId];
      expect(snippet.targetedHeaders).toEqual(["X-Frame-Options", "Permissions-Policy"]);

      expect(snippet.code).toContain("X-Frame-Options");
      expect(snippet.code).toContain("Permissions-Policy");

      expect(snippet.code).not.toContain("Strict-Transport-Security");
      expect(snippet.code).not.toContain("Content-Security-Policy");
      expect(snippet.code).not.toContain("X-Content-Type-Options");
      expect(snippet.code).not.toContain("Referrer-Policy");
      expect(snippet.code).not.toContain("Cross-Origin-Opener-Policy");
      expect(snippet.code).not.toContain("Cross-Origin-Resource-Policy");
    }
  });

  it("emits Content-Security-Policy-Report-Only (without upgrade-insecure-requests) and HSTS max-age=86400 by default across all 8 stacks", () => {
    const evaluation = evaluateSecurityPosture({
      headers: {},
      isHttps: true,
    });

    const fixes = generateSmartFixes(evaluation.headers);
    for (const stackId of FIX_STACK_ORDER) {
      const snippet = fixes[stackId];
      expect(snippet.targetedHeaders).toContain("Content-Security-Policy-Report-Only");
      expect(snippet.targetedHeaders).not.toContain("Content-Security-Policy");

      if (stackId === "express") {
        expect(snippet.code).toContain("reportOnly: true");
        expect(snippet.code).not.toContain("upgradeInsecureRequests");
        expect(snippet.code).toContain("maxAge: 86400");
        expect(snippet.code).toContain("includeSubDomains: false");
        expect(snippet.code).toContain("preload: false");
        expect(snippet.code).toContain('crossOriginOpenerPolicy: { policy: "same-origin-allow-popups" }');
      } else {
        expect(snippet.code).toContain("Content-Security-Policy-Report-Only");
        expect(snippet.code).not.toContain("upgrade-insecure-requests");
        expect(snippet.code).toContain("max-age=86400");
        expect(snippet.code).not.toContain("max-age=86400; includeSubDomains");
        expect(snippet.code).not.toContain("preload");
        expect(snippet.code).toContain("same-origin-allow-popups");
      }
    }
  });

  it("supports explicit enforcing CSP mode and opt-in HSTS includeSubDomains / preload across all 8 stacks", () => {
    const evaluation = evaluateSecurityPosture({
      headers: {},
      isHttps: true,
    });

    const subOnly = generateSmartFixes(evaluation.headers, {
      cspMode: "enforce",
      hstsIncludeSubDomains: true,
    });

    for (const stackId of FIX_STACK_ORDER) {
      const snippet = subOnly[stackId];
      expect(snippet.targetedHeaders).toContain("Content-Security-Policy");
      expect(snippet.targetedHeaders).not.toContain("Content-Security-Policy-Report-Only");

      if (stackId === "express") {
        expect(snippet.code).toContain("reportOnly: false");
        expect(snippet.code).toContain("upgradeInsecureRequests");
        expect(snippet.code).toContain("maxAge: 86400");
        expect(snippet.code).toContain("includeSubDomains: true");
        expect(snippet.code).toContain("preload: false");
      } else {
        expect(snippet.code).not.toContain("Content-Security-Policy-Report-Only");
        expect(snippet.code).toContain("Content-Security-Policy");
        expect(snippet.code).toContain("upgrade-insecure-requests");
        expect(snippet.code).toContain("max-age=86400; includeSubDomains");
        expect(snippet.code).not.toContain("preload");
      }
    }

    const withPreload = generateSmartFixes(evaluation.headers, {
      cspMode: "report-only",
      hstsPreload: true,
    });
    for (const stackId of FIX_STACK_ORDER) {
      if (stackId === "express") {
        expect(withPreload[stackId].code).toContain("maxAge: 63072000");
        expect(withPreload[stackId].code).toContain("includeSubDomains: true");
        expect(withPreload[stackId].code).toContain("preload: true");
      } else {
        expect(withPreload[stackId].code).toContain("max-age=63072000; includeSubDomains; preload");
      }
    }
  });

  it("does not treat unchecked headers as missing headers", () => {
    const unchecked = buildUncheckedHeaders("HTTP timed out", "HTTP timeout");
    const fixes = generateSmartFixes(unchecked);
    for (const stackId of FIX_STACK_ORDER) {
      expect(fixes[stackId].targetedHeaders).toHaveLength(0);
      expect(fixes[stackId].code).toContain("Main HTTP response could not be checked");
    }
  });

  it("returns clean no-op comments when all 8 core security headers pass", () => {
    const evaluation = evaluateSecurityPosture({
      headers: {
        "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
        "Content-Security-Policy": "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=(), microphone=()",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Resource-Policy": "same-origin",
      },
      isHttps: true,
    });

    const fixes = generateSmartFixes(evaluation.headers);
    for (const stackId of FIX_STACK_ORDER) {
      expect(fixes[stackId].targetedHeaders).toHaveLength(0);
      expect(fixes[stackId].code).toContain("All 8 core HTTP security headers passed");
    }
  });

  it("exports clean Markdown and JSON reports including completeness and unchecked items", () => {
    const evaluation = evaluateSecurityPosture({
      headers: { "X-Content-Type-Options": "nosniff" },
      isHttps: true,
    });
    const fixes = generateSmartFixes(evaluation.headers);

    const mockReport: ScanReport = {
      inputUrl: "example.com",
      normalizedUrl: "https://example.com/",
      finalUrl: "https://example.com/",
      hostname: "example.com",
      statusCode: 200,
      responseTimeMs: 142,
      scannedAt: "2026-12-25T16:00:00.000Z",
      completeness: "incomplete",
      httpOutcome: "ok",
      httpOutcomeReason: null,
      httpOutcomeReasonId: null,
      uncheckedItems: ["DNS CAA record query timed out or failed."],
      uncheckedItemsId: ["Kueri record DNS CAA mengalami timeout atau gagal."],
      redirects: [],
      score: evaluation.score,
      scoreIsProvisional: true,
      provisionalMaxDeduction: 10,
      provisionalReason:
        "Provisional score: port 80 HTTP → HTTPS redirect could not be checked; up to 10 points could still be deducted if port 80 serves plaintext HTTP without redirecting to HTTPS.",
      provisionalReasonId:
        "Skor provisional: pengalihan HTTP → HTTPS pada port 80 tidak dapat diperiksa; hingga 10 poin masih dapat dikurangi jika port 80 melayani HTTP tanpa pengalihan ke HTTPS.",
      grade: null,
      breakdown: { ...evaluation.breakdown, grade: null },
      cspReportOnly: null,
      headers: evaluation.headers,
      leaks: evaluation.leaks,
      cookies: evaluation.cookies,
      findings: [],
      rawHeaders: evaluation.rawHeaders,
      tls: {
        available: true,
        status: "pass",
        severity: "info",
        checkedHost: "example.com",
        protocol: "TLSv1.3",
        cipherName: "TLS_AES_256_GCM_SHA384",
        cipherVersion: "TLSv1.3",
        issuer: "DigiCert Inc",
        subject: "example.com",
        validFrom: "2026-01-01T00:00:00.000Z",
        validTo: "2027-01-01T00:00:00.000Z",
        daysRemaining: 240,
        isExpired: false,
        isExpiringSoon: false,
        sanCount: 2,
        sanPreview: ["example.com", "www.example.com"],
        authorized: true,
        authorizationError: null,
        redirectsHttpToHttps: true,
        httpToHttpsStatus: "pass",
        rawEvidence: "TLSv1.3 / TLS_AES_256_GCM_SHA384",
        explanation: "Valid TLSv1.3",
        explanationId: "TLSv1.3 valid",
        fix: "No change required.",
        fixId: "Tidak perlu perubahan.",
        referenceUrl:
          "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
        referenceLabel: "OWASP: TLS Cheat Sheet",
        error: null,
      },
      dns: {
        domain: "example.com",
        caa: {
          status: "unchecked",
          severity: "info",
          records: [],
          rawEvidence: "example.com CAA -> <timeout>",
          detail: "CAA timed out",
          detailId: "CAA timeout",
          fix: "Check DNS",
          fixId: "Cek DNS",
          referenceUrl:
            "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
          referenceLabel: "OWASP: TLS Cheat Sheet",
        },
        spf: {
          status: "present",
          severity: "info",
          records: ["v=spf1 -all"],
          rawEvidence: "example.com TXT -> v=spf1 -all",
          detail: "SPF present",
          detailId: "SPF ada",
          fix: "No change required.",
          fixId: "Tidak perlu perubahan.",
          referenceUrl: "https://developer.mozilla.org/en-US/docs/Web/Security",
          referenceLabel: "MDN: Web Security",
        },
        dmarc: {
          status: "present",
          severity: "info",
          records: ["v=DMARC1; p=reject"],
          rawEvidence: "_dmarc.example.com TXT -> v=DMARC1; p=reject",
          detail: "DMARC present",
          detailId: "DMARC ada",
          fix: "No change required.",
          fixId: "Tidak perlu perubahan.",
          referenceUrl: "https://developer.mozilla.org/en-US/docs/Web/Security",
          referenceLabel: "MDN: Web Security",
        },
      },
      fixes,
      missingOrWeakCount: evaluation.missingOrWeakCount,
    };

    const md = generateMarkdownReport(mockReport);
    expect(md).toContain("# ShieldPeek Security Audit Report — `example.com`");
    expect(md).toContain("**Incomplete**");
    expect(md).toContain("**Provisional**");
    expect(md).toContain("up to 10 points could still be deducted");
    expect(md).toContain("## Unchecked Items (Could Not Check)");
    expect(md).toContain("Content-Security-Policy-Report-Only");

    const json = JSON.parse(generateJsonReport(mockReport)) as {
      generator: string;
      report: ScanReport;
    };
    expect(json.generator).toBe("ShieldPeek/1.0");
    expect(json.report.completeness).toBe("incomplete");
    expect(json.report.grade).toBeNull();
  });
});
