import { describe, expect, it } from "vitest";
import { evaluateSecurityPosture } from "@/lib/audit/scoring";
import { FIX_STACK_ORDER, generateSmartFixes } from "@/lib/audit/fixes";
import { generateJsonReport, generateMarkdownReport } from "@/lib/audit/export";
import type { ScanReport } from "@/lib/audit/types";

describe("Dynamic Smart Fix Generator & Report Exporter", () => {
  it("generates remediation configs ONLY for missing or weak headers and omits passing ones", () => {
    // 6 headers passing, only X-Frame-Options (missing) and Permissions-Policy (missing) failing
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

      // Must include missing headers
      if (stackId === "express") {
        expect(snippet.code).toContain("X-Frame-Options");
        expect(snippet.code).toContain("Permissions-Policy");
      } else {
        expect(snippet.code).toContain("X-Frame-Options");
        expect(snippet.code).toContain("Permissions-Policy");
      }

      // Must strictly OMIT all 6 passing headers
      expect(snippet.code).not.toContain("Strict-Transport-Security");
      expect(snippet.code).not.toContain("Content-Security-Policy");
      expect(snippet.code).not.toContain("X-Content-Type-Options");
      expect(snippet.code).not.toContain("Referrer-Policy");
      expect(snippet.code).not.toContain("Cross-Origin-Opener-Policy");
      expect(snippet.code).not.toContain("Cross-Origin-Resource-Policy");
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

  it("exports clean Markdown and JSON reports", () => {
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
      redirects: [],
      score: evaluation.score,
      grade: evaluation.grade,
      breakdown: evaluation.breakdown,
      headers: evaluation.headers,
      leaks: evaluation.leaks,
      cookies: evaluation.cookies,
      rawHeaders: evaluation.rawHeaders,
      tls: {
        available: true,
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
        error: null,
      },
      dns: {
        domain: "example.com",
        caa: { status: "present", records: ['0 issue "digicert.com"'], detail: "CAA present", detailId: "CAA ada" },
        spf: { status: "present", records: ["v=spf1 -all"], detail: "SPF present", detailId: "SPF ada" },
        dmarc: { status: "present", records: ["v=DMARC1; p=reject"], detail: "DMARC present", detailId: "DMARC ada" },
      },
      fixes,
      missingOrWeakCount: evaluation.missingOrWeakCount,
    };

    const md = generateMarkdownReport(mockReport);
    expect(md).toContain("# ShieldPeek Security Audit Report — `example.com`");
    expect(md).toContain("TLSv1.3");
    expect(md).toContain("## 6. Recommended Remediation");

    const json = JSON.parse(generateJsonReport(mockReport)) as { generator: string; report: ScanReport };
    expect(json.generator).toBe("ShieldPeek/1.0");
    expect(json.report.hostname).toBe("example.com");
  });
});
