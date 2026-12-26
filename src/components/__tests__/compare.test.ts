import { describe, expect, it } from "vitest";
import { canDeclareOverallWinner } from "@/components/CompareView";
import { evaluateSecurityPosture } from "@/lib/audit/scoring";
import { generateSmartFixes } from "@/lib/audit/fixes";
import type { ScanReport } from "@/lib/audit/types";

function makeBaseReport(overrides?: Partial<ScanReport>): ScanReport {
  const ev = evaluateSecurityPosture({
    headers: { "X-Content-Type-Options": "nosniff" },
    isHttps: true,
  });
  return {
    inputUrl: "example.com",
    normalizedUrl: "https://example.com/",
    finalUrl: "https://example.com/",
    hostname: "example.com",
    statusCode: 200,
    responseTimeMs: 120,
    scannedAt: "2026-12-26T00:00:00.000Z",
    completeness: "complete",
    httpOutcome: "ok",
    httpOutcomeReason: null,
    httpOutcomeReasonId: null,
    uncheckedItems: [],
    uncheckedItemsId: [],
    redirects: [],
    score: ev.score,
    scoreIsProvisional: false,
    provisionalMaxDeduction: 0,
    provisionalReason: null,
    provisionalReasonId: null,
    grade: ev.grade,
    breakdown: ev.breakdown,
    cspReportOnly: null,
    headers: ev.headers,
    leaks: ev.leaks,
    cookies: ev.cookies,
    findings: [],
    rawHeaders: ev.rawHeaders,
    tls: {
      available: true,
      status: "pass",
      severity: "info",
      checkedHost: "example.com",
      protocol: "TLSv1.3",
      cipherName: "TLS_AES_256_GCM_SHA384",
      cipherVersion: "TLSv1.3",
      issuer: "Let's Encrypt",
      subject: "example.com",
      validFrom: "2026-01-01T00:00:00.000Z",
      validTo: "2027-01-01T00:00:00.000Z",
      daysRemaining: 180,
      isExpired: false,
      isExpiringSoon: false,
      sanCount: 1,
      sanPreview: ["example.com"],
      authorized: true,
      authorizationError: null,
      redirectsHttpToHttps: true,
      httpToHttpsStatus: "pass",
      rawEvidence: "TLSv1.3",
      explanation: "OK",
      explanationId: "OK",
      fix: "None",
      fixId: "Tidak ada",
      referenceUrl:
        "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
      referenceLabel: "OWASP TLS",
      error: null,
    },
    dns: {
      domain: "example.com",
      caa: {
        status: "present",
        severity: "info",
        records: ['0 issue "letsencrypt.org"'],
        rawEvidence: "CAA",
        detail: "OK",
        detailId: "OK",
        fix: "None",
        fixId: "Tidak ada",
        referenceUrl:
          "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
        referenceLabel: "OWASP TLS",
      },
      spf: {
        status: "present",
        severity: "info",
        records: ["v=spf1 -all"],
        rawEvidence: "SPF",
        detail: "OK",
        detailId: "OK",
        fix: "None",
        fixId: "Tidak ada",
        referenceUrl: "https://developer.mozilla.org/en-US/docs/Web/Security",
        referenceLabel: "MDN",
      },
      dmarc: {
        status: "present",
        severity: "info",
        records: ["v=DMARC1; p=reject"],
        rawEvidence: "DMARC",
        detail: "OK",
        detailId: "OK",
        fix: "None",
        fixId: "Tidak ada",
        referenceUrl: "https://developer.mozilla.org/en-US/docs/Web/Security",
        referenceLabel: "MDN",
      },
    },
    fixes: generateSmartFixes(ev.headers),
    missingOrWeakCount: ev.missingOrWeakCount,
    ...overrides,
  };
}

describe("CompareView Winner Eligibility Guard (Phase 2)", () => {
  it("allows winner declaration only when both reports are complete and non-provisional", () => {
    const completeA = makeBaseReport({ score: 96, grade: "A+" });
    const completeB = makeBaseReport({ score: 70, grade: "C" });
    expect(canDeclareOverallWinner(completeA, completeB)).toBe(true);
  });

  it("refuses to declare a winner if either report is unscored, incomplete, or provisional", () => {
    const complete = makeBaseReport({ score: 96, grade: "A+" });
    const unscored = makeBaseReport({
      completeness: "unscored",
      score: null,
      grade: null,
    });
    const incomplete = makeBaseReport({
      completeness: "incomplete",
      score: 90,
      grade: null,
    });
    const provisional = makeBaseReport({
      completeness: "complete",
      scoreIsProvisional: true,
      score: 95,
      grade: "A+",
    });

    expect(canDeclareOverallWinner(complete, unscored)).toBe(false);
    expect(canDeclareOverallWinner(unscored, complete)).toBe(false);
    expect(canDeclareOverallWinner(complete, incomplete)).toBe(false);
    expect(canDeclareOverallWinner(complete, provisional)).toBe(false);
  });
});
