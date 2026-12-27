import { afterEach, describe, expect, it, vi } from "vitest";
import dns from "node:dns/promises";
import http from "node:http";
import tls from "node:tls";
import { EventEmitter } from "node:events";
import { generateJsonReport, generateMarkdownReport } from "@/lib/audit/export";
import { auditCookies, evaluateSecurityPosture, toReportOnlyCsp } from "@/lib/audit/scoring";
import {
  detectHttpCheckOutcome,
  runFullSecurityScan,
  ScanExecutionError,
  type PinnedHttpResponse,
} from "@/lib/audit/scanner";

const FULL_PASSING_HEADERS: Record<string, string> = {
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'",
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Resource-Policy": "same-origin",
};

function mockHealthyTlsAndDns() {
  vi.spyOn(dns, "resolveCaa").mockResolvedValue([{ critical: 0, issue: "letsencrypt.org" }]);
  vi.spyOn(dns, "resolveTxt").mockImplementation(async (host: string) => {
    if (host.startsWith("_dmarc.")) {
      return [["v=DMARC1; p=reject"]];
    }
    return [["v=spf1 -all"]];
  });

  // Port 80 HTTP -> HTTPS probe returns 301 -> https://
  vi.spyOn(http, "request").mockImplementation(((
    _opts: http.RequestOptions,
    cb?: (res: http.IncomingMessage) => void
  ) => {
    const reqEmitter = new EventEmitter() as unknown as http.ClientRequest;
    reqEmitter.setTimeout = vi.fn(() => reqEmitter);
    reqEmitter.destroy = vi.fn(() => reqEmitter);
    reqEmitter.end = vi.fn(() => {
      const resEmitter = new EventEmitter() as unknown as http.IncomingMessage;
      resEmitter.statusCode = 301;
      resEmitter.rawHeaders = ["Location", "https://example.com/"];
      resEmitter.destroy = vi.fn();
      cb?.(resEmitter);
      return reqEmitter;
    });
    return reqEmitter;
  }) as unknown as typeof http.request);

  vi.spyOn(tls, "connect").mockImplementation(() => {
    const sock = new EventEmitter() as unknown as tls.TLSSocket;
    sock.authorized = true;
    sock.authorizationError = undefined as unknown as Error;
    sock.getProtocol = () => "TLSv1.3";
    sock.getCipher = () => ({
      name: "TLS_AES_256_GCM_SHA384",
      standardName: "TLS_AES_256_GCM_SHA384",
      version: "TLSv1.3",
    });
    sock.getPeerCertificate = (() => ({
      subject: { CN: "example.com" },
      issuer: { O: "Let's Encrypt", CN: "E5" },
      valid_from: "Jan 01 00:00:00 2026 GMT",
      valid_to: "Jan 01 00:00:00 2028 GMT",
      subjectaltname: "DNS:example.com, DNS:www.example.com",
    })) as unknown as tls.TLSSocket["getPeerCertificate"];
    sock.destroy = vi.fn(() => sock);
    queueMicrotask(() => {
      sock.emit("secureConnect");
    });
    return sock;
  });
}

describe("Deterministic Scoring Engine, Provisional Port-80 & HTTP Status Rules (Phase 1)", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("awards A+ (100/100) when all 8 core security headers are strong and no leaks exist", () => {
    const result = evaluateSecurityPosture({
      headers: {
        ...FULL_PASSING_HEADERS,
        Server: "cloudflare",
      },
      setCookies: ["__Host-sess=abc123xyz987; Path=/; Secure; HttpOnly; SameSite=Strict"],
      isHttps: true,
    });

    expect(result.score).toBe(100);
    expect(result.grade).toBe("A+");
    expect(result.missingOrWeakCount).toBe(0);
    expect(result.headers.every((h) => h.status === "pass")).toBe(true);
    const hstsHeader = result.headers.find((h) => h.key === "strict-transport-security");
    expect(hstsHeader?.recommendedValue).toBe("max-age=86400");
    const coopHeader = result.headers.find((h) => h.key === "cross-origin-opener-policy");
    expect(coopHeader?.recommendedValue).toBe("same-origin-allow-popups");
    expect(coopHeader?.status).toBe("pass");
    expect(coopHeader?.score).toBe(7);

    const coopAllowPopups = evaluateSecurityPosture({
      headers: {
        ...FULL_PASSING_HEADERS,
        "Cross-Origin-Opener-Policy": "same-origin-allow-popups",
      },
      isHttps: true,
    });
    expect(coopAllowPopups.score).toBe(100);
    expect(
      coopAllowPopups.headers.find((h) => h.key === "cross-origin-opener-policy")?.status
    ).toBe("pass");
    expect(result.cookies[0]?.status).toBe("pass");

    for (const h of result.headers) {
      expect(h.rawEvidence.length).toBeGreaterThan(0);
      expect(h.referenceUrl).toMatch(
        /^https:\/\/(developer\.mozilla\.org|cheatsheetseries\.owasp\.org)/
      );
    }
  });

  it("grades F (0/100) when all 8 core security headers are missing on a verified HTTP response", () => {
    const result = evaluateSecurityPosture({
      headers: {
        "Content-Type": "text/html; charset=utf-8",
      },
      isHttps: true,
    });

    expect(result.score).toBe(0);
    expect(result.grade).toBe("F");
    expect(result.missingOrWeakCount).toBe(8);
    expect(result.headers.every((h) => h.status === "fail")).toBe(true);
  });

  it("recommends Content-Security-Policy-Report-Only before enforcing CSP and detects existing Report-Only header", () => {
    const result = evaluateSecurityPosture({
      headers: {
        "Content-Security-Policy-Report-Only": "default-src 'self'; report-uri /csp-report",
      },
      isHttps: true,
    });

    const csp = result.headers.find((h) => h.key === "content-security-policy");
    expect(csp?.status).toBe("fail");
    expect(csp?.reportOnlyValue).toContain("default-src 'self'");
    expect(csp?.rawEvidence).toContain("Content-Security-Policy-Report-Only:");
    expect(csp?.fix).toContain("Content-Security-Policy-Report-Only");
  });

  it("flags weak CSP ('unsafe-inline' / 'unsafe-eval') and short HSTS max-age as warn", () => {
    const result = evaluateSecurityPosture({
      headers: {
        ...FULL_PASSING_HEADERS,
        "Content-Security-Policy": "default-src 'self' 'unsafe-inline' 'unsafe-eval'",
        "Strict-Transport-Security": "max-age=3600",
      },
      isHttps: true,
    });

    const csp = result.headers.find((h) => h.key === "content-security-policy");
    const hsts = result.headers.find((h) => h.key === "strict-transport-security");

    expect(csp?.status).toBe("warn");
    expect(csp?.severity).toBe("medium");
    expect(hsts?.status).toBe("warn");
    expect(result.score).toBeLessThan(95);
    expect(result.missingOrWeakCount).toBe(2);
  });

  it("applies info-leak deductions when Server, X-Powered-By, or X-AspNet-Version expose versions", () => {
    const result = evaluateSecurityPosture({
      headers: {
        ...FULL_PASSING_HEADERS,
        Server: "Apache/2.4.52 (Ubuntu)",
        "X-Powered-By": "PHP/8.2.10",
        "X-AspNet-Version": "4.0.30319",
      },
      isHttps: true,
    });

    expect(result.breakdown.leakDeduction).toBe(15);
    expect(result.score).toBe(85);
    expect(result.grade).toBe("A");
    expect(result.leaks.filter((l) => l.status === "fail")).toHaveLength(3);
  });

  it("audits Set-Cookie flags (Secure, HttpOnly, SameSite) and deducts points for insecure cookies", () => {
    const result = evaluateSecurityPosture({
      headers: FULL_PASSING_HEADERS,
      setCookies: ["session_token=secret123456; Path=/", "tracking=xyz; SameSite=None"],
      isHttps: true,
    });

    expect(result.cookies).toHaveLength(2);
    expect(result.cookies[0]?.status).toBe("fail");
    expect(result.cookies[0]?.severity).toBe("high");
    expect(result.cookies[1]?.status).toBe("fail");
    expect(result.breakdown.cookieDeduction).toBeGreaterThan(0);
    expect(result.score).toBeLessThan(100);
  });

  it("detects WAF challenge responses and marks main HTTP unscored (score: null, grade: null)", async () => {
    const wafOutcome = detectHttpCheckOutcome(
      403,
      new Map([
        ["server", "cloudflare"],
        ["cf-mitigated", "challenge"],
      ]),
      "<html><title>Just a moment...</title></html>"
    );
    expect(wafOutcome.outcome).toBe("waf_blocked");

    vi.spyOn(dns, "resolveCaa").mockRejectedValue(
      Object.assign(new Error("ENODATA"), { code: "ENODATA" })
    );
    vi.spyOn(dns, "resolveTxt").mockResolvedValue([["v=spf1 -all"]]);
    vi.spyOn(http, "request").mockImplementation((() => {
      const reqEmitter = new EventEmitter() as unknown as http.ClientRequest;
      reqEmitter.setTimeout = vi.fn(() => reqEmitter);
      reqEmitter.destroy = vi.fn(() => reqEmitter);
      reqEmitter.end = vi.fn(() => {
        queueMicrotask(() => {
          reqEmitter.emit("error", Object.assign(new Error("ETIMEDOUT"), { code: "ETIMEDOUT" }));
        });
        return reqEmitter;
      });
      return reqEmitter;
    }) as unknown as typeof http.request);
    vi.spyOn(tls, "connect").mockImplementation(() => {
      const sock = new EventEmitter() as unknown as tls.TLSSocket;
      sock.destroy = vi.fn(() => sock);
      queueMicrotask(() => {
        sock.emit("error", Object.assign(new Error("ETIMEDOUT"), { code: "ETIMEDOUT" }));
      });
      return sock;
    });

    const mockLookup = vi.fn().mockResolvedValue([{ address: "93.184.216.34", family: 4 }]);
    const mockTimeoutRequest = vi
      .fn()
      .mockRejectedValue(
        Object.assign(new ScanExecutionError("Timed out", 504, "ETIMEDOUT"), { code: "ETIMEDOUT" })
      );

    const report = await runFullSecurityScan("https://timeout-site.example.com", {
      lookupFn: mockLookup,
      requestFn: mockTimeoutRequest,
    });

    expect(report.completeness).toBe("unscored");
    expect(report.score).toBeNull();
    expect(report.grade).toBeNull();
    expect(report.headers.every((h) => h.status === "unchecked")).toBe(true);
  });

  it("withholds letter grade (completeness: 'incomplete', grade: null) when main HTTP succeeds but DNS/TLS times out", async () => {
    vi.spyOn(dns, "resolveCaa").mockRejectedValue(
      Object.assign(new Error("queryCaa ETIMEOUT"), { code: "ETIMEOUT" })
    );
    vi.spyOn(dns, "resolveTxt").mockResolvedValue([["v=spf1 -all"], ["v=DMARC1; p=reject"]]);

    vi.spyOn(tls, "connect").mockImplementation(() => {
      const sock = new EventEmitter() as unknown as tls.TLSSocket;
      sock.destroy = vi.fn(() => sock);
      queueMicrotask(() => {
        sock.emit("timeout");
      });
      return sock;
    });

    const mockLookup = vi.fn().mockResolvedValue([{ address: "93.184.216.34", family: 4 }]);
    const rawHeaders = Object.entries(FULL_PASSING_HEADERS).map(([name, value]) => ({
      name,
      value,
    }));
    const headerMap = new Map(rawHeaders.map((h) => [h.name.toLowerCase(), h.value]));

    const mockOkRequest = vi.fn(async (): Promise<PinnedHttpResponse> => ({
      statusCode: 200,
      rawHeaders,
      headerMap,
      setCookies: [],
      location: null,
      bodySnippet: "<!doctype html><html><body>OK</body></html>",
      bytesRead: 43,
      truncatedBody: false,
    }));

    const report = await runFullSecurityScan("http://partial.example.com", {
      lookupFn: mockLookup,
      requestFn: mockOkRequest,
    });

    const baselineHttpScore = evaluateSecurityPosture({
      headers: FULL_PASSING_HEADERS,
      isHttps: false,
    }).score;

    expect(report.completeness).toBe("incomplete");
    expect(report.score).toBe(75);
    expect(report.score).toBe(baselineHttpScore);
    expect(report.grade).toBeNull();
    expect(report.uncheckedItems.length).toBeGreaterThanOrEqual(2);
    expect(report.dns.caa.status).toBe("unchecked");
    expect(report.tls.status).toBe("unchecked");
  });

  it("labels score as provisional and explains up to 10 points could still be deducted when port-80 probe is unchecked", async () => {
    mockHealthyTlsAndDns();

    // Override port-80 http.request probe to time out (`ETIMEDOUT`)
    vi.spyOn(http, "request").mockImplementation((() => {
      const reqEmitter = new EventEmitter() as unknown as http.ClientRequest;
      reqEmitter.setTimeout = vi.fn(() => reqEmitter);
      reqEmitter.destroy = vi.fn(() => reqEmitter);
      reqEmitter.end = vi.fn(() => {
        queueMicrotask(() => {
          reqEmitter.emit("error", Object.assign(new Error("ETIMEDOUT"), { code: "ETIMEDOUT" }));
        });
        return reqEmitter;
      });
      return reqEmitter;
    }) as unknown as typeof http.request);

    const mockLookup = vi.fn().mockResolvedValue([{ address: "93.184.216.34", family: 4 }]);
    const rawHeaders = Object.entries(FULL_PASSING_HEADERS).map(([name, value]) => ({
      name,
      value,
    }));
    const headerMap = new Map(rawHeaders.map((h) => [h.name.toLowerCase(), h.value]));

    const mockHttpsMainRequest = vi.fn(async (): Promise<PinnedHttpResponse> => ({
      statusCode: 200,
      rawHeaders,
      headerMap,
      setCookies: [],
      location: null,
      bodySnippet: "<html>OK</html>",
      bytesRead: 15,
      truncatedBody: false,
    }));

    const report = await runFullSecurityScan("https://example.com", {
      lookupFn: mockLookup,
      requestFn: mockHttpsMainRequest,
    });

    expect(report.completeness).toBe("incomplete");
    expect(report.grade).toBeNull();
    expect(report.score).toBe(100);
    expect(report.scoreIsProvisional).toBe(true);
    expect(report.provisionalMaxDeduction).toBe(10);
    expect(report.provisionalReason).toContain("up to 10 points could still be deducted");
    expect(report.tls.httpToHttpsStatus).toBe("unchecked");

    // Verify that if port 80 DOES serve plaintext 200 OK without redirecting, 10 points ARE deducted
    vi.spyOn(http, "request").mockImplementation(((
      _opts: http.RequestOptions,
      cb?: (res: http.IncomingMessage) => void
    ) => {
      const reqEmitter = new EventEmitter() as unknown as http.ClientRequest;
      reqEmitter.setTimeout = vi.fn(() => reqEmitter);
      reqEmitter.destroy = vi.fn(() => reqEmitter);
      reqEmitter.end = vi.fn(() => {
        const resEmitter = new EventEmitter() as unknown as http.IncomingMessage;
        resEmitter.statusCode = 200;
        resEmitter.rawHeaders = ["Content-Type", "text/html"];
        resEmitter.destroy = vi.fn();
        cb?.(resEmitter);
        return reqEmitter;
      });
      return reqEmitter;
    }) as unknown as typeof http.request);

    const nonRedirectReport = await runFullSecurityScan("https://example.com", {
      lookupFn: mockLookup,
      requestFn: mockHttpsMainRequest,
    });
    expect(nonRedirectReport.completeness).toBe("complete");
    expect(nonRedirectReport.scoreIsProvisional).toBe(false);
    expect(nonRedirectReport.score).toBe(90);
    expect(nonRedirectReport.grade).toBe("A");
  });

  it("scores normal origin 403 and 404 responses normally while marking normal 429 and 500 responses unscored", async () => {
    mockHealthyTlsAndDns();
    const mockLookup = vi.fn().mockResolvedValue([{ address: "93.184.216.34", family: 4 }]);
    const rawHeaders = Object.entries(FULL_PASSING_HEADERS).map(([name, value]) => ({
      name,
      value,
    }));
    const headerMap = new Map(rawHeaders.map((h) => [h.name.toLowerCase(), h.value]));

    const buildStatusMock = (statusCode: number, body: string) =>
      vi.fn(async (): Promise<PinnedHttpResponse> => ({
        statusCode,
        rawHeaders,
        headerMap,
        setCookies: [],
        location: null,
        bodySnippet: body,
        bytesRead: body.length,
        truncatedBody: false,
      }));

    // 1. Normal origin 403 Forbidden (not a WAF challenge) -> Scored normally!
    const res403 = await runFullSecurityScan("https://api.example.com", {
      lookupFn: mockLookup,
      requestFn: buildStatusMock(403, '{"error":"forbidden","message":"API key required"}'),
    });
    expect(res403.httpOutcome).toBe("ok");
    expect(res403.completeness).toBe("complete");
    expect(res403.statusCode).toBe(403);
    expect(res403.score).toBe(100);
    expect(res403.grade).toBe("A+");

    // 2. Normal origin 404 Not Found -> Scored normally!
    const res404 = await runFullSecurityScan("https://example.com/missing", {
      lookupFn: mockLookup,
      requestFn: buildStatusMock(404, "<html><body>404 Page Not Found</body></html>"),
    });
    expect(res404.httpOutcome).toBe("ok");
    expect(res404.completeness).toBe("complete");
    expect(res404.statusCode).toBe(404);
    expect(res404.score).toBe(100);
    expect(res404.grade).toBe("A+");

    // 3. Normal 429 Too Many Requests (not a WAF challenge) -> Unscored (rate_limited)!
    const res429 = await runFullSecurityScan("https://example.com", {
      lookupFn: mockLookup,
      requestFn: buildStatusMock(429, '{"error":"rate_limit_exceeded"}'),
    });
    expect(res429.httpOutcome).toBe("rate_limited");
    expect(res429.completeness).toBe("unscored");
    expect(res429.statusCode).toBe(429);
    expect(res429.score).toBeNull();
    expect(res429.grade).toBeNull();

    // 4. Normal 500 Internal Server Error -> Unscored (server_error)!
    const res500 = await runFullSecurityScan("https://example.com", {
      lookupFn: mockLookup,
      requestFn: buildStatusMock(500, "<html><body>500 Internal Server Error</body></html>"),
    });
    expect(res500.httpOutcome).toBe("server_error");
    expect(res500.completeness).toBe("unscored");
    expect(res500.statusCode).toBe(500);
    expect(res500.score).toBeNull();
    expect(res500.grade).toBeNull();
  });

  it("does not penalize XSRF-TOKEN without HttpOnly and lists only missing cookie attributes", () => {
    const xsrfOnly = evaluateSecurityPosture({
      headers: FULL_PASSING_HEADERS,
      setCookies: ["XSRF-TOKEN=super_secret_csrf_token_value; Path=/; Secure; SameSite=Lax"],
      isHttps: true,
    });
    expect(xsrfOnly.cookies[0]?.status).toBe("pass");
    expect(xsrfOnly.cookies[0]?.deduction).toBe(0);
    expect(xsrfOnly.score).toBe(100);

    const missingOnlySameSite = auditCookies([
      "sid=shortval; Path=/; Secure; HttpOnly",
    ]);
    expect(missingOnlySameSite.items[0]?.status).toBe("warn");
    expect(missingOnlySameSite.items[0]?.fix).toBe('Add SameSite=Lax (or Strict) to "sid".');
    expect(missingOnlySameSite.items[0]?.fix).not.toContain("Secure;");
    expect(missingOnlySameSite.items[0]?.fix).not.toContain("HttpOnly");
  });

  it("omits upgrade-insecure-requests from Report-Only CSP snippets and redacts cookie values in exports", async () => {
    const reportOnly = toReportOnlyCsp(
      "default-src 'self'; script-src 'self'; upgrade-insecure-requests"
    );
    expect(reportOnly).toBe("default-src 'self'; script-src 'self'");
    expect(reportOnly).not.toContain("upgrade-insecure-requests");

    const mockLookup = vi.fn().mockResolvedValue([{ address: "93.184.216.34", family: 4 }]);
    vi.spyOn(dns, "resolveCaa").mockResolvedValue([{ critical: 0, issue: "letsencrypt.org" }]);
    vi.spyOn(dns, "resolveTxt").mockResolvedValue([["v=spf1 -all"], ["v=DMARC1; p=reject"]]);
    vi.spyOn(http, "request").mockImplementation(((_opts: unknown, cb: unknown) => {
      const reqEmitter = new EventEmitter() as unknown as http.ClientRequest;
      reqEmitter.setTimeout = vi.fn(() => reqEmitter);
      reqEmitter.destroy = vi.fn(() => reqEmitter);
      reqEmitter.end = vi.fn(() => {
        const res = new EventEmitter() as unknown as http.IncomingMessage;
        res.statusCode = 301;
        res.headers = { location: "https://example.com/" };
        (cb as (r: http.IncomingMessage) => void)(res);
        return reqEmitter;
      });
      return reqEmitter;
    }) as unknown as typeof http.request);
    vi.spyOn(tls, "connect").mockImplementation((() => {
      const sock = new EventEmitter() as unknown as tls.TLSSocket;
      sock.authorized = true;
      sock.getProtocol = () => "TLSv1.3";
      sock.getCipher = () => ({ name: "TLS_AES_256_GCM_SHA384", version: "TLSv1.3" } as tls.CipherNameAndProtocol);
      sock.getPeerCertificate = (() => ({
        issuer: { O: "DigiCert" },
        subject: { CN: "example.com" },
        valid_from: "Jan 01 00:00:00 2026 GMT",
        valid_to: "Dec 31 23:59:59 2027 GMT",
        subjectaltname: "DNS:example.com",
      })) as unknown as tls.TLSSocket["getPeerCertificate"];
      sock.setTimeout = vi.fn(() => sock);
      sock.destroy = vi.fn(() => sock);
      sock.end = vi.fn(() => sock);
      queueMicrotask(() => sock.emit("secureConnect"));
      return sock;
    }) as unknown as typeof tls.connect);

    const secretCookie = "SUPER_SECRET_SESSION_VALUE_987654";
    const shortSecret = "tok99";
    const report = await runFullSecurityScan("https://example.com", {
      lookupFn: mockLookup,
      requestFn: async () => ({
        statusCode: 200,
        rawHeaders: [
          { name: "Strict-Transport-Security", value: "max-age=63072000; includeSubDomains" },
          { name: "Set-Cookie", value: `session=${secretCookie}; Path=/; Secure; HttpOnly; SameSite=Lax` },
          { name: "Set-Cookie", value: `mini=${shortSecret}; Path=/; Secure; HttpOnly; SameSite=Lax` },
        ],
        headerMap: new Map([["strict-transport-security", "max-age=63072000; includeSubDomains"]]),
        setCookies: [
          `session=${secretCookie}; Path=/; Secure; HttpOnly; SameSite=Lax`,
          `mini=${shortSecret}; Path=/; Secure; HttpOnly; SameSite=Lax`,
        ],
        location: null,
        bodySnippet: "<html>ok</html>",
        bytesRead: 15,
        truncatedBody: false,
      }),
    });

    const md = generateMarkdownReport(report);
    const json = generateJsonReport(report);
    expect(md).not.toContain(secretCookie);
    expect(md).not.toContain(shortSecret);
    expect(json).not.toContain(secretCookie);
    expect(json).not.toContain(shortSecret);
  });

  it("aborts in-flight scan work immediately when AbortSignal is triggered", async () => {
    const controller = new AbortController();
    controller.abort();

    const mockLookup = vi.fn().mockResolvedValue([{ address: "93.184.216.34", family: 4 }]);
    const mockReq = vi.fn();

    await expect(
      runFullSecurityScan("https://example.com", {
        lookupFn: mockLookup,
        requestFn: mockReq,
        signal: controller.signal,
      })
    ).rejects.toThrow(/aborted/i);

    expect(mockReq).not.toHaveBeenCalled();
  });
});
