import { describe, expect, it } from "vitest";
import { evaluateSecurityPosture } from "@/lib/audit/scoring";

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

describe("Deterministic Scoring Engine (scoring.ts)", () => {
  it("awards A+ (100/100) when all 8 core security headers are strong and no leaks exist", () => {
    const result = evaluateSecurityPosture({
      headers: {
        ...FULL_PASSING_HEADERS,
        // Generic banner without version should NOT deduct points
        Server: "cloudflare",
      },
      setCookies: ["__Host-sess=abc123xyz987; Path=/; Secure; HttpOnly; SameSite=Strict"],
      isHttps: true,
    });

    expect(result.score).toBe(100);
    expect(result.grade).toBe("A+");
    expect(result.missingOrWeakCount).toBe(0);
    expect(result.headers.every((h) => h.status === "pass")).toBe(true);
    expect(result.cookies[0]?.status).toBe("pass");
  });

  it("grades F (0/100) when all 8 core security headers are missing", () => {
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
      setCookies: [
        "session_token=secret123456; Path=/",
        "tracking=xyz; SameSite=None",
      ],
      isHttps: true,
    });

    expect(result.cookies).toHaveLength(2);
    expect(result.cookies[0]?.status).toBe("fail");
    expect(result.cookies[0]?.secure).toBe(false);
    expect(result.cookies[0]?.httpOnly).toBe(false);
    expect(result.cookies[0]?.sameSite).toBeNull();
    expect(result.cookies[1]?.status).toBe("fail");
    expect(result.breakdown.cookieDeduction).toBeGreaterThan(0);
    expect(result.score).toBeLessThan(100);
  });
});
