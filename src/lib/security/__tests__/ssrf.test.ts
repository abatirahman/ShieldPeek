import { afterEach, describe, expect, it, vi } from "vitest";
import {
  checkRateLimit,
  isBlockedHostname,
  isPublicIp,
  normalizeTargetUrl,
  resetRateLimiter,
  SsrfError,
  validateTargetUrl,
} from "@/lib/security/ssrf";
import { fetchWithManualRedirects } from "@/lib/audit/scanner";

describe("Anti-SSRF Defense (ssrf.ts)", () => {
  afterEach(() => {
    resetRateLimiter();
    vi.restoreAllMocks();
  });

  describe("Public vs Private IPv4 & IPv6 Classification", () => {
    it("blocks loopback, RFC1918 private, CGNAT, 0.0.0.0/8, and multicast IPv4 ranges", () => {
      const blockedIPv4 = [
        "127.0.0.1",
        "127.255.255.254",
        "10.0.0.1",
        "10.255.255.255",
        "172.16.0.1",
        "172.24.10.5",
        "172.31.255.255",
        "192.168.0.1",
        "192.168.255.255",
        "100.64.0.1",
        "100.127.255.254",
        "0.0.0.0",
        "0.1.2.3",
        "224.0.0.1",
        "255.255.255.255",
      ];

      for (const ip of blockedIPv4) {
        expect(isPublicIp(ip), `Expected ${ip} to be blocked`).toBe(false);
      }
    });

    it("blocks cloud metadata link-local addresses (169.254.0.0/16)", () => {
      expect(isPublicIp("169.254.169.254")).toBe(false);
      expect(isPublicIp("169.254.170.2")).toBe(false);
      expect(isPublicIp("169.254.0.1")).toBe(false);
    });

    it("blocks IPv6 loopback, unspecified, ULA (fc00::/7), link-local (fe80::/10), and multicast", () => {
      const blockedIPv6 = [
        "::1",
        "::",
        "0:0:0:0:0:0:0:1",
        "fc00::1",
        "fd00:ec2::254",
        "fd12:3456:789a::1",
        "fe80::1",
        "fe80::1%eth0",
        "ff02::1",
        "2001:db8::1",
      ];

      for (const ip of blockedIPv6) {
        expect(isPublicIp(ip), `Expected ${ip} to be blocked`).toBe(false);
      }
    });

    it("blocks IPv4-mapped IPv6 and NAT64/6to4 embedded private IPv4 addresses", () => {
      const mappedPrivate = [
        "::ffff:127.0.0.1",
        "::ffff:7f00:0001",
        "::ffff:169.254.169.254",
        "::ffff:a9fe:a9fe",
        "::ffff:10.0.0.1",
        "::ffff:192.168.1.1",
        "::ffff:172.16.0.5",
        "0:0:0:0:0:ffff:127.0.0.1",
        "64:ff9b::169.254.169.254",
        "2002:7f00:0001::1",
      ];

      for (const ip of mappedPrivate) {
        expect(isPublicIp(ip), `Expected ${ip} to be blocked`).toBe(false);
      }
    });

    it("allows strictly public IPv4 and IPv6 addresses (including boundary neighbors)", () => {
      const publicIps = [
        "1.1.1.1",
        "8.8.8.8",
        "93.184.216.34",
        "140.82.121.4",
        "76.76.21.21",
        "172.15.255.254",
        "172.32.0.1",
        "100.63.255.254",
        "100.128.0.1",
        "2606:4700:4700::1111",
        "2001:4860:4860::8888",
        "::ffff:1.1.1.1",
      ];

      for (const ip of publicIps) {
        expect(isPublicIp(ip), `Expected ${ip} to be allowed`).toBe(true);
      }
    });
  });

  describe("URL Normalization, Schemes, Credentials, Ports & Hostnames", () => {
    it("prepends https:// when bare domain is provided", () => {
      const parsed = normalizeTargetUrl("github.com");
      expect(parsed.protocol).toBe("https:");
      expect(parsed.hostname).toBe("github.com");
    });

    it("rejects disallowed URL schemes", () => {
      const badSchemes = [
        "ftp://example.com/file",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "javascript:alert(1)",
        "data:text/html,<h1>hi</h1>",
        "//example.com",
      ];

      for (const raw of badSchemes) {
        expect(() => normalizeTargetUrl(raw)).toThrow(SsrfError);
      }
    });

    it("rejects embedded credentials in URLs", () => {
      expect(() => normalizeTargetUrl("https://admin:secret@github.com")).toThrowError(
        /credentials/i
      );
      expect(() => normalizeTargetUrl("http://user@example.com")).toThrow(SsrfError);
      expect(() => normalizeTargetUrl("https://@example.com")).toThrow(SsrfError);
    });

    it("rejects non-standard ports while permitting 80 and 443", () => {
      expect(() => normalizeTargetUrl("https://example.com:8443")).toThrow(SsrfError);
      expect(() => normalizeTargetUrl("http://example.com:8080")).toThrow(SsrfError);
      expect(() => normalizeTargetUrl("http://example.com:22")).toThrow(SsrfError);

      expect(normalizeTargetUrl("https://example.com:443").hostname).toBe("example.com");
      expect(normalizeTargetUrl("http://example.com:80").hostname).toBe("example.com");
    });

    it("blocks localhost, internal suffixes, and single-label intranet hostnames", () => {
      const blockedHosts = [
        "localhost",
        "sub.localhost",
        "printer.local",
        "metadata.google.internal",
        "instance-data",
        "redis",
        "internal-api.corp",
        "router.home.arpa",
      ];

      for (const h of blockedHosts) {
        expect(isBlockedHostname(h), `Expected hostname ${h} to be blocked`).toBe(true);
        expect(() => normalizeTargetUrl(`http://${h}`)).toThrow(SsrfError);
      }
    });
  });

  describe("DNS Resolution & Redirect-Hop Anti-SSRF Validation", () => {
    it("allows domains whose resolved A and AAAA records are all public", async () => {
      const mockLookup = vi.fn().mockResolvedValue([
        { address: "140.82.121.4", family: 4 },
        { address: "2606:4700:4700::1111", family: 6 },
      ]);

      const validated = await validateTargetUrl("github.com", mockLookup);
      expect(validated.hostname).toBe("github.com");
      expect(validated.resolvedAddresses).toEqual([
        "140.82.121.4",
        "2606:4700:4700::1111",
      ]);
    });

    it("blocks multi-record DNS responses if ANY single record is private/metadata", async () => {
      const mockRebindLookup = vi.fn().mockResolvedValue([
        { address: "93.184.216.34", family: 4 },
        { address: "169.254.169.254", family: 4 },
      ]);

      await expect(
        validateTargetUrl("https://evil-rebind.example.com", mockRebindLookup)
      ).rejects.toThrowError(/non-public IP/);
    });

    it("blocks redirect-to-metadata attacks on intermediate HTTP redirect hops", async () => {
      const mockLookup = vi.fn().mockResolvedValue([
        { address: "93.184.216.34", family: 4 },
      ]);

      vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
        new Response(null, {
          status: 302,
          headers: {
            Location: "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
          },
        })
      );

      await expect(
        fetchWithManualRedirects("https://public-redirector.example.com", mockLookup)
      ).rejects.toThrow(SsrfError);
    });
  });

  describe("Per-IP Rate Limiter", () => {
    it("enforces request limits within window and recovers after window expires", () => {
      const t0 = 1_000_000;
      expect(checkRateLimit("203.0.113.9", 2, 60_000, t0).allowed).toBe(true);
      expect(checkRateLimit("203.0.113.9", 2, 60_000, t0 + 100).allowed).toBe(true);

      const third = checkRateLimit("203.0.113.9", 2, 60_000, t0 + 200);
      expect(third.allowed).toBe(false);
      expect(third.retryAfterSeconds).toBeGreaterThan(0);

      // After 60s window passes, requests are allowed again
      expect(checkRateLimit("203.0.113.9", 2, 60_000, t0 + 61_000).allowed).toBe(true);
    });
  });
});
