import http from "node:http";
import { EventEmitter } from "node:events";
import type { LookupAddress } from "node:dns";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  checkRateLimit,
  createPinnedLookup,
  isBlockedHostname,
  isPublicIp,
  normalizeTargetUrl,
  resetRateLimiter,
  SsrfError,
  validateTargetUrl,
} from "@/lib/security/ssrf";
import {
  enforceRateLimit,
  extractTrustedClientIp,
} from "@/lib/security/rate-limit";
import { executeAuditRequest } from "@/lib/audit/scan-service";
import {
  fetchWithManualRedirects,
  inspectTlsCertificate,
  MAX_BODY_SNIFF_BYTES,
  MAX_REDIRECT_HOPS,
  MAX_RESPONSE_HEADER_BYTES,
  requestPinnedHttp,
  type PinnedHttpResponse,
} from "@/lib/audit/scanner";

describe("Anti-SSRF, DNS Pinning, Limits, Timeouts & Rate Limiting (Phase 1)", () => {
  afterEach(() => {
    resetRateLimiter();
    vi.restoreAllMocks();
  });

  describe("Public vs Private/Reserved IPv4 & IPv6 Classification", () => {
    it("blocks loopback, RFC1918, CGNAT, 0.0.0.0/8, TEST-NET, 6to4-relay, and multicast IPv4 ranges", () => {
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
        "192.0.0.1",
        "192.0.2.10",
        "192.88.99.1",
        "198.51.100.5",
        "203.0.113.9",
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

    it("blocks IPv6 loopback, ULA, link-local, Teredo, ORCHIDv2, documentation, and multicast", () => {
      const blockedIPv6 = [
        "::1",
        "::",
        "0:0:0:0:0:0:0:1",
        "100::1",
        "fc00::1",
        "fd00:ec2::254",
        "fd12:3456:789a::1",
        "fe80::1",
        "fe80::1%eth0",
        "fec0::1",
        "ff02::1",
        "2001::1",
        "2001:2::1",
        "2001:20::1",
        "2001:db8::1",
      ];

      for (const ip of blockedIPv6) {
        expect(isPublicIp(ip), `Expected ${ip} to be blocked`).toBe(false);
      }
    });

    it("blocks ALL IPv4-mapped, 6to4, and NAT64 transition IPv6 addresses", () => {
      const transitionAddresses = [
        "::ffff:127.0.0.1",
        "::ffff:7f00:0001",
        "::ffff:169.254.169.254",
        "::ffff:a9fe:a9fe",
        "::ffff:10.0.0.1",
        "::ffff:192.168.1.1",
        "::ffff:172.16.0.5",
        "::ffff:1.1.1.1",
        "0:0:0:0:0:ffff:127.0.0.1",
        "64:ff9b::169.254.169.254",
        "64:ff9b::127.0.0.1",
        "64:ff9b::1.1.1.1",
        "64:ff9b:1::10.0.0.1",
        "2002:7f00:0001::1",
        "2002:a9fe:a9fe::1",
        "2002:0101:0101::1",
      ];

      for (const ip of transitionAddresses) {
        expect(isPublicIp(ip), `Expected transition IPv6 ${ip} to be blocked`).toBe(false);
      }
    });

    it("allows strictly public IPv4 and IANA Global Unicast IPv6 addresses", () => {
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
      ];

      for (const ip of publicIps) {
        expect(isPublicIp(ip), `Expected ${ip} to be allowed`).toBe(true);
      }
    });
  });

  describe("URL Normalization, Schemes, Credentials, Strict Ports & Hostnames", () => {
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

    it("allows only port 80 for HTTP and port 443 for HTTPS, rejecting non-standard or cross-paired ports", () => {
      expect(() => normalizeTargetUrl("https://example.com:8443")).toThrow(SsrfError);
      expect(() => normalizeTargetUrl("http://example.com:8080")).toThrow(SsrfError);
      expect(() => normalizeTargetUrl("http://example.com:22")).toThrow(SsrfError);
      expect(() => normalizeTargetUrl("http://example.com:443")).toThrow(SsrfError);
      expect(() => normalizeTargetUrl("https://example.com:80")).toThrow(SsrfError);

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

  describe("DNS Pinning (createPinnedLookup), Response Size Limits & Timeouts", () => {
    const pinnedRecords = [
      { address: "93.184.216.34", family: 4 as const },
      { address: "2606:2800:220:1:248:1893:25c8:1946", family: 6 as const },
    ];

    it("returns array of LookupAddress objects when Node calls lookup with options.all = true", async () => {
      const lookup = createPinnedLookup("example.com", pinnedRecords);

      const allAddresses = await new Promise<LookupAddress[]>((resolve, reject) => {
        lookup("example.com", { all: true, family: 0 }, (err, addresses) => {
          if (err) reject(err);
          else resolve(addresses as unknown as LookupAddress[]);
        });
      });

      expect(Array.isArray(allAddresses)).toBe(true);
      expect(allAddresses).toEqual([
        { address: "93.184.216.34", family: 4 },
        { address: "2606:2800:220:1:248:1893:25c8:1946", family: 6 },
      ]);
    });

    it("returns single (address, family) when options.all is false or omitted, and filters by family", async () => {
      const lookup = createPinnedLookup("example.com", pinnedRecords);

      const v6Single = await new Promise<{ address: string; family: number }>((resolve, reject) => {
        lookup("example.com", { family: 6, all: false }, (err, address, family) => {
          if (err) reject(err);
          else resolve({ address: String(address), family: Number(family) });
        });
      });

      expect(v6Single).toEqual({
        address: "2606:2800:220:1:248:1893:25c8:1946",
        family: 6,
      });
    });

    it("rejects unexpected hostnames passed to a pinned lookup instance", async () => {
      const lookup = createPinnedLookup("example.com", pinnedRecords);

      await expect(
        new Promise((resolve, reject) => {
          lookup("attacker.example.org", { all: true }, (err, res) => {
            if (err) reject(err);
            else resolve(res);
          });
        })
      ).rejects.toThrowError(/unexpected hostname/i);
    });

    it("passes agent: false, pinned lookup, Host header, maxHeaderSize, and truncates body at 16 KB", async () => {
      let capturedOptions: http.RequestOptions | undefined;
      const destroyResSpy = vi.fn();
      const destroyReqSpy = vi.fn();

      vi.spyOn(http, "request").mockImplementation(((
        opts: http.RequestOptions,
        cb?: (res: http.IncomingMessage) => void
      ) => {
        capturedOptions = opts;
        const reqEmitter = new EventEmitter() as unknown as http.ClientRequest;
        reqEmitter.setTimeout = vi.fn(() => reqEmitter);
        reqEmitter.destroy = destroyReqSpy;
        reqEmitter.end = vi.fn(() => {
          const resEmitter = new EventEmitter() as unknown as http.IncomingMessage;
          resEmitter.statusCode = 200;
          resEmitter.rawHeaders = [
            "Content-Type",
            "text/html",
            "X-Content-Type-Options",
            "nosniff",
          ];
          resEmitter.destroy = destroyResSpy;
          cb?.(resEmitter);

          // Stream 40 KB (exceeding 16 KB cap) in two 20 KB chunks
          resEmitter.emit("data", Buffer.alloc(20 * 1024, "a"));
          resEmitter.emit("data", Buffer.alloc(20 * 1024, "b"));
          resEmitter.emit("end");
          return reqEmitter;
        });
        return reqEmitter;
      }) as unknown as typeof http.request);

      const response = await requestPinnedHttp({
        url: new URL("http://example.com/test"),
        hostname: "example.com",
        validatedRecords: [{ address: "93.184.216.34", family: 4 }],
        timeoutMs: 3000,
      });

      expect(capturedOptions?.agent).toBe(false);
      expect(capturedOptions?.maxHeaderSize).toBe(MAX_RESPONSE_HEADER_BYTES);
      expect((capturedOptions?.headers as Record<string, string>)?.Host).toBe("example.com");
      expect(typeof capturedOptions?.lookup).toBe("function");

      const resolvedViaHook = await new Promise<LookupAddress[]>((resolve, reject) => {
        capturedOptions!.lookup!("example.com", { all: true }, (err, addrs) => {
          if (err) reject(err);
          else resolve(addrs as unknown as LookupAddress[]);
        });
      });
      expect(resolvedViaHook).toEqual([{ address: "93.184.216.34", family: 4 }]);

      expect(response.bytesRead).toBe(MAX_BODY_SNIFF_BYTES);
      expect(response.truncatedBody).toBe(true);
      expect(destroyResSpy).toHaveBeenCalled();
    });

    it("rejects oversized HTTP response headers exceeding 32 KB (HPE_HEADER_OVERFLOW)", async () => {
      vi.spyOn(http, "request").mockImplementation((() => {
        const reqEmitter = new EventEmitter() as unknown as http.ClientRequest;
        reqEmitter.setTimeout = vi.fn(() => reqEmitter);
        reqEmitter.destroy = vi.fn(() => reqEmitter);
        reqEmitter.end = vi.fn(() => {
          queueMicrotask(() => {
            reqEmitter.emit(
              "error",
              Object.assign(new Error("Header overflow"), { code: "HPE_HEADER_OVERFLOW" })
            );
          });
          return reqEmitter;
        });
        return reqEmitter;
      }) as unknown as typeof http.request);

      await expect(
        requestPinnedHttp({
          url: new URL("http://example.com/oversized-headers"),
          hostname: "example.com",
          validatedRecords: [{ address: "93.184.216.34", family: 4 }],
          timeoutMs: 3000,
        })
      ).rejects.toMatchObject({
        name: "ScanExecutionError",
        code: "HEADER_OVERFLOW",
      });
    });

    it("aborts stalled HTTP socket connections with ETIMEDOUT when timeoutMs elapses", async () => {
      const destroyReqSpy = vi.fn();

      vi.spyOn(http, "request").mockImplementation((() => {
        const reqEmitter = new EventEmitter() as unknown as http.ClientRequest;
        reqEmitter.setTimeout = vi.fn(() => reqEmitter);
        reqEmitter.destroy = destroyReqSpy;
        // Never invoke response callback — simulate stalled server
        reqEmitter.end = vi.fn(() => reqEmitter);
        return reqEmitter;
      }) as unknown as typeof http.request);

      await expect(
        requestPinnedHttp({
          url: new URL("http://example.com/stalled"),
          hostname: "example.com",
          validatedRecords: [{ address: "93.184.216.34", family: 4 }],
          timeoutMs: 40,
        })
      ).rejects.toMatchObject({
        code: "ETIMEDOUT",
        statusCode: 504,
      });

      expect(destroyReqSpy).toHaveBeenCalled();
    });

    it("aborts multi-hop redirect chain when total timeout budget is exhausted", async () => {
      const mockLookup = vi.fn().mockResolvedValue([{ address: "93.184.216.34", family: 4 }]);

      const slowRedirectRequest = vi.fn(async (): Promise<PinnedHttpResponse> => {
        await new Promise((r) => setTimeout(r, 80));
        return {
          statusCode: 302,
          rawHeaders: [{ name: "Location", value: "https://example.com/next" }],
          headerMap: new Map([["location", "https://example.com/next"]]),
          setCookies: [],
          location: "https://example.com/next",
          bodySnippet: "",
          bytesRead: 0,
          truncatedBody: false,
        };
      });

      await expect(
        fetchWithManualRedirects("https://example.com/start", {
          lookupFn: mockLookup,
          requestFn: slowRedirectRequest,
          totalTimeoutMs: 140,
        })
      ).rejects.toMatchObject({
        code: "ETIMEDOUT",
      });
    });

    it("marks TLS inspection as unchecked (not fail) when port 443 handshake times out", async () => {
      const tls = await import("node:tls");
      vi.spyOn(tls.default, "connect").mockImplementation(() => {
        const sock = new EventEmitter() as unknown as import("node:tls").TLSSocket;
        sock.destroy = vi.fn(() => sock);
        queueMicrotask(() => {
          sock.emit("timeout");
        });
        return sock;
      });

      const res = await inspectTlsCertificate(
        "example.com",
        [{ address: "93.184.216.34", family: 4 }],
        true,
        "pass"
      );

      expect(res.status).toBe("unchecked");
      expect(res.available).toBe(false);
    });
  });

  describe("DNS Rebinding, Redirect Limits & Redirect-to-Private-IP Defense", () => {
    it("allows domains whose resolved A and AAAA records are all public", async () => {
      const mockLookup = vi.fn().mockResolvedValue([
        { address: "140.82.121.4", family: 4 },
        { address: "2606:4700:4700::1111", family: 6 },
      ]);

      const validated = await validateTargetUrl("github.com", mockLookup);
      expect(validated.hostname).toBe("github.com");
      expect(validated.resolvedRecords).toEqual([
        { address: "140.82.121.4", family: 4 },
        { address: "2606:4700:4700::1111", family: 6 },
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

    it("prevents TOCTOU DNS rebinding by querying DNS once and pinning socket lookup to the validated public IP", async () => {
      // Simulate TTL=0 DNS attacker: call #1 returns public IP, call #2 would return 127.0.0.1
      let dnsCallCount = 0;
      const ttlZeroRebindDns = vi.fn(async () => {
        dnsCallCount += 1;
        if (dnsCallCount === 1) {
          return [{ address: "93.184.216.34", family: 4 }];
        }
        return [{ address: "127.0.0.1", family: 4 }];
      });

      let socketConnectedIp: string | null = null;
      vi.spyOn(http, "request").mockImplementation(((
        opts: http.RequestOptions,
        cb?: (res: http.IncomingMessage) => void
      ) => {
        const reqEmitter = new EventEmitter() as unknown as http.ClientRequest;
        reqEmitter.setTimeout = vi.fn(() => reqEmitter);
        reqEmitter.destroy = vi.fn(() => reqEmitter);
        reqEmitter.end = vi.fn(() => {
          // Simulate Node socket invoking opts.lookup with { all: true } at connect time
          opts.lookup!("rebind.example.com", { all: true }, (_err, addrs) => {
            const list = addrs as unknown as LookupAddress[];
            socketConnectedIp = list[0]?.address ?? null;

            const resEmitter = new EventEmitter() as unknown as http.IncomingMessage;
            resEmitter.statusCode = 200;
            resEmitter.rawHeaders = ["Content-Type", "text/plain"];
            resEmitter.destroy = vi.fn();
            cb?.(resEmitter);
            resEmitter.emit("end");
          });
          return reqEmitter;
        });
        return reqEmitter;
      }) as unknown as typeof http.request);

      const result = await fetchWithManualRedirects("http://rebind.example.com/", {
        lookupFn: ttlZeroRebindDns,
      });

      expect(result.statusCode).toBe(200);
      expect(dnsCallCount).toBe(1);
      expect(socketConnectedIp).toBe("93.184.216.34");
    });

    it("allows up to 5 redirect hops and rejects on the 6th redirect hop (MAX_REDIRECT_HOPS = 5)", async () => {
      expect(MAX_REDIRECT_HOPS).toBe(5);
      const mockLookup = vi.fn().mockResolvedValue([{ address: "93.184.216.34", family: 4 }]);

      // Case A: Exactly 5 redirect hops -> 6th request returns 200 OK -> succeeds
      let hopCounter5 = 0;
      const fiveHopsThen200 = vi.fn(async (): Promise<PinnedHttpResponse> => {
        hopCounter5 += 1;
        if (hopCounter5 <= 5) {
          const nextLoc = `https://example.com/step-${hopCounter5}`;
          return {
            statusCode: 302,
            rawHeaders: [{ name: "Location", value: nextLoc }],
            headerMap: new Map([["location", nextLoc]]),
            setCookies: [],
            location: nextLoc,
            bodySnippet: "",
            bytesRead: 0,
            truncatedBody: false,
          };
        }
        return {
          statusCode: 200,
          rawHeaders: [{ name: "Content-Type", value: "text/html" }],
          headerMap: new Map([["content-type", "text/html"]]),
          setCookies: [],
          location: null,
          bodySnippet: "OK",
          bytesRead: 2,
          truncatedBody: false,
        };
      });

      const okResult = await fetchWithManualRedirects("https://example.com/start", {
        lookupFn: mockLookup,
        requestFn: fiveHopsThen200,
      });
      expect(okResult.statusCode).toBe(200);
      expect(okResult.redirects).toHaveLength(5);

      // Case B: 6th redirect hop -> fails with TOO_MANY_REDIRECTS
      const infiniteRedirects = vi.fn(async (): Promise<PinnedHttpResponse> => ({
        statusCode: 301,
        rawHeaders: [{ name: "Location", value: "https://example.com/loop" }],
        headerMap: new Map([["location", "https://example.com/loop"]]),
        setCookies: [],
        location: "https://example.com/loop",
        bodySnippet: "",
        bytesRead: 0,
        truncatedBody: false,
      }));

      await expect(
        fetchWithManualRedirects("https://example.com/loop", {
          lookupFn: mockLookup,
          requestFn: infiniteRedirects,
        })
      ).rejects.toMatchObject({
        name: "ScanExecutionError",
        code: "TOO_MANY_REDIRECTS",
      });
      expect(infiniteRedirects).toHaveBeenCalledTimes(MAX_REDIRECT_HOPS + 1);
    });

    it("blocks redirects to private IPv4, cloud metadata, and IPv4-mapped/NAT64 IPv6 literals", async () => {
      const mockLookup = vi.fn().mockResolvedValue([{ address: "93.184.216.34", family: 4 }]);

      const maliciousRedirectTargets = [
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "http://127.0.0.1/admin",
        "http://10.0.0.5/internal",
        "http://[::ffff:127.0.0.1]/secret",
        "http://[64:ff9b::169.254.169.254]/latest/meta-data/",
        "https://rebind.internal:8443/",
      ];

      for (const location of maliciousRedirectTargets) {
        const mockRequest = vi.fn(async (): Promise<PinnedHttpResponse> => ({
          statusCode: 302,
          rawHeaders: [{ name: "Location", value: location }],
          headerMap: new Map([["location", location]]),
          setCookies: [],
          location,
          bodySnippet: "",
          bytesRead: 0,
          truncatedBody: false,
        }));

        await expect(
          fetchWithManualRedirects("https://public-redirector.example.com", {
            lookupFn: mockLookup,
            requestFn: mockRequest,
          }),
          `Expected redirect to ${location} to be blocked`
        ).rejects.toThrow(SsrfError);
      }
    });

    it("blocks DNS-rebinding redirects where hop 2 resolves to a private IP", async () => {
      const mockLookup = vi.fn(async (host: string) => {
        if (host === "hop1.example.com") {
          return [{ address: "93.184.216.34", family: 4 }];
        }
        return [{ address: "192.168.1.50", family: 4 }];
      });

      const mockRequest = vi.fn(async (): Promise<PinnedHttpResponse> => ({
        statusCode: 301,
        rawHeaders: [{ name: "Location", value: "https://hop2.example.com/secret" }],
        headerMap: new Map([["location", "https://hop2.example.com/secret"]]),
        setCookies: [],
        location: "https://hop2.example.com/secret",
        bodySnippet: "",
        bytesRead: 0,
        truncatedBody: false,
      }));

      await expect(
        fetchWithManualRedirects("https://hop1.example.com", {
          lookupFn: mockLookup,
          requestFn: mockRequest,
        })
      ).rejects.toThrowError(/non-public IP/);
    });
  });

  describe("Trusted Platform IP & Fail-Closed Production Rate Limiter", () => {
    it("ignores spoofed X-Forwarded-For outside Vercel and trusts x-vercel-forwarded-for on Vercel", () => {
      const spoofedHeaders = new Headers({
        "x-forwarded-for": "1.2.3.4",
        "x-vercel-forwarded-for": "198.51.100.42",
      });

      expect(extractTrustedClientIp(spoofedHeaders, { NODE_ENV: "production" })).toBe(
        "local-client"
      );

      expect(
        extractTrustedClientIp(spoofedHeaders, {
          NODE_ENV: "production",
          VERCEL: "1",
        })
      ).toBe("198.51.100.42");
    });

    it("allows and blocks via Upstash Redis / Vercel KV REST pipeline when configured", async () => {
      const allowFetch = vi.fn().mockResolvedValue(
        new Response(JSON.stringify([{ result: 3 }, { result: 1 }, { result: 45_000 }]), {
          status: 200,
        })
      );

      const allowed = await enforceRateLimit("198.51.100.42", {
        maxRequests: 5,
        windowMs: 60_000,
        env: {
          NODE_ENV: "production",
          UPSTASH_REDIS_REST_URL: "https://example-redis.upstash.io",
          UPSTASH_REDIS_REST_TOKEN: "test-token",
        },
        fetchImpl: allowFetch as unknown as typeof fetch,
      });

      expect(allowed.allowed).toBe(true);
      expect(allowed.remaining).toBe(2);
      expect(allowed.backend).toBe("upstash-redis");

      const throttleFetch = vi.fn().mockResolvedValue(
        new Response(JSON.stringify([{ result: 6 }, { result: 0 }, { result: 18_500 }]), {
          status: 200,
        })
      );

      const throttled = await enforceRateLimit("198.51.100.42", {
        maxRequests: 5,
        windowMs: 60_000,
        env: {
          NODE_ENV: "production",
          UPSTASH_REDIS_REST_URL: "https://example-redis.upstash.io",
          UPSTASH_REDIS_REST_TOKEN: "test-token",
        },
        fetchImpl: throttleFetch as unknown as typeof fetch,
      });

      expect(throttled.allowed).toBe(false);
      expect(throttled.unavailable).toBeUndefined();
      expect(throttled.retryAfterSeconds).toBe(19);
    });

    it("fails closed (HTTP 503) and logs console.error in production when Upstash/KV variables are missing", async () => {
      const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});

      const outcome = await executeAuditRequest(new Headers(), "https://example.com", {
        env: { NODE_ENV: "production" },
      });

      expect(errSpy).toHaveBeenCalledOnce();
      expect(errSpy.mock.calls[0]?.[0]).toContain("missing in production");
      expect(outcome.ok).toBe(false);
      if (!outcome.ok) {
        expect(outcome.status).toBe(503);
        expect(outcome.error).toBe("RATE_LIMIT_UNAVAILABLE");
        expect(outcome.rateLimit.unavailable).toBe(true);
        expect(outcome.rateLimit.backend).toBe("none");
      }
    });

    it("fails closed (HTTP 503) and logs console.error in production when Redis throws or returns 5xx", async () => {
      const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
      const failingFetch = vi.fn().mockResolvedValue(new Response("Internal Error", { status: 500 }));

      const outcome = await executeAuditRequest(
        new Headers({ "x-vercel-forwarded-for": "198.51.100.77" }),
        "https://example.com",
        {
          env: {
            NODE_ENV: "production",
            VERCEL: "1",
            UPSTASH_REDIS_REST_URL: "https://example-redis.upstash.io",
            UPSTASH_REDIS_REST_TOKEN: "test-token",
          },
          rateLimitFetchImpl: failingFetch as unknown as typeof fetch,
        }
      );

      expect(errSpy).toHaveBeenCalledOnce();
      expect(outcome.ok).toBe(false);
      if (!outcome.ok) {
        expect(outcome.status).toBe(503);
        expect(outcome.error).toBe("RATE_LIMIT_UNAVAILABLE");
        expect(outcome.rateLimit.unavailable).toBe(true);
      }
    });

    it("enforces in-memory request limits in non-production and recovers after window expires", () => {
      const t0 = 1_000_000;
      expect(checkRateLimit("client-a", 2, 60_000, t0).allowed).toBe(true);
      expect(checkRateLimit("client-a", 2, 60_000, t0 + 100).allowed).toBe(true);

      const third = checkRateLimit("client-a", 2, 60_000, t0 + 200);
      expect(third.allowed).toBe(false);
      expect(third.retryAfterSeconds).toBeGreaterThan(0);

      expect(checkRateLimit("client-a", 2, 60_000, t0 + 61_000).allowed).toBe(true);
    });
  });
});
