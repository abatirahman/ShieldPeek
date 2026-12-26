import { describe, expect, it, vi } from "vitest";
import {
  enforceRateLimit,
  hashRateLimitClientIp,
} from "@/lib/security/rate-limit";

describe("rate-limit IP hashing & Upstash Redis keys", () => {
  it("hashes client IPs with HMAC-SHA256 and never stores raw IP strings in Redis keys", async () => {
    const rawIpv4 = "203.0.113.42";
    const rawIpv6 = "2001:db8:85a3::8a2e:370:7334";
    const capturedBodies: string[] = [];

    const mockFetch = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      capturedBodies.push(String(init?.body ?? ""));
      return new Response(
        JSON.stringify([{ result: 1 }, { result: 1 }, { result: 60000 }]),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }) as unknown as typeof fetch;

    const env = {
      NODE_ENV: "production",
      UPSTASH_REDIS_REST_URL: "https://example.upstash.io",
      UPSTASH_REDIS_REST_TOKEN: "test-upstash-token",
      RATE_LIMIT_SALT: "custom-secret-salt",
    } as unknown as NodeJS.ProcessEnv;

    const res4 = await enforceRateLimit(rawIpv4, { env, fetchImpl: mockFetch });
    const res6 = await enforceRateLimit(rawIpv6, { env, fetchImpl: mockFetch });

    expect(res4.allowed).toBe(true);
    expect(res4.backend).toBe("upstash-redis");
    expect(res6.allowed).toBe(true);
    expect(capturedBodies).toHaveLength(2);

    const parsed4 = JSON.parse(capturedBodies[0]) as string[][];
    const key4 = parsed4[0]?.[1] ?? "";
    expect(key4).toMatch(/^shieldpeek:rl:[0-9a-f]{32}:\d+$/);
    expect(key4).not.toContain(rawIpv4);
    expect(capturedBodies[0]).not.toContain(rawIpv4);

    const parsed6 = JSON.parse(capturedBodies[1]) as string[][];
    const key6 = parsed6[0]?.[1] ?? "";
    expect(key6).toMatch(/^shieldpeek:rl:[0-9a-f]{32}:\d+$/);
    expect(key6).not.toContain(rawIpv6);
    expect(capturedBodies[1]).not.toContain(rawIpv6);

    // Different salts yield different HMAC digests for the same IP
    const altHash = hashRateLimitClientIp(rawIpv4, {
      ...env,
      RATE_LIMIT_SALT: "different-salt",
    });
    expect(key4).not.toContain(altHash);
  });
});
