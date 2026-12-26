import crypto from "node:crypto";

export interface RateLimitResult {
  allowed: boolean;
  unavailable?: boolean;
  reason?: string;
  remaining: number;
  retryAfterSeconds: number;
  backend: "upstash-redis" | "memory" | "none";
}

interface RateBucket {
  timestamps: number[];
}

const rateBuckets = new Map<string, RateBucket>();
const MAX_BUCKETS = 2000;
let loggedDevMemoryFallbackNotice = false;

/**
 * Extracts client IP ONLY from headers guaranteed to be set/overwritten by the
 * trusted hosting platform.
 *
 * - On Vercel (`VERCEL === "1"`): trusts `x-vercel-forwarded-for` (or Vercel's `x-real-ip`),
 *   which Vercel Edge overwrites and strips from untrusted client requests.
 *   Untrusted `x-forwarded-for` is ignored to prevent IP-spoofing rate-limit bypasses.
 * - Outside Vercel: only trusts an operator-configured `TRUSTED_IP_HEADER` when
 *   `TRUST_PROXY === "1"` (e.g. behind Nginx or Cloudflare); otherwise falls back to a
 *   shared `"local-client"` key in local development.
 */
export function extractTrustedClientIp(
  headers: Pick<Headers, "get">,
  env: NodeJS.ProcessEnv = process.env
): string {
  if (env.VERCEL === "1") {
    const vercelForwarded = headers.get("x-vercel-forwarded-for");
    if (vercelForwarded) {
      const first = vercelForwarded.split(",")[0]?.trim();
      if (first) return first;
    }
    const vercelRealIp = headers.get("x-real-ip")?.trim();
    if (vercelRealIp) return vercelRealIp;
    return "vercel-unknown";
  }

  if (env.TRUST_PROXY === "1" && env.TRUSTED_IP_HEADER) {
    const headerName = env.TRUSTED_IP_HEADER.trim().toLowerCase();
    if (headerName) {
      const raw = headers.get(headerName);
      if (raw) {
        const first = raw.split(",")[0]?.trim();
        if (first) return first;
      }
    }
  }

  return "local-client";
}

/**
 * Synchronous in-memory sliding-window rate limiter (strictly for non-production
 * local development and unit tests).
 */
export function checkMemoryRateLimit(
  clientIp: string,
  maxRequests = 20,
  windowMs = 60_000,
  now = Date.now()
): RateLimitResult {
  const key = clientIp.trim() || "anonymous";

  if (rateBuckets.size > MAX_BUCKETS) {
    for (const [bucketKey, bucket] of rateBuckets) {
      const active = bucket.timestamps.filter((t) => now - t < windowMs);
      if (active.length === 0) {
        rateBuckets.delete(bucketKey);
      } else {
        bucket.timestamps = active;
      }
      if (rateBuckets.size <= MAX_BUCKETS / 2) {
        break;
      }
    }
  }

  const existing = rateBuckets.get(key) ?? { timestamps: [] };
  const activeTimestamps = existing.timestamps.filter((t) => now - t < windowMs);

  if (activeTimestamps.length >= maxRequests) {
    const oldest = activeTimestamps[0] ?? now;
    const retryAfterSeconds = Math.max(1, Math.ceil((windowMs - (now - oldest)) / 1000));
    existing.timestamps = activeTimestamps;
    rateBuckets.set(key, existing);
    return {
      allowed: false,
      remaining: 0,
      retryAfterSeconds,
      backend: "memory",
    };
  }

  activeTimestamps.push(now);
  rateBuckets.set(key, { timestamps: activeTimestamps });

  return {
    allowed: true,
    remaining: Math.max(0, maxRequests - activeTimestamps.length),
    retryAfterSeconds: 0,
    backend: "memory",
  };
}

export function resetMemoryRateLimiter(): void {
  rateBuckets.clear();
  loggedDevMemoryFallbackNotice = false;
}

function getSharedRedisConfig(env: NodeJS.ProcessEnv): { url: string; token: string } | null {
  const url = (env.UPSTASH_REDIS_REST_URL || env.KV_REST_API_URL || "").trim();
  const token = (env.UPSTASH_REDIS_REST_TOKEN || env.KV_REST_API_TOKEN || "").trim();
  if (!url || !token) return null;
  return { url: url.replace(/\/+$/, ""), token };
}

/**
 * Derives a non-reversible 32-hex-char HMAC-SHA256 identifier for the client IP
 * so raw IP addresses are never persisted in Redis rate-limit keys.
 */
export function hashRateLimitClientIp(
  clientIp: string,
  env: NodeJS.ProcessEnv = process.env
): string {
  const normalizedIp = clientIp.trim() || "anonymous";
  const salt = (
    env.RATE_LIMIT_SALT ||
    env.UPSTASH_REDIS_REST_TOKEN ||
    env.KV_REST_API_TOKEN ||
    "shieldpeek-dev-rate-limit-salt"
  ).trim();
  return crypto
    .createHmac("sha256", salt)
    .update(normalizedIp)
    .digest("hex")
    .slice(0, 32);
}

/**
 * Production serverless-ready rate limiter:
 * - Uses Upstash Redis / Vercel KV atomic REST pipeline (`INCR` + `PEXPIRE NX` + `PTTL`)
 *   across all serverless instances when `UPSTASH_REDIS_REST_URL` / `KV_REST_API_URL` is set.
 * - In `NODE_ENV === "production"`, NEVER silently falls back to per-instance memory:
 *   if Upstash/KV variables are missing or Redis fails/times out, logs a clear `console.error`
 *   and fails closed (`unavailable: true` -> HTTP 503 Service Unavailable).
 * - In non-production (`development` / `test`), uses bounded in-memory rate limiting.
 */
export async function enforceRateLimit(
  clientIp: string,
  options?: {
    maxRequests?: number;
    windowMs?: number;
    env?: NodeJS.ProcessEnv;
    fetchImpl?: typeof fetch;
  }
): Promise<RateLimitResult> {
  const maxRequests = options?.maxRequests ?? 20;
  const windowMs = options?.windowMs ?? 60_000;
  const env = options?.env ?? process.env;
  const fetchImpl = options?.fetchImpl ?? fetch;
  const isProduction = env.NODE_ENV === "production";

  const redis = getSharedRedisConfig(env);
  if (!redis) {
    if (isProduction) {
      console.error(
        "[ShieldPeek][RateLimit] CRITICAL: UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN (or KV_REST_API_URL / KV_REST_API_TOKEN) are missing in production. Failing closed (HTTP 503) instead of falling back to in-memory."
      );
      return {
        allowed: false,
        unavailable: true,
        reason:
          "Shared rate-limiting store is not configured in production. Set UPSTASH_REDIS_REST_URL and UPSTASH_REDIS_REST_TOKEN.",
        remaining: 0,
        retryAfterSeconds: 30,
        backend: "none",
      };
    }

    if (!loggedDevMemoryFallbackNotice && env.NODE_ENV !== "test") {
      loggedDevMemoryFallbackNotice = true;
      console.warn(
        "[ShieldPeek][RateLimit] Using in-memory rate limiter for local non-production environment."
      );
    }
    return checkMemoryRateLimit(clientIp, maxRequests, windowMs);
  }

  const bucketId = Math.floor(Date.now() / windowMs);
  const hashedIp = hashRateLimitClientIp(clientIp, env);
  const redisKey = `shieldpeek:rl:${hashedIp}:${bucketId}`;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 1_500);

  try {
    const res = await fetchImpl(`${redis.url}/pipeline`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${redis.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify([
        ["INCR", redisKey],
        ["PEXPIRE", redisKey, String(windowMs), "NX"],
        ["PTTL", redisKey],
      ]),
      signal: controller.signal,
      cache: "no-store",
    });

    if (!res.ok) {
      console.error(
        `[ShieldPeek][RateLimit] Shared Redis/KV pipeline failed with HTTP ${res.status}.`
      );
      if (isProduction) {
        return {
          allowed: false,
          unavailable: true,
          reason: `Shared rate-limiting store returned HTTP ${res.status}. Failing closed.`,
          remaining: 0,
          retryAfterSeconds: 30,
          backend: "upstash-redis",
        };
      }
      return checkMemoryRateLimit(clientIp, maxRequests, windowMs);
    }

    const data = (await res.json()) as Array<{ result?: number; error?: string }>;
    if (!Array.isArray(data) || data[0]?.error || typeof data[0]?.result !== "number") {
      console.error(
        "[ShieldPeek][RateLimit] Shared Redis/KV pipeline returned an invalid response payload."
      );
      if (isProduction) {
        return {
          allowed: false,
          unavailable: true,
          reason: "Shared rate-limiting store returned an invalid payload. Failing closed.",
          remaining: 0,
          retryAfterSeconds: 30,
          backend: "upstash-redis",
        };
      }
      return checkMemoryRateLimit(clientIp, maxRequests, windowMs);
    }

    const count = Number(data[0].result);
    const pttl = Number(data?.[2]?.result ?? windowMs);
    const retryAfterSeconds = Math.max(1, Math.ceil((pttl > 0 ? pttl : windowMs) / 1000));

    if (count > maxRequests) {
      return {
        allowed: false,
        remaining: 0,
        retryAfterSeconds,
        backend: "upstash-redis",
      };
    }

    return {
      allowed: true,
      remaining: Math.max(0, maxRequests - count),
      retryAfterSeconds: 0,
      backend: "upstash-redis",
    };
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    console.error(`[ShieldPeek][RateLimit] Shared Redis/KV request failed: ${detail}`);
    if (isProduction) {
      return {
        allowed: false,
        unavailable: true,
        reason: "Shared rate-limiting store is unreachable. Failing closed.",
        remaining: 0,
        retryAfterSeconds: 30,
        backend: "upstash-redis",
      };
    }
    return checkMemoryRateLimit(clientIp, maxRequests, windowMs);
  } finally {
    clearTimeout(timer);
  }
}
