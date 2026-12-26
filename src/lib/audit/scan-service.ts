import {
  runFullSecurityScan,
  ScanExecutionError,
  type FullScanOptions,
} from "@/lib/audit/scanner";
import type { ScanReport, ScanStageEvent } from "@/lib/audit/types";
import {
  enforceRateLimit,
  extractTrustedClientIp,
  type RateLimitResult,
} from "@/lib/security/rate-limit";
import { SsrfError } from "@/lib/security/ssrf";

export interface AuditServiceSuccess {
  ok: true;
  status: 200;
  report: ScanReport;
  rateLimit: RateLimitResult;
}

export interface AuditServiceFailure {
  ok: false;
  status: number;
  error: string;
  message: string;
  rateLimit: RateLimitResult;
}

export type AuditServiceOutcome = AuditServiceSuccess | AuditServiceFailure;

export interface ExecuteAuditOptions extends FullScanOptions {
  onStage?: (event: ScanStageEvent) => void;
  signal?: AbortSignal;
  maxRequestsPerMinute?: number;
  env?: NodeJS.ProcessEnv;
  rateLimitFetchImpl?: typeof fetch;
}

/**
 * Shared validation, rate-limiting, and scan execution service used identically
 * by both JSON (`POST /api/scan`) and Server-Sent Events (`GET /api/scan/stream`).
 */
export async function executeAuditRequest(
  requestHeaders: Pick<Headers, "get">,
  targetUrl: string | null,
  options?: ExecuteAuditOptions
): Promise<AuditServiceOutcome> {
  const env = options?.env ?? process.env;
  const clientIp = extractTrustedClientIp(requestHeaders, env);
  const rateLimit = await enforceRateLimit(clientIp, {
    maxRequests: options?.maxRequestsPerMinute ?? 25,
    windowMs: 60_000,
    env,
    fetchImpl: options?.rateLimitFetchImpl,
  });

  if (rateLimit.unavailable) {
    return {
      ok: false,
      status: 503,
      error: "RATE_LIMIT_UNAVAILABLE",
      message:
        "Audit service is temporarily unavailable because shared rate limiting could not be verified.",
      rateLimit,
    };
  }

  if (!rateLimit.allowed) {
    return {
      ok: false,
      status: 429,
      error: "RATE_LIMITED",
      message: `Rate limit exceeded. Please wait ${rateLimit.retryAfterSeconds}s before running another scan.`,
      rateLimit,
    };
  }

  if (!targetUrl || !targetUrl.trim()) {
    return {
      ok: false,
      status: 400,
      error: "EMPTY_URL",
      message: "Missing target URL. Provide a valid domain or HTTP(S) URL.",
      rateLimit,
    };
  }

  try {
    const report = await runFullSecurityScan(targetUrl, {
      lookupFn: options?.lookupFn,
      requestFn: options?.requestFn,
      onStage: options?.onStage,
      signal: options?.signal,
    });

    return {
      ok: true,
      status: 200,
      report,
      rateLimit,
    };
  } catch (err) {
    if (err instanceof SsrfError) {
      return {
        ok: false,
        status: err.statusCode,
        error: err.code,
        message: err.message,
        rateLimit,
      };
    }

    if (err instanceof ScanExecutionError) {
      return {
        ok: false,
        status: err.statusCode,
        error: err.code || "SCAN_FAILED",
        message: err.message,
        rateLimit,
      };
    }

    return {
      ok: false,
      status: 500,
      error: "INTERNAL_ERROR",
      message: "Unexpected error occurred while auditing target.",
      rateLimit,
    };
  }
}
