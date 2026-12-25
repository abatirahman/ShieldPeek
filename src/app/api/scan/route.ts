import { NextRequest, NextResponse } from "next/server";
import { runFullSecurityScan, ScanExecutionError } from "@/lib/audit/scanner";
import { checkRateLimit, SsrfError } from "@/lib/security/ssrf";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function extractClientIp(req: NextRequest): string {
  const xff = req.headers.get("x-forwarded-for");
  if (xff) {
    const first = xff.split(",")[0]?.trim();
    if (first) return first;
  }
  const realIp = req.headers.get("x-real-ip")?.trim();
  if (realIp) return realIp;
  return "127.0.0.1";
}

async function handleScan(targetUrl: string | null, req: NextRequest): Promise<NextResponse> {
  const clientIp = extractClientIp(req);
  const rate = checkRateLimit(clientIp, 25, 60_000);

  if (!rate.allowed) {
    return NextResponse.json(
      {
        error: "RATE_LIMITED",
        message: `Rate limit exceeded. Please wait ${rate.retryAfterSeconds}s before running another scan.`,
      },
      {
        status: 429,
        headers: {
          "Retry-After": String(rate.retryAfterSeconds),
          "Cache-Control": "no-store",
        },
      }
    );
  }

  if (!targetUrl || !targetUrl.trim()) {
    return NextResponse.json(
      {
        error: "EMPTY_URL",
        message: "Missing target URL. Provide a valid domain or HTTP(S) URL.",
      },
      { status: 400, headers: { "Cache-Control": "no-store" } }
    );
  }

  try {
    const report = await runFullSecurityScan(targetUrl);
    return NextResponse.json(
      { ok: true, report },
      {
        status: 200,
        headers: {
          "Cache-Control": "no-store, max-age=0",
          "X-RateLimit-Remaining": String(rate.remaining),
        },
      }
    );
  } catch (err) {
    if (err instanceof SsrfError) {
      return NextResponse.json(
        {
          error: err.code,
          message: err.message,
        },
        {
          status: err.statusCode,
          headers: { "Cache-Control": "no-store" },
        }
      );
    }

    if (err instanceof ScanExecutionError) {
      return NextResponse.json(
        {
          error: "SCAN_FAILED",
          message: err.message,
        },
        {
          status: err.statusCode,
          headers: { "Cache-Control": "no-store" },
        }
      );
    }

    return NextResponse.json(
      {
        error: "INTERNAL_ERROR",
        message: "Unexpected error occurred while auditing target.",
      },
      {
        status: 500,
        headers: { "Cache-Control": "no-store" },
      }
    );
  }
}

export async function GET(req: NextRequest): Promise<NextResponse> {
  const url = req.nextUrl.searchParams.get("url");
  return handleScan(url, req);
}

export async function POST(req: NextRequest): Promise<NextResponse> {
  let body: { url?: unknown };
  try {
    body = (await req.json()) as { url?: unknown };
  } catch {
    return NextResponse.json(
      {
        error: "INVALID_JSON",
        message: "Request body must be valid JSON containing a 'url' field.",
      },
      { status: 400, headers: { "Cache-Control": "no-store" } }
    );
  }

  const targetUrl = typeof body?.url === "string" ? body.url : null;
  return handleScan(targetUrl, req);
}
