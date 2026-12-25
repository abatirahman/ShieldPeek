import { NextRequest, NextResponse } from "next/server";
import { executeAuditRequest } from "@/lib/audit/scan-service";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

async function respondWithAudit(targetUrl: string | null, req: NextRequest): Promise<NextResponse> {
  const result = await executeAuditRequest(req.headers, targetUrl);

  const responseHeaders: Record<string, string> = {
    "Cache-Control": "no-store, max-age=0",
    "X-RateLimit-Remaining": String(result.rateLimit.remaining),
    "X-RateLimit-Backend": result.rateLimit.backend,
  };

  if (!result.ok) {
    if (result.status === 429 || result.status === 503) {
      responseHeaders["Retry-After"] = String(result.rateLimit.retryAfterSeconds);
    }
    return NextResponse.json(
      {
        error: result.error,
        message: result.message,
      },
      {
        status: result.status,
        headers: responseHeaders,
      }
    );
  }

  return NextResponse.json(
    {
      ok: true,
      report: result.report,
    },
    {
      status: 200,
      headers: responseHeaders,
    }
  );
}

export async function GET(req: NextRequest): Promise<NextResponse> {
  const url = req.nextUrl.searchParams.get("url");
  return respondWithAudit(url, req);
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
  return respondWithAudit(targetUrl, req);
}
