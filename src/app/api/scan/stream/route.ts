import { NextRequest } from "next/server";
import { executeAuditRequest } from "@/lib/audit/scan-service";
import type { ScanStageEvent } from "@/lib/audit/types";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function formatSseEvent(event: string, data: unknown): string {
  return `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
}

/**
 * Server-Sent Events endpoint streaming real scan stage progress (`stage`),
 * then emitting either `result` or `error`. Shares validation, scan logic,
 * and rate-limit enforcement identically with `POST /api/scan`, and aborts
 * in-flight network work immediately when the client disconnects.
 */
export async function GET(req: NextRequest): Promise<Response> {
  const targetUrl = req.nextUrl.searchParams.get("url");
  const encoder = new TextEncoder();
  const abortController = new AbortController();

  if (req.signal.aborted) {
    abortController.abort();
  } else {
    req.signal.addEventListener("abort", () => abortController.abort(), { once: true });
  }

  let streamClosed = false;
  let controllerRef: ReadableStreamDefaultController<Uint8Array> | null = null;

  const safeEnqueue = (chunk: string) => {
    if (streamClosed || abortController.signal.aborted || !controllerRef) return;
    try {
      controllerRef.enqueue(encoder.encode(chunk));
    } catch {
      streamClosed = true;
      abortController.abort();
    }
  };

  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      controllerRef = controller;

      const onStage = (stageEvent: ScanStageEvent) => {
        safeEnqueue(formatSseEvent("stage", stageEvent));
      };

      void executeAuditRequest(req.headers, targetUrl, {
        onStage,
        signal: abortController.signal,
      })
        .then((outcome) => {
          if (abortController.signal.aborted) return;
          if (outcome.ok) {
            safeEnqueue(
              formatSseEvent("result", {
                ok: true,
                report: outcome.report,
              })
            );
          } else {
            safeEnqueue(
              formatSseEvent("error", {
                error: outcome.error,
                message: outcome.message,
                status: outcome.status,
              })
            );
          }
        })
        .catch(() => {
          if (abortController.signal.aborted) return;
          safeEnqueue(
            formatSseEvent("error", {
              error: "INTERNAL_ERROR",
              message: "Unexpected error occurred while streaming audit.",
              status: 500,
            })
          );
        })
        .finally(() => {
          if (!streamClosed) {
            streamClosed = true;
            try {
              controller.close();
            } catch {
              // Stream already closed by client abort
            }
          }
        });
    },
    cancel() {
      streamClosed = true;
      abortController.abort();
    },
  });

  return new Response(stream, {
    status: 200,
    headers: {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-store, must-revalidate, max-age=0",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
    },
  });
}
