import type { ScanReport, ScanStageEvent } from "@/lib/audit/types";

export class StreamAuditError extends Error {
  public readonly status?: number;
  public readonly code?: string;

  constructor(message: string, status?: number, code?: string) {
    super(message);
    this.name = "StreamAuditError";
    this.status = status;
    this.code = code;
  }
}

export interface StreamAuditOptions {
  onStage?: (event: ScanStageEvent) => void;
  signal?: AbortSignal;
  EventSourceCtor?: typeof EventSource;
}

/**
 * Streams a single target audit over SSE (`GET /api/scan/stream`), calling
 * `es.close()` on result, error, or abort/unmount so EventSource never
 * auto-reconnects, and sending exactly one request per scan.
 */
export function streamSingleTarget(
  target: string,
  options?: StreamAuditOptions
): Promise<ScanReport> {
  const EventSourceImpl =
    options?.EventSourceCtor ??
    (typeof EventSource !== "undefined" ? EventSource : undefined);

  if (!EventSourceImpl) {
    return fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: target }),
      signal: options?.signal,
    }).then(async (res) => {
      const payload = (await res.json()) as {
        ok?: boolean;
        report?: ScanReport;
        message?: string;
        error?: string;
      };
      if (!res.ok || !payload.report) {
        throw new StreamAuditError(
          payload.message || `Failed to audit ${target} (HTTP ${res.status})`,
          res.status,
          payload.error
        );
      }
      return payload.report;
    });
  }

  return new Promise((resolve, reject) => {
    if (options?.signal?.aborted) {
      reject(new StreamAuditError("Scan cancelled.", 499, "CLIENT_ABORTED"));
      return;
    }

    const es = new EventSourceImpl(
      `/api/scan/stream?url=${encodeURIComponent(target)}`
    );
    let settled = false;

    const cleanup = () => {
      es.close();
      options?.signal?.removeEventListener("abort", onAbort);
    };

    const onAbort = () => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(new StreamAuditError("Scan cancelled.", 499, "CLIENT_ABORTED"));
    };

    options?.signal?.addEventListener("abort", onAbort, { once: true });

    es.addEventListener("stage", (event) => {
      if (settled) return;
      try {
        const parsed = JSON.parse((event as MessageEvent).data) as ScanStageEvent;
        options?.onStage?.(parsed);
      } catch {
        // Ignore malformed stage payload
      }
    });

    es.addEventListener("result", (event) => {
      if (settled) return;
      settled = true;
      cleanup();
      try {
        const payload = JSON.parse((event as MessageEvent).data) as {
          ok?: boolean;
          report?: ScanReport;
        };
        if (payload.report) {
          resolve(payload.report);
        } else {
          reject(new StreamAuditError("Missing report in scan stream response."));
        }
      } catch {
        reject(new StreamAuditError("Invalid scan result payload."));
      }
    });

    es.addEventListener("error", (event) => {
      if (settled) return;
      settled = true;
      cleanup();
      const msgEvent = event as MessageEvent;
      if (typeof msgEvent.data === "string" && msgEvent.data.length > 0) {
        try {
          const payload = JSON.parse(msgEvent.data) as {
            message?: string;
            status?: number;
            error?: string;
          };
          reject(
            new StreamAuditError(
              payload.message || `Failed to audit ${target}.`,
              payload.status,
              payload.error
            )
          );
          return;
        } catch {
          // Fall through to generic stream error
        }
      }
      reject(
        new StreamAuditError(
          `Unable to complete audit stream for ${target}.`,
          undefined,
          "STREAM_ERROR"
        )
      );
    });
  });
}
