import { describe, expect, it, vi } from "vitest";
import { StreamAuditError, streamSingleTarget } from "@/lib/audit/sse-client";
import type { ScanReport } from "@/lib/audit/types";

type ListenerMap = Map<string, Array<(ev: MessageEvent) => void>>;

function createMockEventSourceClass() {
  const instances: Array<{
    url: string;
    closed: boolean;
    close: ReturnType<typeof vi.fn>;
    emit: (event: string, data?: unknown) => void;
  }> = [];

  class MockEventSource {
    public readonly url: string;
    public closed = false;
    private listeners: ListenerMap = new Map();

    public close = vi.fn(() => {
      this.closed = true;
    });

    constructor(url: string) {
      this.url = url;
      const record = {
        url,
        closed: false,
        close: this.close,
        emit: (event: string, data?: unknown) => {
          const handlers = this.listeners.get(event) ?? [];
          const msgEvent = {
            data: data === undefined ? "" : JSON.stringify(data),
          } as MessageEvent;
          for (const h of handlers) {
            h(msgEvent);
          }
        },
      };
      this.close = vi.fn(() => {
        this.closed = true;
        record.closed = true;
      });
      record.close = this.close;
      instances.push(record);
    }

    addEventListener(type: string, cb: (ev: MessageEvent) => void) {
      const list = this.listeners.get(type) ?? [];
      list.push(cb);
      this.listeners.set(type, list);
    }
  }

  return {
    MockEventSource: MockEventSource as unknown as typeof EventSource,
    instances,
  };
}

describe("streamSingleTarget (SSE client lifecycle & 429/503 handling)", () => {
  it("sends exactly one request, calls EventSource.close() on result, and resolves report", async () => {
    const { MockEventSource, instances } = createMockEventSourceClass();
    const stages: string[] = [];

    const promise = streamSingleTarget("example.com", {
      EventSourceCtor: MockEventSource,
      onStage: (ev) => stages.push(ev.stage),
    });

    expect(instances).toHaveLength(1);
    expect(instances[0]?.url).toBe("/api/scan/stream?url=example.com");

    instances[0]?.emit("stage", {
      stage: "dns_validation",
      state: "done",
      timestamp: "2026-12-26T00:00:00.000Z",
    });
    const fakeReport = { hostname: "example.com", score: 80 } as unknown as ScanReport;
    instances[0]?.emit("result", { ok: true, report: fakeReport });

    const report = await promise;
    expect(report.hostname).toBe("example.com");
    expect(stages).toEqual(["dns_validation"]);
    expect(instances[0]?.close).toHaveBeenCalledTimes(1);
    expect(instances[0]?.closed).toBe(true);
    expect(instances).toHaveLength(1);
  });

  it("calls EventSource.close() on SSE error (429 & 503), surfaces status/message, and never reconnects", async () => {
    const { MockEventSource, instances } = createMockEventSourceClass();

    const p429 = streamSingleTarget("example.com", {
      EventSourceCtor: MockEventSource,
    });
    instances[0]?.emit("error", {
      status: 429,
      error: "RATE_LIMITED",
      message: "Rate limit exceeded. Please wait 45s before running another scan.",
    });

    await expect(p429).rejects.toMatchObject({
      name: "StreamAuditError",
      status: 429,
      code: "RATE_LIMITED",
      message: "Rate limit exceeded. Please wait 45s before running another scan.",
    });
    expect(instances[0]?.close).toHaveBeenCalledTimes(1);
    expect(instances).toHaveLength(1);

    const p503 = streamSingleTarget("example.com", {
      EventSourceCtor: MockEventSource,
    });
    instances[1]?.emit("error", {
      status: 503,
      error: "RATE_LIMIT_UNAVAILABLE",
      message:
        "Audit service is temporarily unavailable because shared rate limiting could not be verified.",
    });

    await expect(p503).rejects.toBeInstanceOf(StreamAuditError);
    await expect(p503).rejects.toMatchObject({
      status: 503,
      code: "RATE_LIMIT_UNAVAILABLE",
    });
    expect(instances[1]?.close).toHaveBeenCalledTimes(1);
    expect(instances).toHaveLength(2);
  });

  it("calls EventSource.close() on AbortSignal (unmount/navigation cleanup)", async () => {
    const { MockEventSource, instances } = createMockEventSourceClass();
    const controller = new AbortController();

    const promise = streamSingleTarget("example.com", {
      EventSourceCtor: MockEventSource,
      signal: controller.signal,
    });

    expect(instances).toHaveLength(1);
    controller.abort();

    await expect(promise).rejects.toMatchObject({
      code: "CLIENT_ABORTED",
    });
    expect(instances[0]?.close).toHaveBeenCalledTimes(1);
    expect(instances[0]?.closed).toBe(true);
    expect(instances).toHaveLength(1);
  });
});
