import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";
import { renderHook, act } from "@testing-library/react";
import { useAgentStream } from "./useAgentStream";

// Feature 0110 (D24, design §5.16): the live view reads `pqc_readiness` from
// the cbom agent's result StateSnapshot, exposed as `pqcReadiness` (null until
// one arrives). Like owasp_coverage, it is taken only from a snapshot the
// backend attributes to the cbom agent (`agentType` is set server-side), and a
// value that is not an object is dropped.

vi.mock("@/lib/api.ts", () => ({
  api: {
    getStreamToken: vi.fn().mockResolvedValue("token-123"),
    getStreamUrl: vi.fn(
      (id: string, token: string) => `/api/audits/${id}/stream?stream_token=${token}`,
    ),
  },
}));

type SSEHandler = (event: MessageEvent) => void;

class MockEventSource {
  url: string;
  onopen: (() => void) | null = null;
  onerror: (() => void) | null = null;
  listeners: Record<string, SSEHandler[]> = {};
  closed = false;

  constructor(url: string) {
    this.url = url;
  }

  addEventListener(type: string, handler: SSEHandler) {
    if (!this.listeners[type]) this.listeners[type] = [];
    this.listeners[type].push(handler);
  }

  close() {
    this.closed = true;
  }

  emit(type: string, data: Record<string, unknown>) {
    const handlers = this.listeners[type] ?? [];
    const event = new MessageEvent(type, { data: JSON.stringify(data) });
    for (const h of handlers) h(event);
  }
}

let latestES: MockEventSource | null = null;

async function waitForES(): Promise<MockEventSource> {
  await vi.waitFor(() => expect(latestES).not.toBeNull());
  return latestES!;
}

beforeEach(() => {
  latestES = null;
  vi.stubGlobal("EventSource", class extends MockEventSource {
    constructor(url: string) {
      super(url);
      // eslint-disable-next-line @typescript-eslint/no-this-alias
      latestES = this;
      setTimeout(() => latestES?.onopen?.(), 0);
    }
  });
});

afterEach(() => {
  vi.unstubAllGlobals();
});

const readiness = {
  status: "complete",
  scope: "full",
  policy: { id: "nsa-pp-26-4956", sha256: "ab".repeat(32) },
  in_scope_total: 2,
  ready: 1,
  not_ready: 1,
  counts: { cnsa2: 1, not_approved: 1 },
  by_function: { key_establishment: { cnsa2: 1, not_approved: 1 } },
  quantum: { shor_vulnerable: 1, pq: 1, symmetric: 0 },
  shor_vulnerable_key_establishment: 1,
  libraries: 1,
  incomplete_sources: [],
  incomplete_sources_total: 0,
  document: "included",
};

describe("useAgentStream pqc_readiness (0110)", () => {
  it("starts with no readiness", () => {
    const { result } = renderHook(() => useAgentStream("audit-1"));
    expect(result.current.pqcReadiness).toBeNull();
  });

  it("reads pqc_readiness from the cbom agent's result snapshot", async () => {
    const { result } = renderHook(() => useAgentStream("audit-1"));
    const es = await waitForES();
    act(() => es.emit("StateSnapshot", { agentType: "cbom", snapshot: { findings: [], score: 50, pqc_readiness: readiness } }));
    expect(result.current.pqcReadiness).toEqual(readiness);
  });

  it("ignores pqc_readiness carried by another agent's snapshot or one with no agent", async () => {
    const { result } = renderHook(() => useAgentStream("audit-1"));
    const es = await waitForES();
    act(() => es.emit("StateSnapshot", { agentType: "cwe", snapshot: { findings: [], pqc_readiness: readiness } }));
    act(() => es.emit("StateSnapshot", { snapshot: { findings: [], pqc_readiness: readiness } }));
    expect(result.current.pqcReadiness).toBeNull();
  });

  it.each([
    ["an array", [readiness]],
    ["a string", "complete"],
    ["null", null],
  ])("drops a pqc_readiness that is %s", async (_label, value) => {
    const { result } = renderHook(() => useAgentStream("audit-1"));
    const es = await waitForES();
    act(() => es.emit("StateSnapshot", { agentType: "cbom", snapshot: { findings: [], pqc_readiness: value } }));
    expect(result.current.pqcReadiness).toBeNull();
  });

  it("a later cbom snapshot replaces the earlier readiness", async () => {
    const { result } = renderHook(() => useAgentStream("audit-1"));
    const es = await waitForES();
    act(() => es.emit("StateSnapshot", { agentType: "cbom", snapshot: { pqc_readiness: { ...readiness, status: "partial" } } }));
    act(() => es.emit("StateSnapshot", { agentType: "cbom", snapshot: { pqc_readiness: readiness } }));
    expect(result.current.pqcReadiness).toEqual(readiness);
  });

  it("keeps owasp_coverage owasp's own: a cbom snapshot does not set it", async () => {
    const coverage = { edition: "2025", cwe_stage_status: "completed", categories: [] };
    const { result } = renderHook(() => useAgentStream("audit-1"));
    const es = await waitForES();
    act(() => es.emit("StateSnapshot", { agentType: "cbom", snapshot: { pqc_readiness: readiness, owasp_coverage: coverage } }));
    expect(result.current.owaspCoverage).toBeNull();
    expect(result.current.pqcReadiness).toEqual(readiness);
  });
});
