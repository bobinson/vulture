import { describe, expect, it, vi, beforeEach } from "vitest";
import { render, screen } from "@testing-library/react";
import { AuditResults } from "./AuditResults";

// Feature 0110 (user 2026-12-04): the CBOM score ring reads "n/a" when the run
// completed and nothing was in scope. A failed or partial run keeps its 0
// (design §5.10, D8), and another agent's ring is never affected.

vi.mock("react-router", () => ({ useParams: () => ({ id: "audit-na" }) }));
vi.mock("@/hooks/useAudit.ts", () => ({ useAudit: vi.fn() }));
vi.mock("@/hooks/useAgentStream.ts", () => ({ useAgentStream: vi.fn() }));
vi.mock("@/hooks/useAuditComparison.ts", () => ({ useAuditComparison: () => null }));
vi.mock("@/hooks/useAuditHistory.ts", () => ({ useAuditHistory: () => ({ scans: [], audits: [] }) }));
vi.mock("@/components/results/AgentStream.tsx", () => ({ AgentStream: () => <div /> }));
vi.mock("@/components/results/SeveritySummary.tsx", () => ({ SeveritySummary: () => <div /> }));
vi.mock("@/components/results/FindingsTable.tsx", () => ({ FindingsTable: () => <div /> }));
vi.mock("@/components/results/ScoreCard.tsx", () => ({
  ScoreCard: (p: { label: string; score: number; notApplicable?: boolean }) => (
    <div data-testid="ring">{`${p.label}:${p.notApplicable ? "na" : p.score}`}</div>
  ),
}));

import { useAudit } from "@/hooks/useAudit.ts";
import { useAgentStream } from "@/hooks/useAgentStream.ts";

function readiness(status: string, inScope: number) {
  return {
    status, scope: "full", policy: null, in_scope_total: inScope, ready: 0, not_ready: inScope,
    counts: {}, by_function: {}, quantum: { shor_vulnerable: 0, pq: 0, symmetric: 0 },
    shor_vulnerable_key_establishment: 0, libraries: 0, incomplete_sources: [],
    incomplete_sources_total: 0, document: "not_built",
  };
}

function show(scores: Record<string, number>, block: unknown) {
  vi.mocked(useAudit).mockReturnValue({
    audit: {
      id: "audit-na", source_id: "s", types: Object.keys(scores), status: "completed",
      created_at: "2026-12-01T00:00:00Z", completed_at: "2026-12-01T00:01:00Z",
      findings: [], scores, pqc_readiness: block,
    } as never,
    loading: false, error: null, createAudit: vi.fn(), fetchAudit: vi.fn(),
  } as never);
  vi.mocked(useAgentStream).mockReturnValue({
    lines: [], steps: [], connected: false, done: true, tokenSavings: null, dedupStats: null,
    validationUpdates: {}, owaspCoverage: null, owaspMapping: null, liveFindings: [],
    pqcReadiness: null,
  } as never);
  render(<AuditResults />);
  return screen.getAllByTestId("ring").map((r) => r.textContent);
}

describe("AuditResults — CBOM score n/a (0110)", () => {
  beforeEach(() => vi.clearAllMocks());

  it("complete with nothing in scope: the cbom ring is n/a, chaos unchanged", () => {
    const rings = show({ cbom: 100, chaos: 100 }, readiness("complete", 0));
    // A finished audit shows one ring per agent (the sidebar rings belong to
    // the live layout).
    expect(rings).toEqual(["CBOM:na", "CHAOS:100"]);
  });

  it.each(["failed", "partial"])("%s keeps its 0", (status) => {
    const rings = show({ cbom: 0 }, readiness(status, 0));
    expect(rings.every((r) => r?.endsWith(":0"))).toBe(true);
  });

  it("something in scope: the score shows", () => {
    const rings = show({ cbom: 50 }, readiness("complete", 2));
    expect(rings.every((r) => r?.endsWith(":50"))).toBe(true);
  });

  it("no readiness block (an older backend): the score shows", () => {
    const rings = show({ cbom: 100 }, undefined);
    expect(rings.every((r) => r?.endsWith(":100"))).toBe(true);
  });
});
