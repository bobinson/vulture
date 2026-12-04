import { describe, expect, it, vi, beforeEach } from "vitest";
import { render, screen } from "@testing-library/react";
import type { Finding } from "@/lib/types.ts";
import { AuditResults } from "./AuditResults";

// Feature 0110 (D24, design §5.16): the results page shows the PQC readiness
// card and the CycloneDX / CSV download buttons for an audit that ran cbom.
// The card reads the persisted `audit.pqc_readiness` and, while the run is
// live, the hook's `pqcReadiness` (read from the cbom result snapshot), so a
// hook that reads the snapshot is not enough on its own: the page must use it.
// The score source and which value wins on a terminal audit are not pinned.

vi.mock("react-router", () => ({
  useParams: () => ({ id: "audit-pqc" }),
}));
vi.mock("@/hooks/useAudit.ts", () => ({ useAudit: vi.fn() }));
vi.mock("@/hooks/useAgentStream.ts", () => ({ useAgentStream: vi.fn() }));
vi.mock("@/hooks/useAuditComparison.ts", () => ({ useAuditComparison: () => null }));
vi.mock("@/hooks/useAuditHistory.ts", () => ({ useAuditHistory: () => ({ scans: [], audits: [] }) }));
vi.mock("@/components/results/AgentStream.tsx", () => ({ AgentStream: () => <div /> }));
vi.mock("@/components/results/SeveritySummary.tsx", () => ({ SeveritySummary: () => <div /> }));
vi.mock("@/components/results/FindingsTable.tsx", () => ({
  FindingsTable: () => <div data-testid="findings-table" />,
}));

import { useAudit } from "@/hooks/useAudit.ts";
import { useAgentStream } from "@/hooks/useAgentStream.ts";

const mockUseAudit = vi.mocked(useAudit);
const mockUseAgentStream = vi.mocked(useAgentStream);

const FINDING: Finding = {
  agent_type: "cbom",
  severity: "high",
  category: "CWE-327",
  title: "RSA key establishment",
  description: "",
  recommendation: "",
  file_path: "src/tls.go",
};

const READINESS = {
  status: "complete", scope: "full", policy: { id: "nsa-pp-26-4956", sha256: "ab".repeat(32) },
  in_scope_total: 2, ready: 1, not_ready: 1,
  counts: { cnsa2: 1, not_approved: 1 },
  by_function: { key_establishment: { cnsa2: 1, not_approved: 1 } },
  quantum: { shor_vulnerable: 1, pq: 1, symmetric: 0 },
  shor_vulnerable_key_establishment: 1, libraries: 1,
  incomplete_sources: [], incomplete_sources_total: 0, document: "included",
};

function auditResult(status: string, types: string[], extra: Record<string, unknown> = {}) {
  return {
    audit: {
      id: "audit-pqc", source_id: "s", types, status,
      created_at: "2026-12-01T00:00:00Z",
      ...(status === "completed" ? { completed_at: "2026-12-01T00:01:00Z" } : {}),
      findings: [FINDING], scores: { cbom: 50 }, ...extra,
    } as never,
    loading: false,
    error: null,
    createAudit: vi.fn(),
    fetchAudit: vi.fn(),
  };
}

function stream(pqcReadiness: unknown, done: boolean) {
  return {
    lines: [], steps: [], connected: !done, done, tokenSavings: null, dedupStats: null,
    validationUpdates: {}, owaspCoverage: null, owaspMapping: null, liveFindings: [],
    pqcReadiness,
  } as never;
}

describe("AuditResults — PQC readiness and CBOM downloads (0110)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("a finished cbom audit shows the card from the stored block and the download buttons", () => {
    mockUseAudit.mockReturnValue(auditResult("completed", ["cwe", "cbom"], { pqc_readiness: READINESS }));
    mockUseAgentStream.mockReturnValue(stream(null, true));
    render(<AuditResults />);
    expect(screen.getByTestId("pqc-readiness")).toBeInTheDocument();
    expect(screen.getByTestId("cbom-download-buttons")).toBeInTheDocument();
  });

  it("a running cbom audit shows the card from the live snapshot before anything is stored", () => {
    mockUseAudit.mockReturnValue(auditResult("running", ["cbom"]));
    mockUseAgentStream.mockReturnValue(stream(READINESS, false));
    render(<AuditResults />);
    expect(screen.getByTestId("pqc-readiness")).toBeInTheDocument();
  });

  it("an audit without cbom shows neither the card nor the buttons", () => {
    mockUseAudit.mockReturnValue(auditResult("completed", ["cwe"]));
    mockUseAgentStream.mockReturnValue(stream(null, true));
    render(<AuditResults />);
    expect(screen.getByTestId("findings-table")).toBeInTheDocument();
    expect(screen.queryByTestId("pqc-readiness")).toBeNull();
    expect(screen.queryByTestId("cbom-download-buttons")).toBeNull();
  });
});
