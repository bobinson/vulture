import { describe, expect, it, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";

// Feature 0110 (D24, design §5.16 and §10.8): the Dashboard's per-audit average
// score leaves out explicit-only inventory agents (EXPLICIT_ONLY_AGENT_TYPES,
// i.e. cbom), so the PQC score never lowers it. The set is a constant, not
// /api/agents, because /api/agents answers [] on a read-only viewer (Mode C);
// the average must leave cbom out then too (F28).

vi.mock("react-router", () => ({
  Link: ({ to, children, ...rest }: { to: string; children: React.ReactNode }) => (
    <a href={to} {...rest}>{children}</a>
  ),
  useNavigate: () => vi.fn(),
}));

vi.mock("@/lib/api.ts", () => ({
  api: {
    getStats: vi.fn(),
    listAudits: vi.fn(),
    listTargets: vi.fn(),
    getAgents: vi.fn(),
  },
}));

import { Dashboard } from "./Dashboard";
import { api } from "@/lib/api.ts";

const makeAudit = (scores: Record<string, number>, types: string[]) => ({
  id: "audit-0110",
  source_id: "src-1",
  types,
  status: "completed",
  created_at: "2026-12-01T10:00:00Z",
  findings_count: 0,
  source_path: "/home/user/pqc-project",
  scores,
});

async function renderWith(scores: Record<string, number>, types: string[]) {
  vi.mocked(api.listAudits).mockResolvedValue([makeAudit(scores, types)] as never);
  render(<Dashboard />);
  await waitFor(() => expect(screen.getByText("pqc-project")).toBeInTheDocument());
}

describe("Dashboard average score leaves out cbom (0110)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    // A stat-card average no row below can produce, so it never collides.
    vi.mocked(api.getStats).mockResolvedValue({
      audits_run: 1, total_findings: 0, critical_issues: 0, average_score: 11,
    } as never);
    vi.mocked(api.listTargets).mockResolvedValue([] as never);
    vi.mocked(api.getAgents).mockResolvedValue([
      { id: "cwe", name: "CWE", type: "cwe" },
      { id: "cbom", name: "CBOM", type: "cbom", optional: true, explicit_only: true },
    ] as never);
  });

  it("averages only the other agents' scores", async () => {
    await renderWith({ cwe: 80, cbom: 0 }, ["cwe", "cbom"]);
    expect(screen.getByText("80%")).toBeInTheDocument();
    expect(screen.queryByText("40%")).toBeNull();
  });

  it("leaves cbom out even when /api/agents answers [] (read-only viewer)", async () => {
    vi.mocked(api.getAgents).mockResolvedValue([] as never);
    await renderWith({ cwe: 90, soc2: 70, cbom: 10 }, ["cwe", "soc2", "cbom"]);
    expect(screen.getByText("80%")).toBeInTheDocument();
    expect(screen.queryByText("57%")).toBeNull();
  });

  it("shows no average for an audit whose only score is cbom's", async () => {
    await renderWith({ cbom: 20 }, ["cbom"]);
    expect(screen.queryByText("20%")).toBeNull();
  });
});
