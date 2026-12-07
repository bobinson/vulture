import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { ReactNode } from "react";

// Feature 0110 (D24, design §5.16): OwaspCoverage becomes a thin wrapper over
// the generic CoverageCard, and PqcReadinessCard is built on it. With
// CoverageCard replaced by a probe, both cards must render through it.

const probe = vi.fn();

vi.mock("@/components/shared/CoverageCard.tsx", () => ({
  CoverageCard: (props: { testId: string; children?: ReactNode }) => {
    probe(props.testId);
    return <div data-testid={`probe-${props.testId}`}>{props.children}</div>;
  },
}));

import { OwaspCoverage } from "@/components/results/OwaspCoverage.tsx";
import { PqcReadinessCard } from "@/components/shared/PqcReadinessCard.tsx";

describe("cards built on CoverageCard (0110)", () => {
  it("OwaspCoverage renders through CoverageCard", () => {
    render(<OwaspCoverage manifest={{ edition: "2025", cwe_stage_status: "completed", categories: [] }} />);
    expect(probe).toHaveBeenCalledWith("owasp-coverage");
    expect(screen.getByTestId("probe-owasp-coverage")).toBeInTheDocument();
  });

  it("PqcReadinessCard renders through CoverageCard", () => {
    probe.mockClear();
    render(
      <PqcReadinessCard
        score={100}
        readiness={{
          status: "complete", scope: "full", policy: { id: "p", sha256: "s" },
          in_scope_total: 0, ready: 0, not_ready: 0, counts: {}, by_function: {},
          quantum: {}, shor_vulnerable_key_establishment: 0, libraries: 0,
          incomplete_sources: [], incomplete_sources_total: 0, document: "included",
        }}
      />,
    );
    expect(probe).toHaveBeenCalledWith("pqc-readiness");
  });
});
