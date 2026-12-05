import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { CoverageCard } from "../CoverageCard.tsx";

// Feature 0110 (D24, design §5.16): the generic card extracted from
// results/OwaspCoverage.tsx. OwaspCoverage becomes a thin wrapper over it (its
// own tests stay unchanged) and PqcReadinessCard is built on it.
//
// Contract pinned here:
//   <CoverageCard testId title pill? summary? alert? >{rows}</CoverageCard>
//   - root: data-testid={testId}, the OWASP card look (`card`, `border-l-2`, `border-accent`)
//   - header: title, then the pill (e.g. edition), then the summary (e.g. "3/10")
//   - alert: rendered with role="alert" only when given
//   - children: the card's body (rows)

describe("CoverageCard (0110)", () => {
  it("renders the title, the pill, the summary and the body", () => {
    render(
      <CoverageCard testId="demo-card" title="Demo coverage" pill="2025" summary="3/10">
        <ul>
          <li>row one</li>
        </ul>
      </CoverageCard>,
    );
    const root = screen.getByTestId("demo-card");
    expect(root).toHaveTextContent("Demo coverage");
    expect(root).toHaveTextContent("2025");
    expect(root).toHaveTextContent("3/10");
    expect(screen.getByText("row one")).toBeInTheDocument();
  });

  it("keeps the coverage card look of OwaspCoverage", () => {
    render(<CoverageCard testId="demo-card" title="Demo" />);
    const root = screen.getByTestId("demo-card");
    expect(root).toHaveClass("card", "border-l-2", "border-accent");
  });

  it("shows the alert with role=alert when one is given", () => {
    render(<CoverageCard testId="demo-card" title="Demo" alert="stage failed" />);
    expect(screen.getByRole("alert")).toHaveTextContent("stage failed");
  });

  it("shows no alert when none is given", () => {
    render(<CoverageCard testId="demo-card" title="Demo" />);
    expect(screen.getByTestId("demo-card")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("leaves out the pill and the summary when they are not given", () => {
    render(<CoverageCard testId="demo-card" title="Only title" />);
    expect(screen.getByTestId("demo-card").textContent).toBe("Only title");
  });
});
