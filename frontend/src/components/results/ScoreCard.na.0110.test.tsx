import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { ScoreCard } from "./ScoreCard";

// Feature 0110 (design §5.10, user 2026-12-04): a score that measures nothing
// (CBOM with no key-establishment, signature, certificate or TLS use in scope)
// reads "n/a", never a bare 100.

describe("ScoreCard — not applicable (0110)", () => {
  it("shows n/a and no number", () => {
    render(<ScoreCard label="CBOM" score={100} notApplicable reason="results.pqc.empty" />);
    expect(screen.getByTestId("score-value")).toHaveTextContent("results.scoreNotApplicable");
    expect(screen.queryByText("100")).toBeNull();
  });

  it("uses no pass or fail colour and draws no arc", () => {
    const { container } = render(<ScoreCard label="CBOM" score={100} notApplicable />);
    expect(container.querySelector(".text-success, .text-warning, .text-danger")).toBeNull();
    expect(container.querySelectorAll("circle")).toHaveLength(1);
  });

  it("says why, as the card's title", () => {
    render(<ScoreCard label="CBOM" score={100} notApplicable reason="results.pqc.empty" />);
    expect(screen.getByTestId("score-card")).toHaveAttribute("title", "results.pqc.empty");
  });

  it("a score that applies is unchanged", () => {
    render(<ScoreCard label="CBOM" score={100} />);
    expect(screen.getByTestId("score-value")).toHaveTextContent("100");
    expect(screen.getByTestId("score-card")).not.toHaveAttribute("title");
  });
});
