import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { PqcReadinessCard } from "../PqcReadinessCard.tsx";
import type { PqcReadiness } from "@/lib/types.ts";

// Feature 0110: the card's remaining choices, beside the frozen contract in
// PqcReadinessCard.0110.test.tsx.

const base: PqcReadiness = {
  status: "complete", scope: "full", policy: { id: "p", sha256: "s" },
  in_scope_total: 2, ready: 1, not_ready: 1, document: "included",
};

describe("PqcReadinessCard choices (0110)", () => {
  it("shows no score while the run is live and scores.cbom is not there yet", () => {
    render(<PqcReadinessCard readiness={base} />);
    expect(screen.queryByTestId("pqc-readiness-score")).toBeNull();
    expect(screen.getByTestId("pqc-readiness-ready")).toHaveTextContent("1 / 2");
  });

  it("shows no score when nothing is in scope: the empty line says why", () => {
    render(<PqcReadinessCard readiness={{ ...base, in_scope_total: 0, ready: 0, not_ready: 0 }} score={100} />);
    expect(screen.queryByTestId("pqc-readiness-score")).toBeNull();
    expect(screen.getByTestId("pqc-readiness-empty")).toBeInTheDocument();
  });

  it("does not say nothing was found on a failed run", () => {
    render(<PqcReadinessCard readiness={{ ...base, status: "failed", in_scope_total: 0, ready: 0, not_ready: 0 }} score={0} />);
    expect(screen.queryByTestId("pqc-readiness-empty")).toBeNull();
    expect(screen.queryByTestId("pqc-readiness-ready")).toBeNull();
  });

  it("shows the class rows when only counts came", () => {
    render(<PqcReadinessCard readiness={{ ...base, counts: { cnsa2: 1, mystery: 0 } }} score={50} />);
    expect(screen.getByTestId("pqc-readiness-class-cnsa2-count")).toHaveTextContent(/^1$/);
    expect(screen.getByTestId("pqc-readiness-class-mystery")).toBeInTheDocument();
    expect(screen.queryByTestId(/^pqc-readiness-function-/)).toBeNull();
  });

  it("shows the function rows when only by_function came, an empty one with total 0", () => {
    render(<PqcReadinessCard readiness={{ ...base, by_function: { signature: { cnsa2: 2 }, mac: {} } }} score={50} />);
    expect(screen.getByTestId("pqc-readiness-function-signature-total")).toHaveTextContent(/^2$/);
    expect(screen.getByTestId("pqc-readiness-function-mac-total")).toHaveTextContent(/^0$/);
    expect(screen.queryByTestId(/^pqc-readiness-class-/)).toBeNull();
  });

  it("marks a harvest-now-decrypt-later count of zero as calm", () => {
    render(<PqcReadinessCard readiness={{ ...base, shor_vulnerable_key_establishment: 0 }} score={50} />);
    expect(screen.getByTestId("pqc-readiness-hndl-count")).not.toHaveClass("text-danger");
  });
});
