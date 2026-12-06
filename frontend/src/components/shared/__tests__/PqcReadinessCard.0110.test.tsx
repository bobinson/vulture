import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { PqcReadinessCard } from "../PqcReadinessCard.tsx";
import type { PqcReadiness } from "@/lib/types.ts";
import { PQC_CLASSES, PQC_STATUSES } from "@/test/pqcVocabulary0110";

// Feature 0110 (D24, design §5.16 and §10.8): the PQC readiness card, built on
// CoverageCard. It shows the CBOM agent's `pqc_readiness` block (design §5.10,
// built in agents/cbom/cbom_agent/core/assemble.py `readiness`). The score is
// not in the block (one home for it: `scores.cbom`), so it is a separate prop.
//
// react-i18next is mocked in src/test/setup.ts (t returns the key), so text
// assertions target keys. Counts are read through data-testids keyed by the
// data, never by label text:
//   pqc-readiness                       root (CoverageCard testId)
//   pqc-readiness-status                results.pqc.status.<status>
//   pqc-readiness-score                 the score
//   pqc-readiness-ready                 "<ready> / <in_scope_total>"
//   pqc-readiness-empty                 results.pqc.empty (in_scope_total == 0)
//   pqc-readiness-class-<id>[-count]    one row per `counts` key
//   pqc-readiness-function-<fn>[-total] one row per `by_function` key
//   pqc-readiness-hndl[-count]          shor_vulnerable_key_establishment
//   pqc-readiness-scope                 results.pqc.scope.<scope>

const zeroCounts = (): Record<string, number> => Object.fromEntries(PQC_CLASSES.map((c) => [c, 0]));

function readiness(overrides: Partial<PqcReadiness> = {}): PqcReadiness {
  return {
    status: "complete",
    scope: "full",
    policy: { id: "nsa-pp-26-4956", sha256: "ab".repeat(32) },
    in_scope_total: 5,
    ready: 3,
    not_ready: 2,
    counts: { ...zeroCounts(), cnsa2: 3, not_approved: 1, broken: 2 },
    by_function: {
      key_establishment: { ...zeroCounts(), cnsa2: 2, not_approved: 1 },
      signature: { ...zeroCounts(), cnsa2: 1 },
      hash: { ...zeroCounts(), broken: 2 },
    },
    quantum: { shor_vulnerable: 2, pq: 3, symmetric: 1 },
    shor_vulnerable_key_establishment: 2,
    libraries: 4,
    incomplete_sources: [],
    incomplete_sources_total: 0,
    document: "included",
    ...overrides,
  };
}

describe("PqcReadinessCard (0110)", () => {
  it("renders inside a coverage card with the PQC title", () => {
    render(<PqcReadinessCard readiness={readiness()} score={60} />);
    const root = screen.getByTestId("pqc-readiness");
    expect(root).toHaveClass("card");
    expect(root).toHaveTextContent("results.pqc.title");
  });

  describe("status", () => {
    it.each(PQC_STATUSES)("shows the status word for %s", (status) => {
      render(<PqcReadinessCard readiness={readiness({ status })} score={0} />);
      expect(screen.getByTestId("pqc-readiness-status")).toHaveTextContent(`results.pqc.status.${status}`);
    });

    it("shows the score and no warning when the inventory is complete", () => {
      render(<PqcReadinessCard readiness={readiness()} score={60} />);
      expect(screen.getByTestId("pqc-readiness-score")).toHaveTextContent("60");
      expect(screen.queryByRole("alert")).toBeNull();
    });

    it.each(["partial", "failed"] as const)("flags a %s inventory with an alert, so 0 never reads as a measured score", (status) => {
      render(<PqcReadinessCard readiness={readiness({ status })} score={0} />);
      expect(screen.getByRole("alert")).toHaveTextContent(`results.pqc.status.${status}`);
    });
  });

  describe("ready count", () => {
    it("shows ready out of in-scope", () => {
      render(<PqcReadinessCard readiness={readiness()} score={60} />);
      expect(screen.getByTestId("pqc-readiness-ready")).toHaveTextContent("3 / 5");
      expect(screen.getByTestId("pqc-readiness-ready")).toHaveTextContent("results.pqc.ready");
      expect(screen.queryByTestId("pqc-readiness-empty")).toBeNull();
    });

    it("shows the empty state when nothing is in scope", () => {
      const empty = readiness({
        in_scope_total: 0,
        ready: 0,
        not_ready: 0,
        counts: { ...zeroCounts(), broken: 1 },
        by_function: { hash: { ...zeroCounts(), broken: 1 } },
        shor_vulnerable_key_establishment: 0,
      });
      render(<PqcReadinessCard readiness={empty} score={100} />);
      expect(screen.getByTestId("pqc-readiness-empty")).toHaveTextContent("results.pqc.empty");
      expect(screen.queryByTestId("pqc-readiness-ready")).toBeNull();
      // counts cover every item, in scope or not: an MD5 hash still shows.
      expect(screen.getByTestId("pqc-readiness-class-broken-count")).toHaveTextContent(/^1$/);
    });
  });

  it("shows one row per class with its count", () => {
    render(<PqcReadinessCard readiness={readiness()} score={60} />);
    for (const cls of PQC_CLASSES) {
      expect(screen.getByTestId(`pqc-readiness-class-${cls}`)).toHaveTextContent(`results.pqc.class.${cls}`);
    }
    expect(screen.getByTestId("pqc-readiness-class-cnsa2-count")).toHaveTextContent(/^3$/);
    expect(screen.getByTestId("pqc-readiness-class-not_approved-count")).toHaveTextContent(/^1$/);
    expect(screen.getByTestId("pqc-readiness-class-broken-count")).toHaveTextContent(/^2$/);
    expect(screen.getByTestId("pqc-readiness-class-cnsa1_interim-count")).toHaveTextContent(/^0$/);
  });

  it("shows each function of by_function with its total", () => {
    render(<PqcReadinessCard readiness={readiness()} score={60} />);
    const ke = screen.getByTestId("pqc-readiness-function-key_establishment");
    expect(ke).toHaveTextContent("results.pqc.function.key_establishment");
    expect(within(ke).getByTestId("pqc-readiness-function-key_establishment-total")).toHaveTextContent(/^3$/);
    expect(screen.getByTestId("pqc-readiness-function-signature-total")).toHaveTextContent(/^1$/);
    expect(screen.getByTestId("pqc-readiness-function-hash-total")).toHaveTextContent(/^2$/);
    // A function the inventory never saw has no row.
    expect(screen.queryByTestId("pqc-readiness-function-certificate")).toBeNull();
  });

  it("shows the harvest-now-decrypt-later count", () => {
    render(<PqcReadinessCard readiness={readiness()} score={60} />);
    expect(screen.getByTestId("pqc-readiness-hndl")).toHaveTextContent("results.pqc.hndl");
    expect(screen.getByTestId("pqc-readiness-hndl-count")).toHaveTextContent(/^2$/);
  });

  it.each(["full", "changed-files"] as const)("shows the %s scope", (scope) => {
    render(<PqcReadinessCard readiness={readiness({ scope })} score={60} />);
    expect(screen.getByTestId("pqc-readiness-scope")).toHaveTextContent(`results.pqc.scope.${scope}`);
  });

  it("renders the reduced block of a failed run whose policy did not load", () => {
    // assemble.py failed_result(None, ...): no policy and no tallies at all.
    const reduced: PqcReadiness = {
      status: "failed", scope: "full", policy: null,
      in_scope_total: 0, ready: 0, not_ready: 0, document: "not_built",
    };
    render(<PqcReadinessCard readiness={reduced} score={0} />);
    expect(screen.getByTestId("pqc-readiness")).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("results.pqc.status.failed");
    expect(screen.queryByTestId("pqc-readiness-function-key_establishment")).toBeNull();
  });
});
