import { describe, expectTypeOf, it } from "vitest";
import type { AgentInfo, Audit, PqcReadiness } from "./types.ts";

// PqcReadiness must be exported by name (the card imports it).
export type PqcReadinessExport = PqcReadiness;

// Feature 0110 (design §5.16): Audit.pqc_readiness?: PqcReadiness and
// AgentInfo.explicit_only?: boolean. Type-level only, so it runs in vitest's
// typecheck mode: npx vitest run --typecheck.only src/lib/types.0110.test-d.ts

describe("0110 types", () => {
  it("Audit carries an optional pqc_readiness", () => {
    expectTypeOf<Audit["pqc_readiness"]>().toEqualTypeOf<PqcReadiness | undefined>();
  });

  it("AgentInfo carries an optional explicit_only", () => {
    expectTypeOf<AgentInfo["explicit_only"]>().toEqualTypeOf<boolean | undefined>();
  });

  it("PqcReadiness has the agent's block shape (design §5.10, assemble.py)", () => {
    // Reached through Audit, so this fails until Audit carries the field too.
    type PqcReadiness = NonNullable<Audit["pqc_readiness"]>;
    expectTypeOf<PqcReadiness["status"]>().toEqualTypeOf<"complete" | "partial" | "failed">();
    expectTypeOf<PqcReadiness["scope"]>().toEqualTypeOf<"full" | "changed-files">();
    expectTypeOf<PqcReadiness["in_scope_total"]>().toEqualTypeOf<number>();
    expectTypeOf<PqcReadiness["ready"]>().toEqualTypeOf<number>();
    expectTypeOf<PqcReadiness["not_ready"]>().toEqualTypeOf<number>();
    expectTypeOf<PqcReadiness["document"]>().toEqualTypeOf<
      "included" | "dropped_for_size" | "not_built" | "not_stored"
    >();
  });

  it("a failed run whose policy did not load sends a reduced block", () => {
    // agents/cbom/cbom_agent/core/assemble.py `failed_result(None, ...)` sends
    // {status, scope, policy: null, in_scope_total, ready, not_ready, document}
    // and nothing else; the backend stores and serves it verbatim. So `policy`
    // is nullable and the tallies are optional, and the card must render that.
    type PqcReadiness = NonNullable<Audit["pqc_readiness"]>;
    expectTypeOf<PqcReadiness["policy"]>().toEqualTypeOf<{ id: string; sha256: string } | null>();
    expectTypeOf<PqcReadiness["counts"]>().toEqualTypeOf<Record<string, number> | undefined>();
    expectTypeOf<PqcReadiness["by_function"]>().toEqualTypeOf<Record<string, Record<string, number>> | undefined>();
    expectTypeOf<PqcReadiness["quantum"]>().toEqualTypeOf<Record<string, number> | undefined>();
    expectTypeOf<PqcReadiness["shor_vulnerable_key_establishment"]>().toEqualTypeOf<number | undefined>();
    expectTypeOf<PqcReadiness["libraries"]>().toEqualTypeOf<number | undefined>();
    expectTypeOf<PqcReadiness["incomplete_sources"]>().toEqualTypeOf<
      { path: string; reason: string; detail?: string }[] | undefined
    >();
    expectTypeOf<PqcReadiness["incomplete_sources_total"]>().toEqualTypeOf<number | undefined>();
  });
});
