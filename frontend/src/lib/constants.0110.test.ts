import { describe, expect, it } from "vitest";
import { AGENT_TYPES, EXPLICIT_ONLY_AGENT_TYPES } from "./constants.ts";

// Feature 0110 (design §5.16, §6 row 12): cbom is a known agent type (it drives
// the Dashboard type filter) and the one explicit-only type. Go's
// agentregistry TestFrontendExplicitOnlyMatchesRegistry_0110 keeps
// EXPLICIT_ONLY_AGENT_TYPES equal to the registry's ExplicitOnly set.

describe("agent type lists (0110)", () => {
  it("AGENT_TYPES includes cbom", () => {
    expect(AGENT_TYPES).toContain("cbom");
  });

  it("EXPLICIT_ONLY_AGENT_TYPES is exactly [cbom]", () => {
    expect([...EXPLICIT_ONLY_AGENT_TYPES]).toEqual(["cbom"]);
  });

  it("every explicit-only type is a known agent type", () => {
    for (const type of EXPLICIT_ONLY_AGENT_TYPES) {
      expect(AGENT_TYPES as readonly string[]).toContain(type);
    }
  });
});
