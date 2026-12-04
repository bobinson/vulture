import { describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { AuditTypeSelector } from "./AuditTypeSelector";

// Feature 0110: an explicit-only agent carries the optional badge even when
// the server did not also mark it optional, and is never ticked for the user.

vi.mock("@/lib/api.ts", () => ({
  api: {
    getAgents: vi.fn().mockResolvedValue([
      { id: "cbom", name: "CBOM", type: "cbom", explicit_only: true },
      { id: "cwe", name: "CWE", type: "cwe" },
    ]),
  },
}));

describe("AuditTypeSelector explicit-only (0110)", () => {
  it("badges an explicit-only agent and leaves it unticked", async () => {
    const onChange = vi.fn();
    render(<AuditTypeSelector selected={[]} onSelectionChange={onChange} />);
    await waitFor(() => expect(screen.getByTestId("agent-optional-cbom")).toBeInTheDocument());
    expect(screen.queryByTestId("agent-optional-cwe")).toBeNull();
    expect(onChange).not.toHaveBeenCalled();
  });
});
