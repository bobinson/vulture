import { describe, expect, it, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { AuditTypeSelector } from "./AuditTypeSelector";

// Feature 0110 (design §5.16, §6 row 13): the cbom agent card shows its
// localized description (audit.cbomDesc), not the server's English text, and
// carries the optional badge (cbom is optional and explicit-only).

vi.mock("@/lib/api.ts", () => ({
  api: {
    getAgents: vi.fn(),
  },
}));

import { api } from "@/lib/api.ts";

const CBOM_AGENT = {
  id: "cbom",
  name: "CBOM (PQC readiness)",
  type: "cbom",
  description: "Server-side English description",
  optional: true,
  explicit_only: true,
};

beforeEach(() => {
  vi.mocked(api.getAgents).mockReset();
});

describe("AuditTypeSelector cbom (0110)", () => {
  it("shows the localized cbom description key instead of the server text", async () => {
    vi.mocked(api.getAgents).mockResolvedValue([CBOM_AGENT]);
    render(<AuditTypeSelector selected={[]} onSelectionChange={vi.fn()} />);
    await waitFor(() => expect(screen.getByTestId("agent-checkbox-cbom")).toBeInTheDocument());
    expect(screen.getByTestId("agent-checkbox-cbom")).toHaveTextContent("audit.cbomDesc");
    expect(screen.queryByText("Server-side English description")).toBeNull();
    expect(screen.getByTestId("agent-optional-cbom")).toBeInTheDocument();
  });
});
