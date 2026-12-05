import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { DocumentDownloadButtons } from "../DocumentDownloadButtons.tsx";
import { CBOM_DOCUMENT_REASONS } from "@/test/pqcVocabulary0110";

// Feature 0110 (D24, design §5.16 and §10.8): "Download CycloneDX" and
// "Download CSV" next to Export Report. Shown only when the audit's types
// include cbom. The document is fetched on click from
// GET /api/audits/:id/cbom (CycloneDX JSON) or ?format=csv; a 404 carries
// {error, reason} with reason one of not_requested | not_built |
// dropped_for_size | not_stored, and then both buttons are disabled and the
// reason is shown (results.pqc.documentReason.<reason>).
//
// fetch is stubbed (not an api method name), so the test pins the endpoint,
// not the client helper. react-i18next is mocked: names are keys.

const fetchMock = vi.fn();
const createObjectURL = vi.fn(() => "blob:mock");
const revokeObjectURL = vi.fn();
let clickSpy: ReturnType<typeof vi.spyOn>;
let downloads: string[];

function okResponse(body: string, type: string): Response {
  return new Response(body, { status: 200, headers: { "Content-Type": type } });
}

function notFound(reason: string): Response {
  return new Response(JSON.stringify({ error: "no cbom document", reason }), {
    status: 404,
    headers: { "Content-Type": "application/json" },
  });
}

function requestedUrl(call: number): string {
  const arg = fetchMock.mock.calls[call][0] as string | URL | Request;
  if (typeof arg === "string") return arg;
  return arg instanceof URL ? arg.toString() : arg.url;
}

const cycloneDx = () => screen.getByRole("button", { name: "results.downloadCycloneDx" });
const csv = () => screen.getByRole("button", { name: "results.downloadCsv" });

beforeEach(() => {
  fetchMock.mockReset();
  createObjectURL.mockClear();
  revokeObjectURL.mockClear();
  downloads = [];
  vi.stubGlobal("fetch", fetchMock);
  Object.defineProperty(URL, "createObjectURL", { value: createObjectURL, configurable: true, writable: true });
  Object.defineProperty(URL, "revokeObjectURL", { value: revokeObjectURL, configurable: true, writable: true });
  clickSpy = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
    downloads.push(this.download);
  });
});

afterEach(() => {
  clickSpy.mockRestore();
  vi.unstubAllGlobals();
});

describe("DocumentDownloadButtons (0110)", () => {
  it("renders nothing when the audit did not run cbom", () => {
    const { container } = render(<DocumentDownloadButtons auditId="a1" types={["cwe", "owasp"]} />);
    expect(container.firstChild).toBeNull();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("shows both buttons, enabled, when the audit ran cbom", () => {
    render(<DocumentDownloadButtons auditId="a1" types={["cwe", "cbom"]} />);
    // The root test id the Playwright spec (e2e/cbom-agent.spec.ts) locates.
    expect(screen.getByTestId("cbom-download-buttons")).toBeInTheDocument();
    expect(cycloneDx()).toBeEnabled();
    expect(csv()).toBeEnabled();
    // Nothing is fetched until the reader asks for a document.
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("downloads the CycloneDX document from /api/audits/:id/cbom", async () => {
    fetchMock.mockResolvedValue(okResponse('{"bomFormat":"CycloneDX"}', "application/vnd.cyclonedx+json"));
    render(<DocumentDownloadButtons auditId="a1" types={["cbom"]} />);
    fireEvent.click(cycloneDx());
    await waitFor(() => expect(downloads).toHaveLength(1));
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(requestedUrl(0)).toMatch(/\/api\/audits\/a1\/cbom$/);
    expect(createObjectURL).toHaveBeenCalledTimes(1);
    expect(downloads[0]).toMatch(/\.json$/);
    expect(cycloneDx()).toBeEnabled();
  });

  it("downloads the CSV from /api/audits/:id/cbom?format=csv", async () => {
    fetchMock.mockResolvedValue(okResponse("bom-ref,name\n", "text/csv; charset=utf-8"));
    render(<DocumentDownloadButtons auditId="a1" types={["cbom"]} />);
    fireEvent.click(csv());
    await waitFor(() => expect(downloads).toHaveLength(1));
    expect(requestedUrl(0)).toMatch(/\/api\/audits\/a1\/cbom\?format=csv$/);
    expect(downloads[0]).toMatch(/\.csv$/);
  });

  it.each(CBOM_DOCUMENT_REASONS)("on a 404 (%s) disables both buttons and shows the reason", async (reason) => {
    fetchMock.mockResolvedValue(notFound(reason));
    render(<DocumentDownloadButtons auditId="a1" types={["cbom"]} />);
    fireEvent.click(cycloneDx());
    await waitFor(() => expect(cycloneDx()).toBeDisabled());
    expect(csv()).toBeDisabled();
    expect(screen.getByText(`results.pqc.documentReason.${reason}`)).toBeInTheDocument();
    expect(createObjectURL).not.toHaveBeenCalled();
    expect(downloads).toHaveLength(0);
  });

  it("a 404 from the CSV button disables the CycloneDX button too", async () => {
    fetchMock.mockResolvedValue(notFound("dropped_for_size"));
    render(<DocumentDownloadButtons auditId="a1" types={["cbom"]} />);
    fireEvent.click(csv());
    await waitFor(() => expect(csv()).toBeDisabled());
    expect(cycloneDx()).toBeDisabled();
    expect(screen.getByText("results.pqc.documentReason.dropped_for_size")).toBeInTheDocument();
  });

  it("a server error does not disable the buttons", async () => {
    fetchMock.mockResolvedValue(
      new Response(JSON.stringify({ error: "internal error", request_id: "r1" }), { status: 500 }),
    );
    render(<DocumentDownloadButtons auditId="a1" types={["cbom"]} />);
    fireEvent.click(cycloneDx());
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(cycloneDx()).toBeEnabled());
    expect(csv()).toBeEnabled();
    expect(downloads).toHaveLength(0);
  });
});
