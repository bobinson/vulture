import { describe, expect, it } from "vitest";
import { ApiError } from "./api.ts";
import { cbomDocumentReason, cbomFileName, readPqcReadiness } from "./cbom.ts";

// Feature 0110: the CBOM helpers. Only a 404 with a known reason means "no
// document"; anything else is an error a retry may fix.

describe("cbomDocumentReason (0110)", () => {
  it("reads a known reason from a 404 body", () => {
    expect(cbomDocumentReason(new ApiError(404, '{"error":"x","reason":"not_built"}'))).toBe("not_built");
  });

  it.each([
    ["a 500", new ApiError(500, '{"reason":"not_built"}')],
    ["a 404 with an unknown reason", new ApiError(404, '{"reason":"gone"}')],
    ["a 404 whose body is not JSON", new ApiError(404, "not found")],
    ["a 404 whose body is not an object", new ApiError(404, '["not_built"]')],
    ["an error that is not an ApiError", new Error("network")],
  ])("is null for %s", (_label, err) => {
    expect(cbomDocumentReason(err)).toBeNull();
  });
});

describe("cbomFileName (0110)", () => {
  it("names the CycloneDX file .cdx.json and the CSV like the server does", () => {
    expect(cbomFileName("a1", "cyclonedx")).toBe("vulture-cbom-a1.cdx.json");
    expect(cbomFileName("a1", "csv")).toBe("vulture-cbom-a1.csv");
  });
});

describe("readPqcReadiness (0110)", () => {
  it("keeps an object and drops anything else", () => {
    const block = { status: "complete" };
    expect(readPqcReadiness(block)).toBe(block);
    expect(readPqcReadiness([block])).toBeNull();
    expect(readPqcReadiness(undefined)).toBeNull();
  });
});
