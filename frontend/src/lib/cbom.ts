import { ApiError } from "./api.ts";
import { isRecord } from "./compliance.ts";
import type { PqcReadiness } from "./types.ts";

// Feature 0110: the CBOM agent (post-quantum readiness) in the UI.

/** The CBOM agent's type. */
export const CBOM = "cbom";

/** Why GET /api/audits/:id/cbom has no document (its 404 `reason`). */
export const CBOM_DOCUMENT_REASONS = ["not_requested", "not_built", "dropped_for_size", "not_stored"] as const;
export type CbomDocumentReason = (typeof CBOM_DOCUMENT_REASONS)[number];

/** The two downloads: the CycloneDX document as stored, or its CSV view. */
export type CbomFormat = "cyclonedx" | "csv";

const FILE_EXTENSION: Record<CbomFormat, string> = { cyclonedx: "cdx.json", csv: "csv" };

/** The saved file's name; the CSV one matches the server's own. */
export function cbomFileName(auditId: string, format: CbomFormat): string {
  return `vulture-cbom-${auditId}.${FILE_EXTENSION[format]}`;
}

function isDocumentReason(v: unknown): v is CbomDocumentReason {
  return (CBOM_DOCUMENT_REASONS as readonly unknown[]).includes(v);
}

/**
 * The `reason` of a 404 from the CBOM endpoint, or null for any other error
 * (a server error, a 404 without a known reason): only a known reason means
 * there is no document to retry for.
 */
export function cbomDocumentReason(err: unknown): CbomDocumentReason | null {
  if (!(err instanceof ApiError) || err.status !== 404) return null;
  return reasonOf(parseJson(err.message));
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

function reasonOf(body: unknown): CbomDocumentReason | null {
  return isRecord(body) && isDocumentReason(body.reason) ? body.reason : null;
}

/** A streamed `pqc_readiness`, kept only when it is an object. */
export function readPqcReadiness(v: unknown): PqcReadiness | null {
  return isRecord(v) ? (v as unknown as PqcReadiness) : null;
}

/**
 * The CBOM score measures nothing: the run completed and found no key
 * establishment, signature, certificate or TLS use in scope (design §5.10), so
 * its ring reads "n/a", never a bare 100. A failed or partial run keeps its 0.
 */
export function scoreNotApplicable(agent: string, readiness: { status: string; in_scope_total: number } | null): boolean {
  return agent === CBOM && readiness?.status === "complete" && readiness.in_scope_total === 0;
}
