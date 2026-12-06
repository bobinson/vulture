import { readFileSync } from "node:fs";
import { resolve } from "node:path";

// Feature 0110 (S9) — the PQC readiness vocabulary the frontend shows.
// Tests read it from here instead of redeclaring the literals, so the card
// tests and the locale-key test name the same keys.
//
// The class and function ids come from the CBOM agent's policy file (the one
// source of truth, agents/cbom/cbom_agent/data/pqc_policy.json): a class the
// policy adds fails the locale test until every locale names it.

interface PqcPolicy {
  classes: { id: string }[];
  functions: { ids: string[] };
}

const POLICY = JSON.parse(
  readFileSync(resolve(__dirname, "../../../agents/cbom/cbom_agent/data/pqc_policy.json"), "utf8"),
) as PqcPolicy;

/** `pqc_readiness.status` (design §5.10). */
export const PQC_STATUSES = ["complete", "partial", "failed"] as const;
/** `pqc_readiness.scope` (design §5.10, D29). */
export const PQC_SCOPES = ["full", "changed-files"] as const;
/** The policy's class ids, in policy order. */
export const PQC_CLASSES: readonly string[] = POLICY.classes.map((c) => c.id);
/** The policy's function ids. */
export const PQC_FUNCTIONS: readonly string[] = POLICY.functions.ids;
/** The 404 reasons of GET /api/audits/:id/cbom (backend cbom_handler.go). */
export const CBOM_DOCUMENT_REASONS = ["not_requested", "not_built", "dropped_for_size", "not_stored"] as const;

/** Every i18n key feature 0110 adds; each must exist in all six locales. */
export const REQUIRED_0110_KEYS: readonly string[] = [
  "audit.cbomDesc",
  "agents.cbom",
  "results.downloadCycloneDx",
  "results.downloadCsv",
  "results.pqc.title",
  "results.pqc.empty",
  "results.pqc.ready",
  "results.pqc.classes",
  "results.pqc.byFunction",
  "results.pqc.hndl",
  ...PQC_STATUSES.map((s) => `results.pqc.status.${s}`),
  ...PQC_SCOPES.map((s) => `results.pqc.scope.${s}`),
  ...PQC_CLASSES.map((c) => `results.pqc.class.${c}`),
  ...PQC_FUNCTIONS.map((f) => `results.pqc.function.${f}`),
  ...CBOM_DOCUMENT_REASONS.map((r) => `results.pqc.documentReason.${r}`),
];
