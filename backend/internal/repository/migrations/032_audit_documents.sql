-- Migration 032 (feature 0110): documents an agent produces for an audit, and
-- the CBOM agent's readiness block on the audit row.
--
-- audit_documents holds one document per (audit, agent type, kind) (D17): for
-- 0110 the CBOM agent's CycloneDX document, served as is by
-- GET /api/audits/{id}/cbom. It lives beside the audit, not in it, so the
-- audit row and every SSE frame stay small. A re-run of the same audit
-- overwrites its row. audit_id is UUID like audits.id (the FK type rule of
-- docs/guides/migration_authoring.md), and the rows go with their audit.
--
-- pqc_readiness is the agent's readiness block, an opaque JSON text like
-- owasp_coverage (023). Nullable and additive: older rows read NULL.
--
-- Idempotent.

CREATE TABLE IF NOT EXISTS audit_documents (
    audit_id     UUID NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
    agent_type   TEXT NOT NULL,
    kind         TEXT NOT NULL,
    content_type TEXT NOT NULL,
    body         TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (audit_id, agent_type, kind)
);

ALTER TABLE audits ADD COLUMN IF NOT EXISTS pqc_readiness TEXT;
