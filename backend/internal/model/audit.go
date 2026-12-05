package model

import (
	"encoding/json"
	"time"
)

type AuditStatus string

const (
	AuditStatusPending   AuditStatus = "pending"
	AuditStatusRunning   AuditStatus = "running"
	AuditStatusCompleted AuditStatus = "completed"
	AuditStatusFailed    AuditStatus = "failed"
)

type Audit struct {
	ID            string          `json:"id"`
	SourceID      string          `json:"source_id"`
	SourcePath    string          `json:"source_path,omitempty"`
	TargetKey     string          `json:"target_key,omitempty"` // Feature 0091: the codebase this scan belongs to, joined from sources. The per-scan page reads it to render the scan-history rail and to link to the codebase's aggregate report; without it both are silently absent.
	Types         []string        `json:"types"`
	Config        json.RawMessage `json:"config"`
	LLMModel      string          `json:"llm_model,omitempty"` // LLM recorded at creation: VULTURE_LLM_MODEL when enabled, else "skills-only" (see auditLLMModel)
	Status        AuditStatus     `json:"status"`
	Findings      []Finding       `json:"findings,omitempty"`
	FindingsCount int             `json:"findings_count"`
	Scores        map[string]int  `json:"scores,omitempty"`
	// OwaspCoverage is the OWASP Top 10 coverage manifest emitted by the OWASP
	// mapper agent's result event (feature 0063). Stored as an opaque JSON blob
	// so it survives reload/replay; the edition→CWE membership that produced it
	// lives in the Python shared library, so the backend never interprets it.
	OwaspCoverage json.RawMessage `json:"owasp_coverage,omitempty"`
	// PQCReadiness is the CBOM agent's pqc_readiness block (feature 0110
	// §5.10), stored as the agent sent it (D8), except that `document` reads
	// not_stored when the document could not be saved. Opaque to the backend
	// apart from that one key.
	PQCReadiness   json.RawMessage `json:"pqc_readiness,omitempty"`
	ProveResults   []ProveResult   `json:"prove_results,omitempty"`
	ProveCount     int             `json:"prove_count,omitempty"`
	WebhookURL     string          `json:"webhook_url,omitempty"`
	DegradedReason string          `json:"degraded_reason,omitempty"` // Feature 0039: canonical LLMHealthStatus.message() when LLM unreachable at submit time
	// CancelReason is the feature-0080 cancel marker. Non-empty <=> the run was
	// cancelled rather than failing on its own. It is a separate column, not a
	// fifth Status value, because Status is a closed formally-verified datatype
	// (verification/isabelle/Pipeline_State.thy) and 001_init.sql CHECK-
	// constrains it; and not DegradedReason, because failAudit overwrites that
	// and the frontend renders it under a hardcoded "running in degraded mode"
	// heading (LLMDegradedBanner.tsx).
	CancelReason string     `json:"cancel_reason,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	CompletedAt  *time.Time `json:"completed_at,omitempty"`
	// OriginsRecorded (feature 0074) is set only on GET /api/audits/{id}: true
	// when any finding records validation.provenance_origins, so a client can
	// tell "provenance=both selected nothing" from "this audit (pre-0074)
	// cannot answer both". Computed over the full set, before any filter.
	OriginsRecorded *bool `json:"origins_recorded,omitempty"`
}

type AuditRequest struct {
	SourceID       string          `json:"source_id"`
	Types          []string        `json:"types"`
	Config         json.RawMessage `json:"config"`
	WebhookURL     string          `json:"webhook_url,omitempty"`     // Feature 0031: optional callback on completion
	DegradedReason string          `json:"degraded_reason,omitempty"` // Feature 0039: populated by handler from /api/llm/health preflight; not user-supplied
	// BrokerToken is the feature 0064 per-run scoped LLM-broker token
	// (ES256/EdDSA JWT). Additive and optional: empty means "no broker"
	// (agents use env provider keys as today). The agent-proxy injects
	// it at dispatch; the agent uses it as the SDK client's api_key.
	// Never user-supplied. Secret-class — never logged.
	BrokerToken string `json:"broker_token,omitempty"`
	// ContextWindow is the feature 0064 §31 broker-resolved context window
	// (tokens) for the run's primary model, injected at dispatch alongside
	// broker_token so the agent sizes its LLM phase from the registry. 0 = unset
	// (broker off / unknown → agent resolves its own). Never user-supplied.
	ContextWindow int `json:"context_window,omitempty"`
	// ContextWindowSource is HOW the broker obtained ContextWindow (feature
	// 0074 §5.1(a): env | probe | table | family | default), injected beside
	// it at dispatch so a family guess is published as such. "" = unset.
	// Never user-supplied.
	ContextWindowSource string `json:"context_window_source,omitempty"`
}

// AuditComparison holds the diff between the current audit and the previous one.
type AuditComparison struct {
	HasPrevious           bool                       `json:"has_previous"`
	PreviousAuditID       string                     `json:"previous_audit_id,omitempty"`
	PreviousCommit        string                     `json:"previous_commit,omitempty"`
	PreviousBranch        string                     `json:"previous_branch,omitempty"`
	PreviousDate          *time.Time                 `json:"previous_date,omitempty"`
	PreviousFindingsCount int                        `json:"previous_findings_count,omitempty"`
	CurrentFindingsCount  int                        `json:"current_findings_count"`
	NewCount              int                        `json:"new_count"`
	FixedCount            int                        `json:"fixed_count"`
	PersistentCount       int                        `json:"persistent_count"`
	ChangedCount          int                        `json:"changed_count"`
	RegressionCount       int                        `json:"regression_count"`
	NewFindings           []ComparisonFindingSummary `json:"new_findings,omitempty"`
	FixedFindings         []ComparisonFindingSummary `json:"fixed_findings,omitempty"`
	ChangedFindings       []ComparisonChangedFinding `json:"changed_findings,omitempty"`

	// ExcludedLegacyCopies counts the older audit's mapper-agent rows (the
	// pre-0096 OWASP re-emissions of other agents' findings) left out of the
	// new/fixed/persistent/changed classification because the newer audit is
	// in mapping mode and labels those findings instead of copying them.
	// PreviousFindingsCount and CurrentFindingsCount count the rows AFTER this
	// exclusion, so previous = persistent + changed + fixed and current =
	// persistent + changed + new; the copies are counted here only.
	ExcludedLegacyCopies int `json:"excluded_legacy_copies,omitempty"`
}

// ComparisonFindingSummary is a lightweight summary for new/fixed findings.
// Ref / RefNumber are populated when the audit handler enriches the response
// with the FindingLineage record matching this fingerprint, so UI consumers
// can display a stable "VLT-XXXX" identifier alongside the finding.
type ComparisonFindingSummary struct {
	Fingerprint string   `json:"fingerprint"`
	Title       string   `json:"title"`
	Severity    Severity `json:"severity"`
	FilePath    string   `json:"file_path"`
	AgentType   string   `json:"agent_type"`
	Ref         string   `json:"ref,omitempty"`
	RefNumber   int      `json:"ref_number,omitempty"`
}

// ComparisonChangedFinding tracks findings whose severity changed between audits.
type ComparisonChangedFinding struct {
	Fingerprint string   `json:"fingerprint"`
	Title       string   `json:"title"`
	OldSeverity Severity `json:"old_severity"`
	NewSeverity Severity `json:"new_severity"`
	AgentType   string   `json:"agent_type"`
	Ref         string   `json:"ref,omitempty"`
	RefNumber   int      `json:"ref_number,omitempty"`
	FilePath    string   `json:"file_path"`
}
