package model

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// severityRanks orders the five known severities, worst highest.
var severityRanks = map[Severity]int{
	SeverityCritical: 5, SeverityHigh: 4, SeverityMedium: 3, SeverityLow: 2, SeverityInfo: 1,
}

// SeverityRank orders a severity, worst highest. The match is exact: a caller
// that accepts any case lower-cases first. Any other value, empty included,
// ranks 0, below every known severity.
func SeverityRank(s Severity) int {
	return severityRanks[s]
}

type Finding struct {
	ID             string   `json:"id"`
	AuditID        string   `json:"audit_id"`
	AgentType      string   `json:"agent_type"`
	Severity       Severity `json:"severity"`
	Category       string   `json:"category"`
	Title          string   `json:"title"`
	Description    string   `json:"description"`
	FilePath       string   `json:"file_path"`
	LineStart      int      `json:"line_start"`
	LineEnd        int      `json:"line_end"`
	Recommendation string   `json:"recommendation"`
	References     []string `json:"references,omitempty"`
	Fingerprint    string   `json:"fingerprint,omitempty"`
	CheckID        string   `json:"check_id,omitempty"`
	// FingerprintV2 is the feature-0079 stable identity (check_id-led,
	// root-relative path). Written when VULTURE_FINDING_IDENTITY is not off.
	FingerprintV2 string `json:"fingerprint_v2,omitempty"`
	// LegacyFingerprint carries the v1 value forward IN MEMORY so lineage can
	// match on either during the flip. json:"-" and in no column list: it never
	// reaches a client or a database.
	LegacyFingerprint string `json:"-"`
	CodeSnippet       string `json:"code_snippet,omitempty"`
	Provenance        string `json:"provenance,omitempty"`
	// QuoteHash (feature 0091) is sha256 of the whitespace-normalised
	// `evidence_quote` the 0076 verifier used, stamped by the agent when it
	// first emits the finding. The QUOTE stays agent-local — it is stripped
	// before SSE by `_strip_private_fields` and the backend has never seen it.
	// Only the hash crosses, and it egresses nothing: it is what lets the
	// agent, on a later scan, prove that the quote in its local cache is the
	// one this finding was raised on. Without it an LLM-tier row is
	// permanently unconfirmable (S9).
	QuoteHash         string   `json:"quote_hash,omitempty"`
	VerificationHints []string `json:"verification_hints,omitempty"`
	RequiresContext   bool     `json:"requires_context,omitempty"`
	CrossAgentOrigins []string `json:"cross_agent_origins,omitempty"`

	// Validation phase (feature 0045). All optional; absent for
	// pre-feature findings or when VULTURE_DISABLE_VALIDATE=true.
	ValidationStatus     string                 `json:"validation_status,omitempty"`
	ValidationConfidence float64                `json:"validation_confidence,omitempty"`
	Validation           map[string]interface{} `json:"validation,omitempty"`
	IsRollup             bool                   `json:"is_rollup,omitempty"`
	RolledUpInto         string                 `json:"rolled_up_into,omitempty"`
	InstanceCount        int                    `json:"instance_count,omitempty"`

	// ComplianceLabels (feature 0096) are the framework categories this
	// finding falls under, applied by the backend from a mapping agent's
	// table. Absent — never `[]` — when the finding has none.
	ComplianceLabels []ComplianceLabel `json:"compliance_labels,omitempty"`

	// AbsorbedCategories (feature 0096 H2) are the distinct canonical CWE
	// categories of the rows cross-agent dedup folded into this one, its own
	// excluded. Dedup merges CWE ids of one taxonomy family ({CWE-89,
	// CWE-943}, {CWE-22, CWE-73}) that an edition may map differently, so the
	// survivor is labelled from its own category AND these — otherwise the
	// absorbed row's categories vanish with it. In memory only: set by the
	// drain, read by the label pass, the coverage recount and the lineage
	// sighting of the same run, never persisted or sent.
	AbsorbedCategories []string `json:"-"`

	// AbsorbedRuleSeverity (feature 0110 D37) is set in memory by the dedup on
	// an LLM-tier survivor: the worst severity of the deterministic rows OF ITS
	// OWN AGENT merged into it, or "" when it absorbed none. nil means the
	// dedup recorded nothing (not an LLM survivor of a merge). The lineage
	// severity rule reads a set, non-empty value as a rule-based finding with
	// that severity, so the row follows the rule-based check, not the model.
	// Never persisted.
	AbsorbedRuleSeverity *Severity `json:"-"`

	// MergedLLM (feature 0074, contract C3) lists the LLM-family rows the
	// AGENT dropped against this row in its own skill/LLM dedup: each one's
	// provenance and description. Inbound wire field only — the cross-agent
	// merge folds it into validation.provenance_origins and
	// validation.merged_descriptions and clears it, so it is never persisted.
	MergedLLM []MergedLLMRow `json:"merged_llm,omitempty"`

	// MergedLLMDropped (contract T3) counts the distinct descriptions the
	// agent refused at its own merged_llm cap. Inbound wire field only, like
	// MergedLLM: the merge adds it to validation.merged_descriptions_dropped
	// and clears it.
	MergedLLMDropped int `json:"merged_llm_dropped,omitempty"`
}

// MergedLLMRow is one LLM-family row an agent collapsed into a surviving row.
type MergedLLMRow struct {
	Provenance  string `json:"provenance"`
	Description string `json:"description"`
}

// PriorFinding is a lightweight summary of a previous finding passed to agents
// so they can skip re-analyzing known issues and save LLM tokens.
// Includes confidence_score, created_at, and prove_status so Python MMR
// selection can use quality-weighted ranking instead of Jaccard fallback.
type PriorFinding struct {
	ID                string  `json:"id,omitempty"`
	AgentType         string  `json:"agent_type,omitempty"`
	Title             string  `json:"title"`
	Severity          string  `json:"severity"`
	Category          string  `json:"category"`
	Description       string  `json:"description,omitempty"`
	FilePath          string  `json:"file_path"`
	RemediationStatus string  `json:"remediation_status"`
	ConfidenceScore   float64 `json:"confidence_score,omitempty"`
	CreatedAt         string  `json:"created_at,omitempty"`
	ProveStatus       string  `json:"prove_status,omitempty"`
	CheckID           string  `json:"check_id,omitempty"`
	// Evidence carried so a MAPPING agent (OWASP over CWE, feature 0063) can
	// inherit it instead of emitting a stripped row. Without these, every OWASP
	// finding reached the DB with an empty provenance — 217 of 217 on the
	// reference target across three runs — and widening the agent's own carry
	// set could not fix it, because the transport never delivered the values.
	//
	// `code_snippet` remains absent by design (see the note below): the point of
	// carrying provenance is attribution, which needs no source text.
	Provenance           string  `json:"provenance,omitempty"`
	ValidationStatus     string  `json:"validation_status,omitempty"`
	ValidationConfidence float64 `json:"validation_confidence,omitempty"`
	// Validation carries the full check blob (feature 0082 C4). Without it a
	// consuming agent's inherited verdict is not durable: the backend finds no
	// blob, SYNTHESISES {status, confidence, checks: []}, and re-votes from a
	// 0.5 base — so an inherited likely_fp/0.05 plus one memory label reaches
	// high_confidence/0.90. Snippet-bearing extras are stripped agent-side by
	// _scrub_validation before this ever travels (0063 constraint).
	Validation map[string]interface{} `json:"validation,omitempty"`
	// Line location, carried so mapping agents (e.g. OWASP over CWE,
	// feature 0063) keep the source location. code_snippet is deliberately
	// NOT carried here — snippets can contain secrets.
	LineStart int `json:"line_start,omitempty"`
	LineEnd   int `json:"line_end,omitempty"`
}
