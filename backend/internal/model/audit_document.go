package model

import "time"

// AuditDocument is a document an agent produced for an audit, stored beside
// it rather than in the audit row (feature 0110 §5.12, D17). One row per
// (AuditID, AgentType, Kind); a re-run of the audit overwrites it. Body holds
// the bytes exactly as the agent sent them.
type AuditDocument struct {
	AuditID     string
	AgentType   string
	Kind        string // what it is, e.g. "cbom"
	ContentType string // how it is encoded, e.g. "application/vnd.cyclonedx+json"
	Body        []byte
	CreatedAt   time.Time
}
