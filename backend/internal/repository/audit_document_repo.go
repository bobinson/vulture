package repository

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/vulture/backend/internal/model"
)

// Feature 0110 §5.12: the audit_documents store (D17) on SQLite and Postgres,
// and the two helpers the audits.pqc_readiness column shares with them.

// rawOrNil reads an optional JSON text column: empty is no value, never "".
func rawOrNil(s string) json.RawMessage {
	if s == "" {
		return nil
	}
	return json.RawMessage(s)
}

// textOrNull writes an optional JSON text column: no value is SQL NULL.
func textOrNull(raw json.RawMessage) interface{} {
	if len(raw) == 0 {
		return nil
	}
	return string(raw)
}

// scanAuditDocument reads one audit_documents row; no row is (nil, nil).
// parseTime turns the stored created_at into a time.
func scanAuditDocument(row *sql.Row, parseTime func(any) time.Time) (*model.AuditDocument, error) {
	var d model.AuditDocument
	var body string
	var created any
	err := row.Scan(&d.AuditID, &d.AgentType, &d.Kind, &d.ContentType, &body, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("scan audit document: %w", err)
	}
	d.Body = []byte(body)
	d.CreatedAt = parseTime(created)
	return &d, nil
}

// sqliteDocTime parses the RFC 3339 text SQLite stores created_at as.
func sqliteDocTime(v any) time.Time {
	s, _ := v.(string)
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

// postgresDocTime takes the TIMESTAMPTZ Postgres returns.
func postgresDocTime(v any) time.Time {
	t, _ := v.(time.Time)
	return t
}

// UpsertAuditDocument stores doc on SQLite, replacing the row with its key.
// The body is bound as text so the column holds the bytes as sent.
func (r *SQLiteRepo) UpsertAuditDocument(doc *model.AuditDocument) error {
	_, err := r.db.Exec(`INSERT INTO audit_documents (audit_id, agent_type, kind, content_type, body, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (audit_id, agent_type, kind) DO UPDATE SET
			content_type = excluded.content_type, body = excluded.body, created_at = excluded.created_at`,
		doc.AuditID, doc.AgentType, doc.Kind, doc.ContentType, string(doc.Body),
		time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return fmt.Errorf("upsert audit document: %w", err)
	}
	return nil
}

// GetAuditDocument returns the SQLite row with the key, or (nil, nil).
func (r *SQLiteRepo) GetAuditDocument(auditID, agentType, kind string) (*model.AuditDocument, error) {
	row := r.db.QueryRow(`SELECT audit_id, agent_type, kind, content_type, body, created_at
		FROM audit_documents WHERE audit_id = ? AND agent_type = ? AND kind = ?`, auditID, agentType, kind)
	return scanAuditDocument(row, sqliteDocTime)
}

// UpsertAuditDocument stores doc on Postgres, replacing the row with its key.
// audit_id references audits(id), so a document for an unknown audit fails.
func (r *PostgresRepo) UpsertAuditDocument(doc *model.AuditDocument) error {
	_, err := r.db.Exec(`INSERT INTO audit_documents (audit_id, agent_type, kind, content_type, body)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (audit_id, agent_type, kind) DO UPDATE SET
			content_type = EXCLUDED.content_type, body = EXCLUDED.body, created_at = now()`,
		doc.AuditID, doc.AgentType, doc.Kind, doc.ContentType, string(doc.Body))
	if err != nil {
		return fmt.Errorf("upsert audit document: %w", err)
	}
	return nil
}

// GetAuditDocument returns the Postgres row with the key, or (nil, nil).
func (r *PostgresRepo) GetAuditDocument(auditID, agentType, kind string) (*model.AuditDocument, error) {
	row := r.db.QueryRow(`SELECT audit_id, agent_type, kind, content_type, body, created_at
		FROM audit_documents WHERE audit_id = $1 AND agent_type = $2 AND kind = $3`, auditID, agentType, kind)
	return scanAuditDocument(row, postgresDocTime)
}
