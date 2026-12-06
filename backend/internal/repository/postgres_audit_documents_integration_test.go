//go:build integration

// Feature 0110 §5.12 / §10.6 (D17, D22): the audit_documents storage cases on
// Postgres, the same table the SQLite test runs, plus what only Postgres
// enforces: the foreign key to audits(id) and ON DELETE CASCADE.
//
// Gated by the `integration` tag; requires POSTGRES_TEST_DSN. Each test gets
// its own schema (newPGProvenanceRepo), migrated by NewPostgresRepo.
package repository

import (
	"testing"

	"github.com/google/uuid"
)

func TestPostgresAuditDocuments_StorageCases_0110(t *testing.T) {
	runAuditDocumentCases0110(t, func(t *testing.T) docStore0110 { return newPGProvenanceRepo(t) })
}

// A document for an audit that does not exist is refused: audit_id is a real
// foreign key on Postgres (SQLite does not enforce it).
func TestPostgresAuditDocuments_ForeignKey_0110(t *testing.T) {
	repo := newPGProvenanceRepo(t)
	if err := repo.UpsertAuditDocument(cbomDoc0110(uuid.NewString(), docBody0110("orphan"))); err == nil {
		t.Fatal("a document for an unknown audit was stored; audit_id must reference audits(id)")
	}
}

// Deleting an audit deletes its documents (ON DELETE CASCADE).
func TestPostgresAuditDocuments_CascadeOnAuditDelete_0110(t *testing.T) {
	repo := newPGProvenanceRepo(t)
	auditID := newAudit0110(t, repo)
	if err := repo.UpsertAuditDocument(cbomDoc0110(auditID, docBody0110("cascade"))); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if _, err := repo.DB().Exec(`DELETE FROM audits WHERE id = $1`, auditID); err != nil {
		t.Fatalf("delete audit: %v", err)
	}
	var n int
	if err := repo.DB().QueryRow(`SELECT count(*) FROM audit_documents WHERE audit_id = $1`, auditID).Scan(&n); err != nil {
		t.Fatalf("count documents: %v", err)
	}
	if n != 0 {
		t.Fatalf("%d document rows outlived their audit; want ON DELETE CASCADE", n)
	}
}

// An upsert replaces the row in place: one row per key, never two.
func TestPostgresAuditDocuments_OneRowPerKey_0110(t *testing.T) {
	repo := newPGProvenanceRepo(t)
	auditID := newAudit0110(t, repo)
	for _, m := range []string{"one", "two", "three"} {
		if err := repo.UpsertAuditDocument(cbomDoc0110(auditID, docBody0110(m))); err != nil {
			t.Fatalf("upsert %s: %v", m, err)
		}
	}
	var n int
	if err := repo.DB().QueryRow(`SELECT count(*) FROM audit_documents WHERE audit_id = $1`, auditID).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 1 {
		t.Fatalf("%d rows for one (audit, agent, kind) key, want 1", n)
	}
}
