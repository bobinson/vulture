package repository

// Feature 0110 §5.12 / §10.6: the SQLite half of migration 032 lives in the
// inline migrate (migrateAddColumns). It is tested on a fresh database and on a
// database written before 032, and the shared storage cases run against it.

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/vulture/backend/internal/model"
)

// The SQLite repo, the Postgres repo and the mock are the three implementations
// of the new interface (design §5.12).
var (
	_ AuditDocumentRepository = (*SQLiteRepo)(nil)
	_ AuditDocumentRepository = (*PostgresRepo)(nil)
	_ AuditDocumentRepository = (*MockAuditRepository)(nil)
)

func TestSQLiteAuditDocuments_StorageCases_0110(t *testing.T) {
	runAuditDocumentCases0110(t, func(t *testing.T) docStore0110 { return newTestRepo(t) })
}

// sqliteColumns0110 returns the column name -> declared type of a table.
func sqliteColumns0110(t *testing.T, db *sql.DB, table string) map[string]string {
	t.Helper()
	rows, err := db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		t.Fatalf("table_info(%s): %v", table, err)
	}
	defer rows.Close()
	cols := map[string]string{}
	for rows.Next() {
		var cid, notNull, pk int
		var name, ctype string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notNull, &dflt, &pk); err != nil {
			t.Fatalf("scan column: %v", err)
		}
		cols[name] = ctype
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate columns: %v", err)
	}
	return cols
}

// sqlitePrimaryKey0110 returns the table's primary-key columns in key order.
func sqlitePrimaryKey0110(t *testing.T, db *sql.DB, table string) []string {
	t.Helper()
	rows, err := db.Query(`SELECT name, pk FROM pragma_table_info(?) WHERE pk > 0 ORDER BY pk`, table)
	if err != nil {
		t.Fatalf("pk of %s: %v", table, err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		var pk int
		if err := rows.Scan(&name, &pk); err != nil {
			t.Fatalf("scan pk: %v", err)
		}
		out = append(out, name)
	}
	return out
}

func assertSQLiteSchema0110(t *testing.T, db *sql.DB) {
	t.Helper()
	cols := sqliteColumns0110(t, db, "audit_documents")
	for _, c := range []string{"audit_id", "agent_type", "kind", "content_type", "body", "created_at"} {
		if _, ok := cols[c]; !ok {
			t.Errorf("audit_documents has no column %s (have %v)", c, cols)
		}
	}
	if cols["audit_id"] != "TEXT" {
		t.Errorf("audit_documents.audit_id type = %q, want TEXT (audits.id is TEXT on SQLite)", cols["audit_id"])
	}
	pk := sqlitePrimaryKey0110(t, db, "audit_documents")
	if len(pk) != 3 || pk[0] != "audit_id" || pk[1] != "agent_type" || pk[2] != "kind" {
		t.Errorf("audit_documents primary key = %v, want [audit_id agent_type kind] (D17)", pk)
	}
	if _, ok := sqliteColumns0110(t, db, "audits")["pqc_readiness"]; !ok {
		t.Error("audits has no pqc_readiness column")
	}
}

func TestSQLiteFreshDatabaseHasAuditDocuments_0110(t *testing.T) {
	repo := newTestRepo(t)
	assertSQLiteSchema0110(t, repo.DB())
}

// A database written before 032: the table and the column are taken away from
// a migrated file, an audit is left in it, and the next open must bring both
// back without disturbing the existing row.
func TestSQLitePre032DatabaseGainsAuditDocuments_0110(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pre032.db")
	repo, err := NewSQLiteRepo(path)
	if err != nil {
		t.Fatalf("first open: %v", err)
	}
	auditID := newAudit0110(t, repo, "cwe")
	db := repo.DB()
	if _, err := db.Exec(`DROP TABLE IF EXISTS audit_documents`); err != nil {
		t.Fatalf("drop audit_documents: %v", err)
	}
	// Errors when the column was never added: either way the file is pre-032.
	_, _ = db.Exec(`ALTER TABLE audits DROP COLUMN pqc_readiness`)
	if _, ok := sqliteColumns0110(t, db, "audits")["pqc_readiness"]; ok {
		t.Fatal("setup: could not take pqc_readiness away")
	}
	_ = repo.Close()

	reopened, err := NewSQLiteRepo(path)
	if err != nil {
		t.Fatalf("open a pre-032 database: %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	assertSQLiteSchema0110(t, reopened.DB())

	old, err := reopened.GetAudit(auditID)
	if err != nil || old == nil {
		t.Fatalf("pre-032 audit unreadable after migrate: %v", err)
	}
	if len(old.PQCReadiness) != 0 {
		t.Errorf("pre-032 audit reads pqc_readiness %q, want empty", old.PQCReadiness)
	}
	body := docBody0110("after-upgrade")
	if err := reopened.UpsertAuditDocument(cbomDoc0110(auditID, body)); err != nil {
		t.Fatalf("upsert after upgrade: %v", err)
	}
	if got := mustGetDoc0110(t, reopened, auditID, cbomAgent0110, cbomKind0110); got == nil || !bytes.Equal(got.Body, body) {
		t.Fatalf("document after upgrade = %q, want %q", bodyOf0110(got), body)
	}
}

// The inline migrate runs on every open: a second open of a migrated file must
// neither fail nor lose stored documents.
func TestSQLiteMigrateTwiceKeepsDocuments_0110(t *testing.T) {
	path := filepath.Join(t.TempDir(), "twice.db")
	repo, err := NewSQLiteRepo(path)
	if err != nil {
		t.Fatalf("first open: %v", err)
	}
	auditID := newAudit0110(t, repo)
	body := docBody0110("kept-across-opens")
	if err := repo.UpsertAuditDocument(cbomDoc0110(auditID, body)); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	a, _ := repo.GetAudit(auditID)
	a.PQCReadiness = json.RawMessage(readiness0110)
	now := time.Now().UTC()
	a.CompletedAt, a.Status = &now, model.AuditStatusCompleted
	if err := repo.UpdateAudit(a); err != nil {
		t.Fatalf("update: %v", err)
	}
	_ = repo.Close()

	again, err := NewSQLiteRepo(path)
	if err != nil {
		t.Fatalf("second open: %v", err)
	}
	t.Cleanup(func() { _ = again.Close() })
	if got := mustGetDoc0110(t, again, auditID, cbomAgent0110, cbomKind0110); got == nil || !bytes.Equal(got.Body, body) {
		t.Fatalf("document lost by re-migrate: %q", bodyOf0110(got))
	}
	got, _ := again.GetAudit(auditID)
	if got == nil || !jsonSame0110(t, got.PQCReadiness, []byte(readiness0110)) {
		t.Fatalf("pqc_readiness lost by re-migrate")
	}
}

// --- the mock (mock_repo.go) ---

// [V] Mock fields follow the file's Fn pattern: UpsertAuditDocumentFn and
// GetAuditDocumentFn; with neither set, Upsert returns nil and Get (nil, nil).
func TestMockAuditRepositoryDocuments_0110(t *testing.T) {
	var zero MockAuditRepository
	if err := zero.UpsertAuditDocument(cbomDoc0110("a", []byte(`{}`))); err != nil {
		t.Errorf("default UpsertAuditDocument = %v, want nil", err)
	}
	if d, err := zero.GetAuditDocument("a", "cbom", "cbom"); d != nil || err != nil {
		t.Errorf("default GetAuditDocument = (%v, %v), want (nil, nil)", d, err)
	}

	stored := map[[3]string]*model.AuditDocument{}
	m := &MockAuditRepository{
		UpsertAuditDocumentFn: func(d *model.AuditDocument) error {
			stored[[3]string{d.AuditID, d.AgentType, d.Kind}] = d
			return nil
		},
		GetAuditDocumentFn: func(auditID, agentType, kind string) (*model.AuditDocument, error) {
			return stored[[3]string{auditID, agentType, kind}], nil
		},
	}
	doc := cbomDoc0110("audit-m", docBody0110("mock"))
	if err := m.UpsertAuditDocument(doc); err != nil {
		t.Fatalf("UpsertAuditDocument: %v", err)
	}
	got, err := m.GetAuditDocument("audit-m", "cbom", "cbom")
	if err != nil || got != doc {
		t.Fatalf("GetAuditDocument = (%v, %v), want the stored row", got, err)
	}
	if got, _ := m.GetAuditDocument("audit-m", "cbom", "other"); got != nil {
		t.Errorf("mock forwarded the wrong key: kind other returned %v", got)
	}
}
