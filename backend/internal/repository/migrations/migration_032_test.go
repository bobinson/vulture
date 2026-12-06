//go:build integration

// Feature 0110 §5.12 / §10.6 — integration coverage for migration 032, the
// audit_documents table (D17) and the audits.pqc_readiness column.
//
// docs/guides/migration_authoring.md: every statement idempotent, and the FK
// column type equal to the referenced PK type (audits.id is UUID). Postgres
// rejects a mismatched FK where SQLite does not, so only a real Postgres can
// check it. Every catalog query is scoped to current_schema(): each test runs
// in its own schema.
package migrations

import (
	"context"
	"database/sql"
	"strings"
	"testing"
)

const migration032File = "032_audit_documents.sql"

// migration032 returns the embedded 032 migration, failing (not skipping) when
// it is absent, so a missing file can never pass by finding nothing.
func migration032(t *testing.T) Migration {
	t.Helper()
	migs, err := discover(sqlFS)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	for _, m := range migs {
		if m.Version == 32 {
			return m
		}
	}
	t.Fatalf("no embedded migration version 32 (%s)", migration032File)
	return Migration{}
}

// columnType032 returns information_schema's data_type and is_nullable of a
// column in the test schema; ok is false when the column does not exist.
func columnType032(t *testing.T, db *sql.DB, table, column string) (dataType, nullable string, ok bool) {
	t.Helper()
	err := db.QueryRow(`
		SELECT data_type, is_nullable FROM information_schema.columns
		 WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2`,
		table, column).Scan(&dataType, &nullable)
	if err == sql.ErrNoRows {
		return "", "", false
	}
	if err != nil {
		t.Fatalf("column %s.%s: %v", table, column, err)
	}
	return dataType, nullable, true
}

// TestMigration032Shape pins the table the design gives (§5.12): every column,
// its type and nullability, the (audit_id, agent_type, kind) primary key, and
// the pqc_readiness column on audits, typed TEXT like owasp_coverage.
func TestMigration032Shape(t *testing.T) {
	db := openPGForTest(t)
	migration032(t)
	if err := Apply(context.Background(), db, Postgres); err != nil {
		t.Fatalf("apply: %v", err)
	}
	auditsID, _, ok := columnType032(t, db, "audits", "id")
	if !ok {
		t.Fatal("audits.id not found")
	}
	for _, c := range []struct{ name, typ string }{
		{"audit_id", auditsID},
		{"agent_type", "text"},
		{"kind", "text"},
		{"content_type", "text"},
		{"body", "text"},
		{"created_at", "timestamp with time zone"},
	} {
		typ, nullable, ok := columnType032(t, db, "audit_documents", c.name)
		if !ok {
			t.Errorf("audit_documents.%s missing", c.name)
			continue
		}
		if typ != c.typ {
			t.Errorf("audit_documents.%s type = %q, want %q", c.name, typ, c.typ)
		}
		if nullable != "NO" {
			t.Errorf("audit_documents.%s is nullable; the design declares NOT NULL", c.name)
		}
	}
	typ, nullable, ok := columnType032(t, db, "audits", "pqc_readiness")
	if !ok {
		t.Fatal("audits.pqc_readiness missing")
	}
	if typ != "text" || nullable != "YES" {
		t.Errorf("audits.pqc_readiness = %s nullable=%s, want text, nullable (like owasp_coverage)", typ, nullable)
	}
	if pk := primaryKey032(t, db); pk != "audit_id,agent_type,kind" {
		t.Errorf("audit_documents primary key = %q, want audit_id,agent_type,kind (D17)", pk)
	}
	var def sql.NullString
	if err := db.QueryRow(`SELECT column_default FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = 'audit_documents' AND column_name = 'created_at'`).Scan(&def); err != nil {
		t.Fatalf("created_at default: %v", err)
	}
	if !strings.Contains(strings.ToLower(def.String), "now()") {
		t.Errorf("created_at default = %q, want now()", def.String)
	}
}

func primaryKey032(t *testing.T, db *sql.DB) string {
	t.Helper()
	var cols string
	if err := db.QueryRow(`
		SELECT string_agg(a.attname, ',' ORDER BY array_position(c.conkey, a.attnum))
		  FROM pg_constraint c
		  JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = ANY (c.conkey)
		 WHERE c.conrelid = to_regclass(current_schema() || '.audit_documents') AND c.contype = 'p'`).Scan(&cols); err != nil {
		t.Fatalf("primary key of audit_documents: %v", err)
	}
	return cols
}

// TestMigration032ForeignKeyMatchesAudits: audit_id references audits(id) with
// ON DELETE CASCADE, and its type is exactly the referenced PK's type (the
// FK type-match rule of the authoring guide).
func TestMigration032ForeignKeyMatchesAudits(t *testing.T) {
	db := openPGForTest(t)
	migration032(t)
	if err := Apply(context.Background(), db, Postgres); err != nil {
		t.Fatalf("apply: %v", err)
	}
	var refTable, deleteRule, fkType, pkType string
	if err := db.QueryRow(`
		SELECT c.confrelid::regclass::text, c.confdeltype::text,
		       format_type(fa.atttypid, fa.atttypmod), format_type(pa.atttypid, pa.atttypmod)
		  FROM pg_constraint c
		  JOIN pg_attribute fa ON fa.attrelid = c.conrelid  AND fa.attnum = c.conkey[1]
		  JOIN pg_attribute pa ON pa.attrelid = c.confrelid AND pa.attnum = c.confkey[1]
		 WHERE c.conrelid = to_regclass(current_schema() || '.audit_documents') AND c.contype = 'f'`).
		Scan(&refTable, &deleteRule, &fkType, &pkType); err != nil {
		t.Fatalf("foreign key of audit_documents: %v", err)
	}
	if !strings.HasSuffix(refTable, "audits") {
		t.Errorf("audit_documents FK references %s, want audits", refTable)
	}
	if deleteRule != "c" {
		t.Errorf("audit_documents FK on delete = %q, want cascade (c)", deleteRule)
	}
	if fkType != pkType || fkType != "uuid" {
		t.Errorf("audit_documents.audit_id is %s, audits.id is %s: the types must match (uuid)", fkType, pkType)
	}
}

// TestMigration032IsIdempotent re-runs the file twice on a migrated schema
// holding a document and a readiness block; nothing fails and nothing is lost.
func TestMigration032IsIdempotent(t *testing.T) {
	db := openPGForTest(t)
	m := migration032(t)
	if err := Apply(context.Background(), db, Postgres); err != nil {
		t.Fatalf("apply: %v", err)
	}
	auditID := seed032Audit(t, db)
	if _, err := db.Exec(`INSERT INTO audit_documents (audit_id, agent_type, kind, content_type, body)
		VALUES ($1, 'cbom', 'cbom', 'application/vnd.cyclonedx+json', '{"bomFormat":"CycloneDX"}')`, auditID); err != nil {
		t.Fatalf("insert document: %v", err)
	}
	if _, err := db.Exec(`UPDATE audits SET pqc_readiness = '{"status":"completed"}' WHERE id = $1`, auditID); err != nil {
		t.Fatalf("set pqc_readiness: %v", err)
	}
	for run := 1; run <= 2; run++ {
		if _, err := db.Exec(m.SQL); err != nil {
			t.Fatalf("re-run 032 (attempt %d): %v", run, err)
		}
	}
	var n int
	var readiness sql.NullString
	if err := db.QueryRow(`SELECT count(*) FROM audit_documents WHERE audit_id = $1`, auditID).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if err := db.QueryRow(`SELECT pqc_readiness FROM audits WHERE id = $1`, auditID).Scan(&readiness); err != nil {
		t.Fatalf("read pqc_readiness: %v", err)
	}
	if n != 1 || readiness.String != `{"status":"completed"}` {
		t.Errorf("re-running 032 changed data: documents=%d readiness=%q", n, readiness.String)
	}
}

// TestMigration032AppliesOver031: a schema migrated through 031 (the release
// before 0110) takes 032 through the runner, with its audits intact.
func TestMigration032AppliesOver031(t *testing.T) {
	db := openPGForTest(t)
	migration032(t)
	applyMigrationsThrough(t, db, 31)
	if _, _, ok := columnType032(t, db, "audits", "pqc_readiness"); ok {
		t.Fatal("setup: pqc_readiness exists before 032")
	}
	auditID := seed032Audit(t, db)
	if err := Apply(context.Background(), db, Postgres); err != nil {
		t.Fatalf("apply 032 over 031: %v", err)
	}
	var applied int
	if err := db.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 32`).Scan(&applied); err != nil {
		t.Fatalf("schema_migrations: %v", err)
	}
	if applied != 1 {
		t.Errorf("schema_migrations has %d rows for 032, want 1", applied)
	}
	var readiness sql.NullString
	if err := db.QueryRow(`SELECT pqc_readiness FROM audits WHERE id = $1`, auditID).Scan(&readiness); err != nil {
		t.Fatalf("pre-032 audit unreadable after 032: %v", err)
	}
	if readiness.Valid {
		t.Errorf("pre-032 audit gained pqc_readiness %q, want NULL", readiness.String)
	}
}

func seed032Audit(t *testing.T, db *sql.DB) string {
	t.Helper()
	var sourceID, auditID string
	if err := db.QueryRow(`INSERT INTO sources (type, path) VALUES ('local', '/tmp/p032') RETURNING id`).
		Scan(&sourceID); err != nil {
		t.Fatalf("seed source: %v", err)
	}
	if err := db.QueryRow(`INSERT INTO audits (source_id, types, status) VALUES ($1, ARRAY['cbom'], 'completed')
		RETURNING id`, sourceID).Scan(&auditID); err != nil {
		t.Fatalf("seed audit: %v", err)
	}
	return auditID
}
