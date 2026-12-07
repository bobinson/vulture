package migrations

// Feature 0110 §5.12: the runner picks up 032 — checked without Postgres, so
// the migration's presence and spelling are tested on every `go test` run, not
// only where POSTGRES_TEST_DSN is set. The SQL's behaviour is pinned by the
// integration tests in migration_032_test.go.

import (
	"regexp"
	"strings"
	"testing"
)

func TestMigration032IsEmbeddedAndLatest(t *testing.T) {
	migs, err := discover(sqlFS)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	var found *Migration
	for i := range migs {
		if migs[i].Version == 32 {
			found = &migs[i]
		}
	}
	if found == nil {
		t.Fatal("no embedded migration 032: the runner would never create audit_documents")
	}
	if found.Name != "audit_documents" {
		t.Errorf("032 name = %q, want audit_documents (032_audit_documents.sql)", found.Name)
	}
	if last := migs[len(migs)-1].Version; last < 32 {
		t.Errorf("latest embedded migration is %d; 032 must sort after 031", last)
	}
}

// The authoring guide's idempotency rule, as text: every CREATE TABLE and ADD
// COLUMN in 032 is guarded, and audit_id is typed UUID like audits.id.
func TestMigration032TextIsGuardedAndTyped(t *testing.T) {
	body, err := sqlFS.ReadFile("032_audit_documents.sql")
	if err != nil {
		t.Fatalf("read 032: %v", err)
	}
	sql := strings.ToUpper(stripSQLComments032(string(body)))
	if strings.Count(sql, "CREATE TABLE") != strings.Count(sql, "CREATE TABLE IF NOT EXISTS") {
		t.Error("an unguarded CREATE TABLE in 032; use IF NOT EXISTS")
	}
	if strings.Count(sql, "ADD COLUMN") != strings.Count(sql, "ADD COLUMN IF NOT EXISTS") {
		t.Error("an unguarded ADD COLUMN in 032; use IF NOT EXISTS")
	}
	if !regexp.MustCompile(`AUDIT_ID\s+UUID\s+NOT\s+NULL\s+REFERENCES\s+AUDITS\s*\(\s*ID\s*\)\s+ON\s+DELETE\s+CASCADE`).MatchString(sql) {
		t.Error("032 must declare audit_id UUID NOT NULL REFERENCES audits(id) ON DELETE CASCADE")
	}
	if !regexp.MustCompile(`PRIMARY\s+KEY\s*\(\s*AUDIT_ID\s*,\s*AGENT_TYPE\s*,\s*KIND\s*\)`).MatchString(sql) {
		t.Error("032 must key audit_documents on (audit_id, agent_type, kind) (D17)")
	}
	if !regexp.MustCompile(`ALTER\s+TABLE\s+AUDITS\s+ADD\s+COLUMN\s+IF\s+NOT\s+EXISTS\s+PQC_READINESS\s+TEXT`).MatchString(sql) {
		t.Error("032 must add audits.pqc_readiness TEXT")
	}
}

func stripSQLComments032(s string) string {
	var b strings.Builder
	for _, line := range strings.Split(s, "\n") {
		if i := strings.Index(line, "--"); i >= 0 {
			line = line[:i]
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}
