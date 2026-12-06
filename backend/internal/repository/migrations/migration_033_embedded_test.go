package migrations

// Feature 0110 D37: migration 033 widens lineage_events_event_type_check to
// admit `severity_changed`. Checked here without Postgres, so the file's
// presence and its value list are tested on every `go test` run; the SQL's
// behaviour on a real database is pinned by migration_033_test.go
// (integration). SQLite needs nothing: its schema never constrained
// event_type.

import (
	"regexp"
	"strings"
	"testing"
)

// migration033 returns the embedded 033 migration, failing (not skipping) when
// it is absent, so a missing file can never pass by finding nothing.
func migration033(t *testing.T) Migration {
	t.Helper()
	return embeddedMigration(t, 33)
}

func embeddedMigration(t *testing.T, version int) Migration {
	t.Helper()
	migs, err := discover(sqlFS)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	for _, m := range migs {
		if m.Version == version {
			return m
		}
	}
	t.Fatalf("no embedded migration version %03d", version)
	return Migration{}
}

// eventTypesOfCheck returns the quoted values of the event_type CHECK in a
// migration's SQL (comments stripped).
func eventTypesOfCheck(t *testing.T, m Migration) map[string]bool {
	t.Helper()
	sql := stripSQLComments033(m.SQL)
	clause := regexp.MustCompile(`(?is)CHECK\s*\(\s*event_type\s+IN\s*\(([^)]*)\)`).FindStringSubmatch(sql)
	if clause == nil {
		t.Fatalf("%03d_%s has no CHECK (event_type IN (...))", m.Version, m.Name)
	}
	out := map[string]bool{}
	for _, v := range regexp.MustCompile(`'([^']*)'`).FindAllStringSubmatch(clause[1], -1) {
		out[v[1]] = true
	}
	return out
}

func TestMigration033IsEmbedded(t *testing.T) {
	m := migration033(t)
	if m.Name != "lineage_severity_changed_event" {
		t.Errorf("033 name = %q, want lineage_severity_changed_event (033_lineage_severity_changed_event.sql)", m.Name)
	}
}

// 033 admits severity_changed and keeps every value 029 admitted.
func TestMigration033KeepsEveryEarlierEventType(t *testing.T) {
	now := eventTypesOfCheck(t, migration033(t))
	if !now["severity_changed"] {
		t.Error("033's CHECK does not admit severity_changed")
	}
	for v := range eventTypesOfCheck(t, embeddedMigration(t, 29)) {
		if !now[v] {
			t.Errorf("033's CHECK drops %q, which 029 admitted: every write of that event would be rejected", v)
		}
	}
}

// The authoring guide's idempotency rule, as text: the constraint is dropped
// IF EXISTS and re-added only when absent, the probe scoped to lineage_events
// like 027 and 029.
func TestMigration033TextIsGuarded(t *testing.T) {
	sql := strings.ToUpper(stripSQLComments033(migration033(t).SQL))
	if !regexp.MustCompile(`DROP\s+CONSTRAINT\s+IF\s+EXISTS\s+LINEAGE_EVENTS_EVENT_TYPE_CHECK`).MatchString(sql) {
		t.Error("033 must DROP CONSTRAINT IF EXISTS lineage_events_event_type_check")
	}
	if !regexp.MustCompile(`IF\s+NOT\s+EXISTS\s*\(`).MatchString(sql) {
		t.Error("033 must add the constraint only IF NOT EXISTS")
	}
	if !regexp.MustCompile(`CONRELID\s*=\s*'LINEAGE_EVENTS'::REGCLASS`).MatchString(sql) {
		t.Error("033's pg_constraint probe must be scoped with conrelid = 'lineage_events'::regclass")
	}
}

func stripSQLComments033(s string) string {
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
