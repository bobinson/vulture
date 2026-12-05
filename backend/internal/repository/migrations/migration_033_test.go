//go:build integration

// Feature 0110 D37 — integration coverage for migration 033: the
// `severity_changed` lineage event is admitted by the event_type CHECK, every
// earlier value still is, an unknown one is still rejected, and re-running the
// file leaves exactly one CHECK.
package migrations

import (
	"context"
	"database/sql"
	"testing"
)

// earlierEventTypes is every value the CHECK admitted before 033 (004, 027,
// 029).
var earlierEventTypes = []string{
	"detected", "status_change", "fixed", "regression", "note_added",
	"confirmed_by_evidence", "evidence_gone", "unconfirmable", "skipped_degraded",
	"out_of_scope", "absent_in_result", "scope_unknown", "memory_synced", "merged",
	"reported",
}

func insertEvent033(db *sql.DB, lineageID, eventType string) error {
	_, err := db.Exec(`INSERT INTO lineage_events (lineage_id, event_type) VALUES ($1, $2)`, lineageID, eventType)
	return err
}

func TestMigration033AdmitsSeverityChangedEvent(t *testing.T) {
	migration033(t)
	db := openPGForTest(t)
	if err := Apply(context.Background(), db, Postgres); err != nil {
		t.Fatalf("apply: %v", err)
	}
	lineageID := seed027Fixture(t, db)

	if err := insertEvent033(db, lineageID, "severity_changed"); err != nil {
		t.Fatalf("event_type 'severity_changed' rejected after 033: %v", err)
	}
	for _, eventType := range earlierEventTypes {
		if err := insertEvent033(db, lineageID, eventType); err != nil {
			t.Errorf("event_type %q rejected after 033: %v", eventType, err)
		}
	}
	if err := insertEvent033(db, lineageID, "banana"); err == nil {
		t.Fatal("lineage_events CHECK is gone: an arbitrary event_type was accepted")
	}
}

func TestMigration033IsIdempotent(t *testing.T) {
	m := migration033(t)
	db := openPGForTest(t)
	if err := Apply(context.Background(), db, Postgres); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if _, err := db.Exec(m.SQL); err != nil {
		t.Fatalf("re-run 033: %v", err)
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM pg_constraint
		WHERE conname = 'lineage_events_event_type_check' AND conrelid = 'lineage_events'::regclass`).Scan(&n); err != nil {
		t.Fatalf("count constraint: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected exactly one event_type CHECK after re-run, got %d", n)
	}
	lineageID := seed027Fixture(t, db)
	if err := insertEvent033(db, lineageID, "severity_changed"); err != nil {
		t.Fatalf("'severity_changed' rejected after re-run: %v", err)
	}
	if err := insertEvent033(db, lineageID, "banana"); err == nil {
		t.Fatal("lineage_events CHECK is gone after re-run: an arbitrary event_type was accepted")
	}
}
