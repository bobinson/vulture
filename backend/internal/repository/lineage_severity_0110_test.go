package repository

// Feature 0110 D37: a lineage row's severity is written once per scan through
// UpdateSeverity(id, severity), on every implementation (SQLite, Postgres,
// mock). The upsert's update branches keep their pre-D37 behaviour and never
// write severity, so a scan cannot move it once per finding.
//
// The method is reached through a local interface, so this file compiles (and
// fails with a named reason) before the method exists. Each check below runs
// against one store described by a sevCase; the SQLite cases are here, the
// Postgres ones in postgres_lineage_severity_0110_integration_test.go.

import (
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/vulture/backend/internal/model"
)

// severityWriter is the D37 method.
type severityWriter interface {
	UpdateSeverity(id, severity string) error
}

func asSeverityWriter(t *testing.T, repo any) severityWriter {
	t.Helper()
	w, ok := repo.(severityWriter)
	if !ok {
		t.Fatalf("%T has no UpdateSeverity(id, severity string) error method (D37)", repo)
	}
	return w
}

// sevBackdated is an updated_at older than any write the test makes. SQLite
// keeps updated_at to the second on this path, so "moved" is checked against
// a value set in the past rather than against a second "now".
var sevBackdated = time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)

// sevRepo is the slice of a lineage store the checks use.
type sevRepo interface {
	UpsertLineage(l *model.FindingLineage) error
	GetLineage(id string) (*model.FindingLineage, error)
	AddEvent(e *model.LineageEvent) error
	GetEvents(lineageID string) ([]model.LineageEvent, error)
}

// sevCase is one store under test.
type sevCase struct {
	repo sevRepo
	db   *sql.DB
	// sql rewrites a `?`-placeholder statement into the store's dialect.
	sql func(string) string
	// audit maps a logical audit name onto an id the store accepts.
	audit func(name string) string
	// backdatedAt is sevBackdated as the store's updated_at column takes it.
	backdatedAt any
	// unknownID is a well-formed lineage id that names no row.
	unknownID string
}

// row is a triaged row: every column UpdateSeverity must leave alone carries
// a value.
func (c sevCase) row(fingerprint, sourcePath, audit string) *model.FindingLineage {
	now := time.Now().UTC()
	return &model.FindingLineage{
		Fingerprint: fingerprint, SourcePath: sourcePath, AgentType: "cbom",
		CurrentStatus: model.LineageStatusAcceptedRisk, Notes: "accepted at medium", TicketURL: "https://t/1",
		FirstAuditID: c.audit("first"), FirstFoundAt: now, LatestAuditID: c.audit(audit), LatestFoundAt: &now,
		Severity: "medium", Category: "CWE-326", Title: "RSA-2048 key", FilePath: "app/keys.go",
		FingerprintV2: "fpv2-" + fingerprint, TargetKey: "git:github.com/acme/proj", SeenCount: 3,
		Provenance: "skill",
	}
}

func (c sevCase) seed(t *testing.T, fingerprint string) *model.FindingLineage {
	t.Helper()
	l := c.row(fingerprint, "/home/x/proj", "seen")
	if err := c.repo.UpsertLineage(l); err != nil {
		t.Fatalf("seed %s: %v", fingerprint, err)
	}
	return l
}

func (c sevCase) reload(t *testing.T, id string) *model.FindingLineage {
	t.Helper()
	l, err := c.repo.GetLineage(id)
	if err != nil || l == nil {
		t.Fatalf("read row %s: %v (row %v)", id, err, l)
	}
	return l
}

// sevKept is every column UpdateSeverity must not change.
type sevKept struct {
	Status                                   model.LineageStatus
	Notes, Ticket, Title, Category, FilePath string
	Fingerprint, V2, LatestAudit             string
	Seen, Ref                                int
}

func keptOf(l *model.FindingLineage) sevKept {
	return sevKept{l.CurrentStatus, l.Notes, l.TicketURL, l.Title, l.Category, l.FilePath,
		l.Fingerprint, l.FingerprintV2, l.LatestAuditID, l.SeenCount, l.RefNumber}
}

// checkUpdateSeverityWritesOnlySeverity: the severity is the new one,
// updated_at moved past the backdated value, and no other column changed.
func checkUpdateSeverityWritesOnlySeverity(t *testing.T, c sevCase) {
	row := c.seed(t, "fp-sev")
	if _, err := c.db.Exec(c.sql(`UPDATE finding_lineage SET updated_at = ? WHERE id = ?`), c.backdatedAt, row.ID); err != nil {
		t.Fatalf("backdate updated_at: %v", err)
	}
	was := c.reload(t, row.ID)

	if err := asSeverityWriter(t, c.repo).UpdateSeverity(row.ID, "high"); err != nil {
		t.Fatalf("UpdateSeverity: %v", err)
	}
	now := c.reload(t, row.ID)
	if now.Severity != "high" {
		t.Errorf("severity = %q, want high", now.Severity)
	}
	if !now.UpdatedAt.After(sevBackdated) {
		t.Errorf("updated_at = %s, want it moved past %s", now.UpdatedAt, sevBackdated)
	}
	if before, after := keptOf(was), keptOf(now); before != after {
		t.Errorf("UpdateSeverity changed more than the severity:\n was %+v\n now %+v", before, after)
	}
}

// checkUpdateSeverityUnknownID: no error, no row created, nothing changed.
func checkUpdateSeverityUnknownID(t *testing.T, c sevCase) {
	row := c.seed(t, "fp-sev")
	if err := asSeverityWriter(t, c.repo).UpdateSeverity(c.unknownID, "critical"); err != nil {
		t.Fatalf("UpdateSeverity on an unknown id must not fail, got %v", err)
	}
	var n int
	if err := c.db.QueryRow(`SELECT COUNT(*) FROM finding_lineage`).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 1 {
		t.Errorf("UpdateSeverity on an unknown id must not create a row: %d rows", n)
	}
	if got := c.reload(t, row.ID); got.Severity != "medium" {
		t.Errorf("the existing row's severity = %q, want medium (untouched)", got.Severity)
	}
}

// checkUpdateBranchesKeepSeverity: both update branches of the upsert — the
// ordinary (fingerprint, source_path, agent_type) hit and the target-identity
// conflict recovery — keep the stored severity and still run.
func checkUpdateBranchesKeepSeverity(t *testing.T, c sevCase) {
	original := c.seed(t, "fp-native")
	same := c.row("fp-native", "/home/x/proj", "a2")
	same.Severity = "low"
	conflict := c.row("fp-docker", "/mnt/source/proj", "a3")
	conflict.FingerprintV2, conflict.Severity = original.FingerprintV2, "critical"
	for _, l := range []*model.FindingLineage{same, conflict} {
		if err := c.repo.UpsertLineage(l); err != nil || l.ID != original.ID {
			t.Fatalf("upsert %s/%s: err %v, landed on %q, want row %s", l.Fingerprint, l.SourcePath, err, l.ID, original.ID)
		}
	}
	got := c.reload(t, original.ID)
	if got.Severity != "medium" {
		t.Errorf("severity = %q after two upserts, want the stored medium: only UpdateSeverity writes it", got.Severity)
	}
	if got.LatestAuditID != c.audit("a3") {
		t.Errorf("latest_audit_id = %q, want audit a3: the update branch must still run", got.LatestAuditID)
	}
}

// checkSeverityChangedStored: the event the service writes round-trips with
// its token.
func checkSeverityChangedStored(t *testing.T, c sevCase) {
	row := c.seed(t, "fp-ev")
	if err := c.repo.AddEvent(&model.LineageEvent{LineageID: row.ID, EventType: "severity_changed",
		AuditID: c.audit("seen"), Notes: "medium->high"}); err != nil {
		t.Fatalf("AddEvent severity_changed: %v", err)
	}
	events, err := c.repo.GetEvents(row.ID)
	if err != nil {
		t.Fatalf("GetEvents: %v", err)
	}
	if len(events) != 1 || events[0].EventType != "severity_changed" || events[0].Notes != "medium->high" {
		t.Fatalf("events = %+v, want one severity_changed medium->high", events)
	}
}

func sqliteSevCase(t *testing.T) sevCase {
	t.Helper()
	base, err := NewSQLiteRepo(filepath.Join(t.TempDir(), "severity.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = base.Close() })
	ensureTargetIdentityIndexes(base.DB())
	return sevCase{
		repo:        NewSQLiteLineageRepo(base.DB()),
		db:          base.DB(),
		sql:         func(q string) string { return q },
		audit:       func(name string) string { return "aud-" + name },
		backdatedAt: sevBackdated.Format(time.RFC3339),
		unknownID:   "no-such-lineage",
	}
}

func TestLineageRepository0110_DeclaresUpdateSeverity(t *testing.T) {
	m, ok := reflect.TypeOf((*LineageRepository)(nil)).Elem().MethodByName("UpdateSeverity")
	if !ok {
		t.Fatal("LineageRepository has no UpdateSeverity method (D37)")
	}
	if want := reflect.TypeOf((func(string, string) error)(nil)); m.Type != want {
		t.Fatalf("LineageRepository.UpdateSeverity is %v, want %v", m.Type, want)
	}
}

// The mock follows the per-method Fn pattern: a nil Fn is a no-op that
// returns nil, a set Fn receives the call.
func TestMockLineageRepository0110_UpdateSeverity(t *testing.T) {
	m := &MockLineageRepository{}
	w := asSeverityWriter(t, m)
	if err := w.UpdateSeverity("l-1", "high"); err != nil {
		t.Fatalf("default UpdateSeverity must return nil, got %v", err)
	}
	field := reflect.ValueOf(m).Elem().FieldByName("UpdateSeverityFn")
	if !field.IsValid() {
		t.Fatal("MockLineageRepository has no UpdateSeverityFn field")
	}
	var got [2]string
	sentinel := errors.New("sentinel")
	fn := func(id, severity string) error { got = [2]string{id, severity}; return sentinel }
	if field.Type() != reflect.TypeOf(fn) {
		t.Fatalf("UpdateSeverityFn is %v, want %T", field.Type(), fn)
	}
	field.Set(reflect.ValueOf(fn))
	if err := w.UpdateSeverity("l-2", "critical"); !errors.Is(err, sentinel) || got != [2]string{"l-2", "critical"} {
		t.Fatalf("UpdateSeverity must hand (l-2, critical) to the Fn and return its error: got %v, %v", got, err)
	}
}

func TestSQLiteUpdateSeverity0110_WritesSeverityAndNothingElse(t *testing.T) {
	checkUpdateSeverityWritesOnlySeverity(t, sqliteSevCase(t))
}

func TestSQLiteUpdateSeverity0110_UnknownIDIsANoOp(t *testing.T) {
	checkUpdateSeverityUnknownID(t, sqliteSevCase(t))
}

// GUARD (passes before D37).
func TestSQLiteUpsert0110_UpdateBranchesKeepSeverity(t *testing.T) {
	checkUpdateBranchesKeepSeverity(t, sqliteSevCase(t))
}

// GUARD (passes before D37): SQLite never constrained event_type.
func TestSQLiteAddEvent0110_SeverityChangedRoundTrips(t *testing.T) {
	checkSeverityChangedStored(t, sqliteSevCase(t))
}
