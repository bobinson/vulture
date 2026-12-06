package service

// Feature 0110 D37: the cases the frozen lineage_severity_0110_test.go leaves
// open — the rules for a deterministic finding with no usable severity and
// for a row with no stored severity — and the error paths of the severity
// step and the create branch it reads the row id from.

import (
	"errors"
	"strconv"
	"testing"

	"github.com/vulture/backend/internal/model"
	"github.com/vulture/backend/internal/repository"
)

// sevMock is a minimal lineage store: one stored row ("row-1", fingerprint
// "fp-key") and a record of every severity write and event.
type sevMock struct {
	*repository.MockLineageRepository
	row     *model.FindingLineage
	writes  map[string]string
	events  []model.LineageEvent
	nextID  int
	failRow error
}

func newSevMock(stored *model.FindingLineage) *sevMock {
	m := &sevMock{row: stored, writes: map[string]string{}}
	lookup := func([]string, string) (map[string]*model.FindingLineage, error) {
		if m.row == nil {
			return nil, nil
		}
		cp := *m.row
		return map[string]*model.FindingLineage{"fp-key|cbom": &cp, "fpv2-key|cbom": &cp}, nil
	}
	m.MockLineageRepository = &repository.MockLineageRepository{
		GetLineageByFingerprintsFn:          lookup,
		GetLineageByFingerprintsForTargetFn: lookup,
		UpsertLineageFn:                     m.upsert,
		UpdateSeverityFn: func(id, severity string) error {
			m.writes[id] = severity
			return nil
		},
		AddEventFn: func(e *model.LineageEvent) error {
			m.events = append(m.events, *e)
			return nil
		},
	}
	return m
}

func (m *sevMock) upsert(l *model.FindingLineage) error {
	if m.failRow != nil {
		return m.failRow
	}
	if l.ID == "" {
		m.nextID++
		l.ID = "new-" + strconv.Itoa(m.nextID)
	}
	return nil
}

func (m *sevMock) severityEvents() []model.LineageEvent {
	var out []model.LineageEvent
	for _, e := range m.events {
		if e.EventType == model.LineageEventSeverityChanged {
			out = append(out, e)
		}
	}
	return out
}

func (m *sevMock) run(t *testing.T, fs ...model.Finding) {
	t.Helper()
	res := &model.ScanResult{ResultSchema: model.ScanResultSchemaEvidence, Findings: fs}
	if err := NewLineageService(m).RecordScanOutcome(&model.Audit{ID: "audit-1"}, sevSource(), "cbom", res); err != nil {
		t.Fatalf("RecordScanOutcome: %v", err)
	}
}

func storedRow(severity string) *model.FindingLineage {
	r := sevRow("row-1", severity, model.LineageStatusOpen)
	return &r
}

// [V] A deterministic finding on the row decides it even when it carries no
// usable severity: the LLM findings beside it are ignored, so nothing is
// written. An unknown severity counts as none.
func TestLineageSeverity_DeterministicWithoutSeverityBlocksLLM(t *testing.T) {
	for _, sev := range []string{"", "bogus"} {
		m := newSevMock(storedRow("medium"))
		m.run(t, sevFinding(sev, 9), sevLLM("critical", 20, sevProvLLM))
		if len(m.writes) != 0 || len(m.severityEvents()) != 0 {
			t.Errorf("det %q + llm critical: writes %v events %+v, want none", sev, m.writes, m.severityEvents())
		}
	}
}

// [V] An unknown severity on its own never overwrites, in either tier.
func TestLineageSeverity_UnknownSeverityNeverOverwrites(t *testing.T) {
	for _, f := range []model.Finding{sevFinding("bogus", 9), sevLLM("bogus", 9, sevProvLLM)} {
		m := newSevMock(storedRow("medium"))
		m.run(t, f)
		if len(m.writes) != 0 {
			t.Errorf("%s bogus: writes %v, want none", f.Provenance, m.writes)
		}
	}
}

// [V] A stored row with no severity is filled in, not changed: written, with
// no event (its token would have no old side).
func TestLineageSeverity_EmptyStoredSeverityIsFilledSilently(t *testing.T) {
	m := newSevMock(storedRow(""))
	m.run(t, sevFinding("high", 9))
	if m.writes["row-1"] != "high" {
		t.Errorf("writes %v, want row-1 high", m.writes)
	}
	if got := m.severityEvents(); len(got) != 0 {
		t.Errorf("filling an empty severity must not log a change: %+v", got)
	}
}

// The event carries the scan's commit and branch, and claims no status.
func TestLineageSeverity_EventCarriesScanContext(t *testing.T) {
	m := newSevMock(storedRow("low"))
	m.run(t, sevFinding("High", 9))
	got := m.severityEvents()
	if len(got) != 1 {
		t.Fatalf("want one event, got %+v", got)
	}
	want := model.LineageEvent{
		LineageID: "row-1", EventType: model.LineageEventSeverityChanged, AuditID: "audit-1",
		Notes: "low->high", GitCommit: "abc1234", GitBranch: "main",
	}
	if got[0] != want {
		t.Errorf("event = %+v, want %+v", got[0], want)
	}
	if m.writes["row-1"] != "high" {
		t.Errorf("the stored value is the normalised severity: writes %v", m.writes)
	}
}

// A failed severity write logs no event.
func TestLineageSeverity_WriteErrorLogsNoEvent(t *testing.T) {
	m := newSevMock(storedRow("low"))
	m.UpdateSeverityFn = func(string, string) error { return errors.New("db down") }
	m.run(t, sevFinding("high", 9))
	if got := m.severityEvents(); len(got) != 0 {
		t.Errorf("a failed write must not log a change: %+v", got)
	}
}

// A failed event write does not fail the scan.
func TestLineageSeverity_EventErrorIsLogged(t *testing.T) {
	m := newSevMock(storedRow("low"))
	m.AddEventFn = func(e *model.LineageEvent) error {
		if e.EventType == model.LineageEventSeverityChanged {
			return errors.New("db down")
		}
		return nil
	}
	m.run(t, sevFinding("high", 9))
	if m.writes["row-1"] != "high" {
		t.Errorf("writes %v, want row-1 high", m.writes)
	}
}

// A row whose update failed still counts: the finding was seen.
func TestLineageSeverity_UpdateErrorStillDecidesSeverity(t *testing.T) {
	m := newSevMock(storedRow("low"))
	m.failRow = errors.New("db down")
	m.run(t, sevFinding("high", 9))
	if m.writes["row-1"] != "high" {
		t.Errorf("writes %v, want row-1 high", m.writes)
	}
}

// A failed create has no row, so no severity is written.
func TestLineageSeverity_CreateErrorWritesNothing(t *testing.T) {
	m := newSevMock(nil)
	m.failRow = errors.New("db down")
	m.run(t, sevFinding("", 9), sevFinding("high", 20))
	if len(m.writes) != 0 {
		t.Errorf("writes %v, want none", m.writes)
	}
}

// A created row whose detected event failed was still written, so it takes
// its severity.
func TestLineageSeverity_CreatedRowCountsWhenDetectedEventFails(t *testing.T) {
	m := newSevMock(nil)
	m.UpsertLineageFn = func(l *model.FindingLineage) error { l.ID = "new-1"; return nil }
	m.AddEventFn = func(*model.LineageEvent) error { return errors.New("db down") }
	m.run(t, sevFinding("", 9), sevFinding("high", 20))
	if m.writes["new-1"] != "high" {
		t.Errorf("writes %v, want new-1 high", m.writes)
	}
}

// A finding with no fingerprint has no row and is skipped (the pre-0091 entry
// point hands the whole list to the upsert step).
func TestLineageSeverity_FindingWithoutFingerprintIsSkipped(t *testing.T) {
	m := newSevMock(storedRow("low"))
	err := NewLineageService(m).ProcessAuditFindings(&model.Audit{ID: "audit-1"}, sevSource(),
		[]model.Finding{withID(sevFinding("high", 9), "", "")})
	if err != nil {
		t.Fatalf("ProcessAuditFindings: %v", err)
	}
	if len(m.writes) != 0 {
		t.Errorf("writes %v, want none", m.writes)
	}
}
