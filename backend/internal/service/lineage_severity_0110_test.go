package service

// Feature 0110 D37: a lineage row's severity follows the latest scan.
//
// The rule, for every agent: after a scan's upsert loop, each row the scan
// touched gets ONE severity, written once through the repo method
// UpdateSeverity(id, severity). Several findings can resolve to one row (the
// fingerprints hash no line), and which of them count is decided by the tier
// of each FINDING, model.TierOf(f.Provenance), never by the row's own
// provenance:
//
//   - if any deterministic finding resolves to the row this scan, the row
//     takes the worst DETERMINISTIC severity, up or down; LLM findings on the
//     row are ignored for severity that scan;
//   - if only LLM-tier findings resolve to it, the severity RATCHETS: raised to
//     their worst when that is higher, never lowered (a model that answers
//     medium/high/medium logs one medium->high change and the row stays high);
//   - a row the scan creates takes the worst severity by the same rule,
//     silently.
//
// A row that existed before the scan and whose severity changes gets one
// `severity_changed` event whose notes are the machine token "<old>-><new>"
// (lower case). Status is never touched, and an empty severity never
// overwrites.
//
// The store below is MockLineageRepository wired to an in-memory table that
// behaves like the SQL repos on the paths D37 touches: an insert sets the
// severity, the upsert's update branch never writes severity, status, title or
// category, and UpdateSeverity is the only other severity write. Reads return
// copies, so the service cannot change the "database" through a pointer.

import (
	"strconv"
	"strings"
	"testing"

	"github.com/vulture/backend/internal/model"
	"github.com/vulture/backend/internal/repository"
)

// sevChanged is the D37 event type, spelled as a literal so this file does not
// depend on the name the model gives the constant.
const sevChanged = model.LineageEventType("severity_changed")

// sevCall is one UpdateSeverity call, tagged with the scan that made it.
type sevCall struct {
	scan         int
	id, severity string
}

// sevStore is the in-memory finding_lineage table.
type sevStore struct {
	*repository.MockLineageRepository
	rows   map[string]*model.FindingLineage
	events []model.LineageEvent
	calls  []sevCall
	scanNo int
	nextID int
}

func newSevStore() *sevStore {
	s := &sevStore{rows: map[string]*model.FindingLineage{}}
	s.MockLineageRepository = &repository.MockLineageRepository{
		UpsertLineageFn:                     s.upsert,
		GetLineageFn:                        s.get,
		GetLineageByFingerprintsFn:          s.lookup,
		GetLineageByFingerprintsForTargetFn: s.lookup,
		GetActiveBySourcePathFn:             s.active,
		ActiveByTargetFn:                    s.active,
		AddEventFn:                          s.addEvent,
		MarkSeenFn:                          func(id, _ string) error { s.rows[id].SeenCount++; return nil },
		MarkFixedFn:                         func(id, _, _ string) error { return s.setStatus(id, model.LineageStatusFixed) },
		MarkRegressionFn:                    func(id, _, _ string) error { return s.setStatus(id, model.LineageStatusRegression) },
		UpdateStatusFn: func(id, status, _, _ string) error {
			return s.setStatus(id, model.LineageStatus(status))
		},
	}
	return s
}

// UpdateSeverity is the D37 repo method. It is defined on the test store
// rather than through a mock field so this file compiles before the method
// exists on repository.LineageRepository; once it does, the service reaches
// it through the interface.
func (s *sevStore) UpdateSeverity(id, severity string) error {
	s.calls = append(s.calls, sevCall{scan: s.scanNo, id: id, severity: severity})
	if r := s.rows[id]; r != nil {
		r.Severity = severity
	}
	return nil
}

func (s *sevStore) seed(row model.FindingLineage) {
	if row.SeenCount == 0 {
		row.SeenCount = 1
	}
	s.rows[row.ID] = &row
}

// upsert mirrors UpsertLineage: a row already held under the same identity
// takes the update branch, which never writes severity, status, title or
// category; anything else is inserted as given.
func (s *sevStore) upsert(l *model.FindingLineage) error {
	if r := s.match(l); r != nil {
		r.LatestAuditID = l.LatestAuditID
		l.ID = r.ID
		return nil
	}
	s.nextID++
	row := *l
	row.ID = "created-" + strconv.Itoa(s.nextID)
	l.ID = row.ID
	s.rows[row.ID] = &row
	return nil
}

func (s *sevStore) match(l *model.FindingLineage) *model.FindingLineage {
	for _, r := range s.rows {
		if r.AgentType != l.AgentType {
			continue
		}
		if r.Fingerprint == l.Fingerprint || (l.FingerprintV2 != "" && r.FingerprintV2 == l.FingerprintV2) {
			return r
		}
	}
	return nil
}

func (s *sevStore) get(id string) (*model.FindingLineage, error) {
	r := s.rows[id]
	if r == nil {
		return nil, nil
	}
	cp := *r
	return &cp, nil
}

// lookup mirrors the batch identity read: one fresh copy per row, shared by
// its v2 and v1 keys like indexLineageByIdentity.
func (s *sevStore) lookup(fps []string, _ string) (map[string]*model.FindingLineage, error) {
	want := make(map[string]bool, len(fps))
	for _, fp := range fps {
		want[fp] = true
	}
	out := map[string]*model.FindingLineage{}
	for _, r := range s.rows {
		if !want[r.Fingerprint] && (r.FingerprintV2 == "" || !want[r.FingerprintV2]) {
			continue
		}
		cp := *r
		if cp.FingerprintV2 != "" {
			out[cp.FingerprintV2+"|"+cp.AgentType] = &cp
		}
		if _, taken := out[cp.Fingerprint+"|"+cp.AgentType]; !taken {
			out[cp.Fingerprint+"|"+cp.AgentType] = &cp
		}
	}
	return out, nil
}

func (s *sevStore) active(_, agentType string) ([]model.FindingLineage, error) {
	active := map[model.LineageStatus]bool{}
	for _, st := range model.ActiveLineageStatuses() {
		active[st] = true
	}
	var out []model.FindingLineage
	for _, r := range s.rows {
		if r.AgentType == agentType && active[r.CurrentStatus] && r.MergedInto == "" {
			out = append(out, *r)
		}
	}
	return out, nil
}

func (s *sevStore) addEvent(e *model.LineageEvent) error {
	s.events = append(s.events, *e)
	return nil
}

func (s *sevStore) setStatus(id string, st model.LineageStatus) error {
	if r := s.rows[id]; r != nil {
		r.CurrentStatus = st
	}
	return nil
}

// scan runs one cbom scan through RecordScanOutcome, the production entry
// point (the stream handler's recordLineageOutcomes).
func (s *sevStore) scan(t *testing.T, svc LineageService, auditID string, fs ...model.Finding) {
	t.Helper()
	s.scanNo++
	res := &model.ScanResult{ResultSchema: model.ScanResultSchemaEvidence, Findings: fs}
	if err := svc.RecordScanOutcome(&model.Audit{ID: auditID}, sevSource(), "cbom", res); err != nil {
		t.Fatalf("scan %s: %v", auditID, err)
	}
	s.wantNoEmptyWrite(t)
	s.wantAtMostOneWritePerRow(t)
}

func (s *sevStore) changes(id string) []model.LineageEvent {
	var out []model.LineageEvent
	for _, e := range s.events {
		if e.LineageID == id && e.EventType == sevChanged {
			out = append(out, e)
		}
	}
	return out
}

func (s *sevStore) hasEvent(id string, kind model.LineageEventType) bool {
	for _, e := range s.events {
		if e.LineageID == id && e.EventType == kind {
			return true
		}
	}
	return false
}

// wantSeverity compares case-insensitively: D37 leaves the stored case open.
func (s *sevStore) wantSeverity(t *testing.T, id, want string) {
	t.Helper()
	r := s.rows[id]
	if r == nil {
		t.Fatalf("row %s does not exist", id)
	}
	if !strings.EqualFold(r.Severity, want) {
		t.Errorf("row %s severity = %q, want %q (D37: worst deterministic severity of the scan, else the LLM ratchet)", id, r.Severity, want)
	}
}

// wantOneChange: exactly one severity_changed event on the row from this
// audit, with the lower-case "<old>-><new>" token, and no status transition
// claimed by it.
func (s *sevStore) wantOneChange(t *testing.T, id, auditID, notes string) {
	t.Helper()
	var got []model.LineageEvent
	for _, e := range s.changes(id) {
		if e.AuditID == auditID {
			got = append(got, e)
		}
	}
	if len(got) != 1 {
		t.Fatalf("row %s: want exactly one %s event from %s, got %d (all events %+v)",
			id, sevChanged, auditID, len(got), s.events)
	}
	if got[0].Notes != notes {
		t.Errorf("row %s: %s notes = %q, want %q", id, sevChanged, got[0].Notes, notes)
	}
	if got[0].OldStatus != got[0].NewStatus {
		t.Errorf("row %s: a %s event must not claim a status transition, got %q -> %q",
			id, sevChanged, got[0].OldStatus, got[0].NewStatus)
	}
}

func (s *sevStore) wantNoChange(t *testing.T, id string) {
	t.Helper()
	if got := s.changes(id); len(got) != 0 {
		t.Errorf("row %s: want no %s event, got %+v", id, sevChanged, got)
	}
}

func (s *sevStore) wantNoEmptyWrite(t *testing.T) {
	t.Helper()
	for _, c := range s.calls {
		if strings.TrimSpace(c.severity) == "" {
			t.Errorf("UpdateSeverity(%s, %q): an empty severity must never overwrite", c.id, c.severity)
		}
	}
}

// wantAtMostOneWritePerRow: one severity per row per scan, never a write per
// finding.
func (s *sevStore) wantAtMostOneWritePerRow(t *testing.T) {
	t.Helper()
	n := map[sevCall]int{}
	for _, c := range s.calls {
		n[sevCall{scan: c.scan, id: c.id}]++
	}
	for k, v := range n {
		if v > 1 {
			t.Errorf("scan %d wrote row %s's severity %d times; D37 writes it once per scan", k.scan, k.id, v)
		}
	}
}

func (s *sevStore) onlyRow(t *testing.T) *model.FindingLineage {
	t.Helper()
	if len(s.rows) != 1 {
		t.Fatalf("want exactly one lineage row, got %d: %+v", len(s.rows), s.rows)
	}
	for _, r := range s.rows {
		return r
	}
	return nil
}

func sevSource() *model.Source {
	return &model.Source{Path: "/src", GitBranch: "main", GitCommitShort: "abc1234"}
}

// sevFinding is one deterministic cbom key finding. Every line resolves to the
// same row: neither fingerprint hashes a line.
func sevFinding(severity string, line int) model.Finding {
	return model.Finding{
		AgentType: "cbom", Severity: model.Severity(severity), Category: "CWE-326",
		Title: "RSA-2048 key", FilePath: "app/keys.go", LineStart: line, LineEnd: line,
		Fingerprint: "fp-key", FingerprintV2: "fpv2-key", Provenance: "skill", CheckID: "cbom.key_establishment.rsa",
	}
}

// sevRow is the stored row sevFinding resolves to.
func sevRow(id, severity string, status model.LineageStatus) model.FindingLineage {
	return model.FindingLineage{
		ID: id, Fingerprint: "fp-key", FingerprintV2: "fpv2-key", AgentType: "cbom",
		CurrentStatus: status, Severity: severity, Category: "CWE-326", Title: "RSA-2048 key",
		FilePath: "app/keys.go", Provenance: "skill", FirstAuditID: "audit-0",
	}
}

func withID(f model.Finding, v1, v2 string) model.Finding {
	f.Fingerprint, f.FingerprintV2 = v1, v2
	return f
}

// Two findings resolved to one row: the row takes the worst of them, whatever
// order they arrive in, with one event.
func TestLineageSeverity0110_RowTakesWorstOfScan(t *testing.T) {
	for name, fs := range map[string][]model.Finding{
		"high first":   {sevFinding("high", 9), sevFinding("medium", 20)},
		"medium first": {sevFinding("medium", 9), sevFinding("high", 20)},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSevStore()
			s.seed(sevRow("row-1", "medium", model.LineageStatusOpen))
			s.scan(t, NewLineageService(s), "audit-1", fs...)
			s.wantSeverity(t, "row-1", "high")
			s.wantOneChange(t, "row-1", "audit-1", "medium->high")
		})
	}
}

// A row whose worst severity this scan equals the stored one gets no event,
// even when a lower finding shares it. Control: another row in the same scan
// that does change gets its event, so the silence is not vacuous.
func TestLineageSeverity0110_UnchangedRowGetsNoEvent(t *testing.T) {
	other := func(severity string) model.Finding {
		return withID(sevFinding(severity, 40), "fp-other", "fpv2-other")
	}
	for name, fs := range map[string][]model.Finding{
		"high first":   {sevFinding("high", 9), sevFinding("medium", 20), other("medium")},
		"medium first": {sevFinding("medium", 9), sevFinding("high", 20), other("medium")},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSevStore()
			s.seed(sevRow("row-1", "high", model.LineageStatusOpen))
			ctl := sevRow("row-2", "low", model.LineageStatusOpen)
			ctl.Fingerprint, ctl.FingerprintV2 = "fp-other", "fpv2-other"
			s.seed(ctl)
			s.scan(t, NewLineageService(s), "audit-1", fs...)
			s.wantSeverity(t, "row-1", "high")
			s.wantNoChange(t, "row-1")
			s.wantSeverity(t, "row-2", "medium")
			s.wantOneChange(t, "row-2", "audit-1", "low->medium")
		})
	}
}

// Severity follows; status never moves, whoever set it.
func TestLineageSeverity0110_StatusNeverTouched(t *testing.T) {
	for _, st := range []model.LineageStatus{
		model.LineageStatusAcceptedRisk, model.LineageStatusFalsePositive,
		model.LineageStatusResolved, model.LineageStatusOpen,
	} {
		t.Run(string(st), func(t *testing.T) {
			s := newSevStore()
			s.seed(sevRow("row-1", "medium", st))
			s.scan(t, NewLineageService(s), "audit-1", sevFinding("high", 9))
			s.wantSeverity(t, "row-1", "high")
			s.wantOneChange(t, "row-1", "audit-1", "medium->high")
			if got := s.rows["row-1"].CurrentStatus; got != st {
				t.Errorf("status = %q, want %q: a severity change never moves status", got, st)
			}
			if s.hasEvent("row-1", model.LineageEventStatusChange) {
				t.Errorf("a severity change must not write a status_change event: %+v", s.events)
			}
		})
	}
}

// A fixed row that comes back regresses as before, and takes the new severity.
func TestLineageSeverity0110_FixedRowRegressesAndTakesSeverity(t *testing.T) {
	s := newSevStore()
	s.seed(sevRow("row-1", "low", model.LineageStatusFixed))
	s.scan(t, NewLineageService(s), "audit-1", sevFinding("high", 9))
	if !s.hasEvent("row-1", model.LineageEventRegression) {
		t.Errorf("a fixed row that reappears must still get its regression event: %+v", s.events)
	}
	if got := s.rows["row-1"].CurrentStatus; got != model.LineageStatusRegression {
		t.Errorf("status = %q, want regression", got)
	}
	s.wantSeverity(t, "row-1", "high")
	s.wantOneChange(t, "row-1", "audit-1", "low->high")
}

// A row the scan creates starts at the worst severity of its findings in that
// scan, silently. Only the final value is pinned, not how it was written.
func TestLineageSeverity0110_CreatedRowTakesWorstSilently(t *testing.T) {
	for name, tc := range map[string]struct {
		fs   []model.Finding
		want string
	}{
		"medium then high":  {[]model.Finding{sevFinding("medium", 9), sevFinding("high", 20)}, "high"},
		"high then medium":  {[]model.Finding{sevFinding("high", 9), sevFinding("medium", 20)}, "high"},
		"empty then medium": {[]model.Finding{sevFinding("", 9), sevFinding("medium", 20)}, "medium"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSevStore()
			s.scan(t, NewLineageService(s), "audit-1", tc.fs...)
			row := s.onlyRow(t)
			s.wantSeverity(t, row.ID, tc.want)
			s.wantNoChange(t, row.ID)
		})
	}
}

// An empty severity never overwrites. Control: the next scan's non-empty
// severity does, a decrease included.
func TestLineageSeverity0110_EmptySeverityNeverOverwrites(t *testing.T) {
	s := newSevStore()
	s.seed(sevRow("row-1", "high", model.LineageStatusOpen))
	svc := NewLineageService(s)

	s.scan(t, svc, "audit-1", sevFinding("", 9))
	s.wantSeverity(t, "row-1", "high")
	s.wantNoChange(t, "row-1")

	s.scan(t, svc, "audit-2", sevFinding("", 9), sevFinding("low", 20))
	s.wantSeverity(t, "row-1", "low")
	s.wantOneChange(t, "row-1", "audit-2", "high->low")
}

// Severities compare case-insensitively and the event token is lower case.
func TestLineageSeverity0110_CaseInsensitive(t *testing.T) {
	s := newSevStore()
	s.seed(sevRow("row-1", "MEDIUM", model.LineageStatusOpen))
	svc := NewLineageService(s)

	s.scan(t, svc, "audit-1", sevFinding("medium", 9))
	s.wantSeverity(t, "row-1", "medium")
	s.wantNoChange(t, "row-1")

	s.scan(t, svc, "audit-2", sevFinding("High", 9), sevFinding("medium", 20))
	s.wantSeverity(t, "row-1", "high")
	s.wantOneChange(t, "row-1", "audit-2", "medium->high")
}

// The worst is taken per ROW: two findings that resolve to one row through
// different identity keys (one by fingerprint_v2, one by the v1 fallback) are
// one group, not two.
func TestLineageSeverity0110_GroupedByRowNotByFingerprint(t *testing.T) {
	s := newSevStore()
	row := sevRow("row-1", "low", model.LineageStatusOpen)
	row.Fingerprint, row.FingerprintV2 = "fp-row", "fpv2-row"
	s.seed(row)
	s.scan(t, NewLineageService(s), "audit-1",
		withID(sevFinding("high", 9), "fp-other-title", "fpv2-row"),
		withID(sevFinding("medium", 20), "fp-row", "fpv2-other-check"),
	)
	s.wantSeverity(t, "row-1", "high")
	s.wantOneChange(t, "row-1", "audit-1", "low->high")
}

// The same findings scan after scan never move the row again, in either order:
// no flip-flop between findings that share a row.
func TestLineageSeverity0110_IdenticalRescansAreStable(t *testing.T) {
	s := newSevStore()
	s.seed(sevRow("row-1", "medium", model.LineageStatusOpen))
	svc := NewLineageService(s)

	s.scan(t, svc, "audit-1", sevFinding("high", 9), sevFinding("medium", 20))
	s.wantOneChange(t, "row-1", "audit-1", "medium->high")

	s.scan(t, svc, "audit-2", sevFinding("high", 9), sevFinding("medium", 20))
	s.scan(t, svc, "audit-3", sevFinding("medium", 9), sevFinding("high", 20))
	s.wantSeverity(t, "row-1", "high")
	if got := s.changes("row-1"); len(got) != 1 {
		t.Errorf("identical rescans must write no further %s event, got %d: %+v", sevChanged, len(got), got)
	}
}

// Only the rows a scan touched change. A row it did not report keeps its
// severity and gets no write and no event.
func TestLineageSeverity0110_OnlyTouchedRowsChange(t *testing.T) {
	s := newSevStore()
	s.seed(sevRow("row-1", "medium", model.LineageStatusOpen))
	untouched := sevRow("row-2", "critical", model.LineageStatusOpen)
	untouched.Fingerprint, untouched.FingerprintV2 = "fp-absent", "fpv2-absent"
	s.seed(untouched)

	s.scan(t, NewLineageService(s), "audit-1", sevFinding("high", 9))
	s.wantOneChange(t, "row-1", "audit-1", "medium->high")
	s.wantSeverity(t, "row-2", "critical")
	s.wantNoChange(t, "row-2")
	for _, c := range s.calls {
		if c.id == "row-2" {
			t.Errorf("UpdateSeverity(%s, %q) on a row the scan did not report", c.id, c.severity)
		}
	}
}

// The pre-0091 entry point shares the upsert, so it follows the same rule.
func TestLineageSeverity0110_ProcessAuditFindingsPath(t *testing.T) {
	s := newSevStore()
	s.seed(sevRow("row-1", "medium", model.LineageStatusAcceptedRisk))
	s.scanNo++
	err := NewLineageService(s).ProcessAuditFindings(&model.Audit{ID: "audit-1"}, sevSource(),
		[]model.Finding{sevFinding("medium", 9), sevFinding("high", 20)})
	if err != nil {
		t.Fatalf("ProcessAuditFindings: %v", err)
	}
	s.wantNoEmptyWrite(t)
	s.wantAtMostOneWritePerRow(t)
	s.wantSeverity(t, "row-1", "high")
	s.wantOneChange(t, "row-1", "audit-1", "medium->high")
	if got := s.rows["row-1"].CurrentStatus; got != model.LineageStatusAcceptedRisk {
		t.Errorf("status = %q, want accepted_risk", got)
	}
}

// GUARD (passes before D37): severity_changed is not an evidence observation,
// so it never becomes the detail page's last outcome and is not in the map the
// aggregate's outcome labels come from.
func TestLineageSeverity0110_NotAnEvidenceObservation(t *testing.T) {
	if _, ok := model.EvidenceOutcomes[sevChanged]; ok {
		t.Fatalf("%s must not be in model.EvidenceOutcomes: it is not an observation of the code", sevChanged)
	}
	s := newSevStore()
	s.seed(sevRow("row-1", "high", model.LineageStatusOpen))
	s.events = []model.LineageEvent{
		{LineageID: "row-1", EventType: model.LineageEventReported},
		{LineageID: "row-1", EventType: sevChanged, Notes: "medium->high"},
	}
	s.GetEventsFn = func(string) ([]model.LineageEvent, error) { return s.events, nil }
	detail, err := NewLineageService(s).GetDetail("row-1")
	if err != nil {
		t.Fatalf("GetDetail: %v", err)
	}
	if detail.Evidence == nil || detail.Evidence.LastOutcome != "reported" {
		t.Fatalf("last outcome must stay the reported observation, got %+v", detail.Evidence)
	}
}

// ---------------------------------------------------------------------------
// D37 tier rule (amended 2026-12-04). Every case below names the tier of each
// finding through its provenance. "skill" is deterministic and "llm" /
// "llm_l5_verified" are LLM-tier under model.TierOf (prefix `llm`, case and
// space insensitive); the guard below pins that reading so a change to TierOf
// cannot silently turn these cases into deterministic ones.
// ---------------------------------------------------------------------------

const (
	sevProvLLM      = "llm"
	sevProvVerified = "llm_l5_verified"
)

// sevLLM is sevFinding reported by the LLM tier under provenance prov.
func sevLLM(severity string, line int, prov string) model.Finding {
	f := sevFinding(severity, line)
	f.Provenance = prov
	return f
}

// sevRowProv is sevRow stored under another provenance, so a case can make
// the row's own tier the opposite of its findings' tier.
func sevRowProv(id, severity, prov string) model.FindingLineage {
	r := sevRow(id, severity, model.LineageStatusOpen)
	r.Provenance = prov
	return r
}

// bothOrders runs a case with its findings as listed and reversed: the rule
// takes a worst per row, so the order a scan reports them in never matters.
func bothOrders(fs []model.Finding) map[string][]model.Finding {
	rev := make([]model.Finding, len(fs))
	for i, f := range fs {
		rev[len(fs)-1-i] = f
	}
	return map[string][]model.Finding{"as listed": fs, "reversed": rev}
}

// wantChanges: the row's severity_changed events, in write order, are exactly
// want, each spelled "<audit>:<old>-><new>".
func (s *sevStore) wantChanges(t *testing.T, id string, want ...string) {
	t.Helper()
	var got []string
	for _, e := range s.changes(id) {
		got = append(got, e.AuditID+":"+e.Notes)
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("row %s: %s events = %v, want %v", id, sevChanged, got, want)
	}
}

// GUARD: the provenances these cases use are classified as intended.
func TestLineageSeverity0110_TierOfProvenancesUsed(t *testing.T) {
	for prov, want := range map[string]string{
		"skill": model.TierDeterministic, "": model.TierDeterministic,
		sevProvLLM: model.TierLLM, sevProvVerified: model.TierLLM,
	} {
		if got := model.TierOf(prov); got != want {
			t.Errorf("model.TierOf(%q) = %q, want %q", prov, got, want)
		}
	}
}

// A deterministic finding on the row decides its severity; a higher LLM
// finding on the same row is ignored for severity that scan, whether the
// deterministic severity rises, falls or holds, and whatever the row's own
// provenance.
func TestLineageSeverity0110_DeterministicWinsOverLLM(t *testing.T) {
	for name, tc := range map[string]struct {
		row       model.FindingLineage
		fs        []model.Finding
		want      string
		wantNotes []string
	}{
		"det rises, llm higher": {sevRowProv("row-1", "low", "skill"),
			[]model.Finding{sevFinding("medium", 9), sevLLM("critical", 20, sevProvLLM)}, "medium", []string{"audit-1:low->medium"}},
		"det falls, llm higher, llm row": {sevRowProv("row-1", "high", sevProvLLM),
			[]model.Finding{sevFinding("low", 9), sevLLM("critical", 20, sevProvVerified)}, "low", []string{"audit-1:high->low"}},
		"det holds, llm higher": {sevRowProv("row-1", "medium", "skill"),
			[]model.Finding{sevFinding("medium", 9), sevLLM("critical", 20, sevProvLLM)}, "medium", nil},
	} {
		for order, fs := range bothOrders(tc.fs) {
			t.Run(name+"/"+order, func(t *testing.T) {
				s := newSevStore()
				s.seed(tc.row)
				s.scan(t, NewLineageService(s), "audit-1", fs...)
				s.wantSeverity(t, "row-1", tc.want)
				s.wantChanges(t, "row-1", tc.wantNotes...)
			})
		}
	}
}

// Only LLM-tier findings on the row, and their worst is higher: the row is
// raised to it, with one event. The row itself is deterministic: the tier is
// the findings', not the row's.
func TestLineageSeverity0110_LLMOnlyRaises(t *testing.T) {
	fs := []model.Finding{sevLLM("medium", 9, sevProvLLM), sevLLM("high", 20, sevProvVerified)}
	for order, fs := range bothOrders(fs) {
		t.Run(order, func(t *testing.T) {
			s := newSevStore()
			s.seed(sevRowProv("row-1", "medium", "skill"))
			s.scan(t, NewLineageService(s), "audit-1", fs...)
			s.wantSeverity(t, "row-1", "high")
			s.wantChanges(t, "row-1", "audit-1:medium->high")
		})
	}
}

// Only LLM-tier findings on the row, all lower: the row keeps its severity and
// gets no event. The first scan raises it (an LLM rise), so the row is proven
// writable before the fall is refused.
func TestLineageSeverity0110_LLMOnlyNeverLowers(t *testing.T) {
	s := newSevStore()
	s.seed(sevRowProv("row-1", "high", sevProvLLM))
	svc := NewLineageService(s)

	s.scan(t, svc, "audit-1", sevLLM("critical", 9, sevProvLLM))
	s.wantSeverity(t, "row-1", "critical")
	s.wantChanges(t, "row-1", "audit-1:high->critical")

	s.scan(t, svc, "audit-2", sevLLM("low", 9, sevProvLLM), sevLLM("medium", 20, sevProvVerified))
	s.wantSeverity(t, "row-1", "critical")
	s.wantChanges(t, "row-1", "audit-1:high->critical")
}

// A row a deterministic finding set is later reported only by the LLM tier at
// a lower severity: it keeps the deterministic severity. Lowering it is a
// human call.
func TestLineageSeverity0110_DetRowReportedOnlyByLLMLowerKeepsSeverity(t *testing.T) {
	s := newSevStore()
	s.seed(sevRowProv("row-1", "medium", "skill"))
	svc := NewLineageService(s)

	s.scan(t, svc, "audit-1", sevFinding("high", 9))
	s.wantChanges(t, "row-1", "audit-1:medium->high")

	s.scan(t, svc, "audit-2", sevLLM("low", 9, sevProvLLM))
	s.wantSeverity(t, "row-1", "high")
	s.wantChanges(t, "row-1", "audit-1:medium->high")
}

// A model that answers medium, high, medium, high logs ONE change: the row is
// created at medium, raised once, and never lowered again.
func TestLineageSeverity0110_LLMAlternationRatchetsOnce(t *testing.T) {
	s := newSevStore()
	svc := NewLineageService(s)
	s.scan(t, svc, "audit-1", sevLLM("medium", 9, sevProvLLM))
	id := s.onlyRow(t).ID
	s.wantSeverity(t, id, "medium")

	s.scan(t, svc, "audit-2", sevLLM("high", 9, sevProvLLM))
	s.wantSeverity(t, id, "high")
	s.wantChanges(t, id, "audit-2:medium->high")

	s.scan(t, svc, "audit-3", sevLLM("medium", 9, sevProvLLM))
	s.wantSeverity(t, id, "high")
	s.wantChanges(t, id, "audit-2:medium->high")

	s.scan(t, svc, "audit-4", sevLLM("high", 9, sevProvLLM))
	s.wantSeverity(t, id, "high")
	s.wantChanges(t, id, "audit-2:medium->high")
}

// A deterministic finding is trusted: the same alternation logs one event per
// change, down included.
func TestLineageSeverity0110_DetAlternationFollowsEveryChange(t *testing.T) {
	s := newSevStore()
	svc := NewLineageService(s)
	s.scan(t, svc, "audit-1", sevFinding("medium", 9))
	id := s.onlyRow(t).ID

	s.scan(t, svc, "audit-2", sevFinding("high", 9))
	s.scan(t, svc, "audit-3", sevFinding("medium", 9))
	s.wantSeverity(t, id, "medium")
	s.scan(t, svc, "audit-4", sevFinding("high", 9))
	s.wantSeverity(t, id, "high")
	s.wantChanges(t, id, "audit-2:medium->high", "audit-3:high->medium", "audit-4:medium->high")
}

// A row the scan creates takes its severity by the same tier rule, silently:
// the deterministic worst when there is one, else the LLM worst.
func TestLineageSeverity0110_CreatedRowFollowsTierRule(t *testing.T) {
	for name, tc := range map[string]struct {
		fs   []model.Finding
		want string
	}{
		"det medium + llm critical": {[]model.Finding{sevFinding("medium", 9), sevLLM("critical", 20, sevProvLLM)}, "medium"},
		"llm only medium + high":    {[]model.Finding{sevLLM("medium", 9, sevProvLLM), sevLLM("high", 20, sevProvVerified)}, "high"},
	} {
		for order, fs := range bothOrders(tc.fs) {
			t.Run(name+"/"+order, func(t *testing.T) {
				s := newSevStore()
				s.scan(t, NewLineageService(s), "audit-1", fs...)
				row := s.onlyRow(t)
				s.wantSeverity(t, row.ID, tc.want)
				s.wantNoChange(t, row.ID)
			})
		}
	}
}
