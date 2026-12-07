//go:build e2e

package e2e

// Feature 0110 D37: a lineage row's severity follows the latest scan, through
// the real pipeline — a scripted cbom agent, the real stream handler (it
// computes v1 = title|path|category|agent and v2 = check_id|path|category|
// agent, neither hashing a line), the real lineage service and SQLite.
//
//	(a) an accepted_risk row first seen at medium, re-reported at high: row
//	    severity high, status kept, one severity_changed event medium->high,
//	    shown by GET /api/lineage/{id} and by the target's aggregate report.
//	(b) an open row: severity follows, and the aggregate's last_event is still
//	    `reported` (severity_changed is not an observation).
//	(c) two findings sharing one row (same file and check, different lines,
//	    medium and high): one row, at high, and two scans of the same findings
//	    in opposite orders write no severity_changed event.
//	(d) a row created, then re-scanned at the same severity: no event; then at
//	    a lower one: exactly one.
//	(e) the tier rule: an LLM-tier finding (provenance "llm") on an
//	    accepted_risk row, reported medium/high/medium/high over four scans,
//	    RATCHETS — one severity_changed event medium->high, the row stays high,
//	    status untouched. (a)-(d) are deterministic ("skill"), so they follow up
//	    and down.
//
// Barrier: every script reports the noise finding LAST, and from the second
// scan on cidHarness.scan waits for the noise row's `reported` event, which the
// closure pass writes after the whole upsert step (severity included) of that
// scan. A first scan has no such barrier, so its end state is polled.
//
// Reuses the harness of lineage_cbom_identity_0110_test.go (frozen, unedited).

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/vulture/backend/internal/model"
)

const lsevChanged = "severity_changed"

// lsevKey is the deterministic key finding of cidKey at a given line.
func lsevKey(t *testing.T, severity string, line int) string {
	t.Helper()
	return lsevWire(t, severity, "skill", line)
}

// lsevWire is the key finding of cidKey under a given provenance: only the
// provenance, severity and line vary, so every variant resolves to one row.
func lsevWire(t *testing.T, severity, provenance string, line int) string {
	t.Helper()
	b, err := json.Marshal(map[string]interface{}{
		"severity": severity, "category": "CWE-326", "title": "RSA-2048 key", "description": "d",
		"file_path": cidKeyFile, "line_start": line, "line_end": line, "recommendation": "r",
		"provenance": provenance, "check_id": "cbom.key_establishment.rsa",
	})
	if err != nil {
		t.Fatalf("marshal finding: %v", err)
	}
	return string(b)
}

// lsevScript is one agent run reporting keys, then the noise finding.
func lsevScript(t *testing.T, keys ...string) []cbomStep {
	t.Helper()
	wires := append(append([]string{}, keys...), cidNoise().wire(t))
	return cbomPlain(wires, cbomResult(wires, "", "", ""))
}

// lsevEvent is one timeline entry of GET /api/lineage/{id}.
type lsevEvent struct {
	EventType string `json:"event_type"`
	AuditID   string `json:"audit_id"`
	OldStatus string `json:"old_status"`
	NewStatus string `json:"new_status"`
	Notes     string `json:"notes"`
}

type lsevDetailView struct {
	Lineage struct {
		ID            string `json:"id"`
		Severity      string `json:"severity"`
		CurrentStatus string `json:"current_status"`
	} `json:"lineage"`
	Events []lsevEvent `json:"events"`
}

func lsevDetail(t *testing.T, addr, id string) lsevDetailView {
	t.Helper()
	rep := cbomGET(t, addr, "/api/lineage/"+id, "")
	if rep.status != http.StatusOK {
		t.Fatalf("GET /api/lineage/%s: status %d body %.300s", id, rep.status, rep.body)
	}
	var d lsevDetailView
	if err := json.Unmarshal(rep.body, &d); err != nil {
		t.Fatalf("decode lineage %s: %v (%.300s)", id, err, rep.body)
	}
	return d
}

func (d lsevDetailView) changes() []lsevEvent {
	var out []lsevEvent
	for _, e := range d.Events {
		if e.EventType == lsevChanged {
			out = append(out, e)
		}
	}
	return out
}

func (d lsevDetailView) has(eventType, auditID string) bool {
	for _, e := range d.Events {
		if e.EventType == eventType && e.AuditID == auditID {
			return true
		}
	}
	return false
}

// wantOneChange: the row's timeline holds exactly one severity_changed event,
// from auditID, with the token notes.
func (d lsevDetailView) wantOneChange(t *testing.T, auditID, notes string) {
	t.Helper()
	got := d.changes()
	if len(got) != 1 {
		t.Fatalf("row %s: want exactly one %s event, got %d; timeline %+v", d.Lineage.ID, lsevChanged, len(got), d.Events)
	}
	if got[0].AuditID != auditID || got[0].Notes != notes {
		t.Errorf("row %s: %s event = audit %q notes %q, want audit %q notes %q",
			d.Lineage.ID, lsevChanged, got[0].AuditID, got[0].Notes, auditID, notes)
	}
}

// lsevWaitRow polls until the key file has exactly one row at severity, and
// returns it: a first scan has no barrier after its upsert step.
func lsevWaitRow(t *testing.T, h *cidHarness, severity string) cidRow {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		rows := h.rowsAt(t, cidKeyFile)
		if len(rows) == 1 && rows[0].Severity == severity {
			return rows[0]
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for one %s lineage row at %s; rows %+v", severity, cidKeyFile, rows)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// lsevWaitReported waits for the key row's own reported event of an audit:
// the closure pass may reach it after the noise row.
func lsevWaitReported(t *testing.T, h *cidHarness, id, auditID string) {
	t.Helper()
	waitFor(t, 10*time.Second, "the reported event of "+auditID+" on row "+id, func() bool {
		return lsevDetail(t, h.env.addr, id).has(string(model.LineageEventReported), auditID)
	})
}

// lsevAggregateRow reads the row off GET /api/targets/{key}/aggregate. The
// key is the audit's own target_key.
func lsevAggregateRow(t *testing.T, addr, auditID, query, id string) aggReportRow {
	t.Helper()
	var audit struct {
		TargetKey string `json:"target_key"`
	}
	rep := cbomGET(t, addr, "/api/audits/"+auditID, "")
	if err := json.Unmarshal(rep.body, &audit); err != nil || audit.TargetKey == "" {
		t.Fatalf("GET /api/audits/%s: no target_key (%v): %.300s", auditID, err, rep.body)
	}
	var out aggResponse
	aggGet(t, addr, aggregateURL(audit.TargetKey, query), &out)
	for _, r := range out.Rows {
		if r.LineageID == id {
			return r
		}
	}
	t.Fatalf("row %s is not on the aggregate of %s (%s): %d rows", id, audit.TargetKey, query, len(out.Rows))
	return aggReportRow{}
}

func lsevFindingsAt(a cbomAuditView, file string) []string {
	var out []string
	for _, f := range a.Findings {
		if f.FilePath == file {
			out = append(out, string(f.Severity))
		}
	}
	return out
}

// wantRow: GET /api/lineage/{id} shows the row at severity and status.
func (d lsevDetailView) wantRow(t *testing.T, severity, status string) {
	t.Helper()
	if d.Lineage.Severity != severity || d.Lineage.CurrentStatus != status {
		t.Errorf("GET /api/lineage/%s: severity %q status %q, want %s / %s",
			d.Lineage.ID, d.Lineage.Severity, d.Lineage.CurrentStatus, severity, status)
	}
}

// lsevWantAggregate: the target report shows the row at severity and status,
// and returns it.
func lsevWantAggregate(t *testing.T, addr, auditID, query, id, severity, status string) aggReportRow {
	t.Helper()
	agg := lsevAggregateRow(t, addr, auditID, query, id)
	if agg.Severity != severity || agg.Status != status {
		t.Errorf("aggregate row %s: severity %q status %q, want %s / %s", id, agg.Severity, agg.Status, severity, status)
	}
	return agg
}

// (a)
func TestLineageSeverity0110_AcceptedRiskRowFollowsSeverity(t *testing.T) {
	accepted := string(model.LineageStatusAcceptedRisk)
	h := newCidHarness(t, lsevScript(t, lsevKey(t, "medium", 9)), lsevScript(t, lsevKey(t, "high", 9)))
	h.scan(t)
	row := lsevWaitRow(t, h, "medium")
	h.triage(t, row.ID, model.LineageStatusAcceptedRisk)

	a := h.scan(t)
	if now := h.onlyRow(t, cidKeyFile); now.ID != row.ID || now.Ref != row.Ref {
		t.Fatalf("audit %s moved the finding off its row: %+v -> %+v", a.ID, row, now)
	}
	d := lsevDetail(t, h.env.addr, row.ID)
	d.wantRow(t, "high", accepted)
	d.wantOneChange(t, a.ID, "medium->high")
	if d.has(string(model.LineageEventStatusChange), a.ID) {
		t.Errorf("a severity change must not write a status_change event: %+v", d.Events)
	}
	lsevWantAggregate(t, h.env.addr, a.ID, "status=all&page_size=100", row.ID, "high", accepted)
}

// (b)
func TestLineageSeverity0110_OpenRowFollowsAndStaysReported(t *testing.T) {
	open := string(model.LineageStatusOpen)
	h := newCidHarness(t, lsevScript(t, lsevKey(t, "medium", 9)), lsevScript(t, lsevKey(t, "high", 9)))
	h.scan(t)
	row := lsevWaitRow(t, h, "medium")

	a := h.scan(t)
	lsevWaitReported(t, h, row.ID, a.ID)
	d := lsevDetail(t, h.env.addr, row.ID)
	d.wantRow(t, "high", open)
	d.wantOneChange(t, a.ID, "medium->high")
	agg := lsevWantAggregate(t, h.env.addr, a.ID, "page_size=100", row.ID, "high", open)
	if agg.LastEvent != string(model.LineageEventReported) {
		t.Errorf("aggregate last_event %q, want reported: severity_changed is not an observation", agg.LastEvent)
	}
}

// (c) scan 1 reports medium first, so the row is created at medium and must
// end at high; scan 2 reports the same two findings in the reverse order, so
// neither a per-finding write nor "the last finding wins" can pass: both would
// move the row (to medium, with an event) on one of the two scans. The two
// findings must share ONE row on both scans.
func TestLineageSeverity0110_SharedRowTakesWorstAndStaysStable(t *testing.T) {
	medium, high := lsevKey(t, "medium", 9), lsevKey(t, "high", 20)
	h := newCidHarness(t, lsevScript(t, medium, high), lsevScript(t, high, medium))
	a1 := h.scan(t)
	if got := lsevFindingsAt(a1, cidKeyFile); len(got) != 2 {
		t.Fatalf("audit %s must keep both findings at %s (medium line 9, high line 20), got %v", a1.ID, cidKeyFile, got)
	}
	row := lsevWaitRow(t, h, "high")
	h.onlyRow(t, cidKeyFile)

	a2 := h.scan(t)
	lsevWaitReported(t, h, row.ID, a2.ID)
	if now := h.onlyRow(t, cidKeyFile); now.ID != row.ID {
		t.Fatalf("audit %s moved the findings off row %s: now %+v", a2.ID, row.ID, now)
	}
	d := lsevDetail(t, h.env.addr, row.ID)
	d.wantRow(t, "high", string(model.LineageStatusOpen))
	if got := d.changes(); len(got) != 0 {
		t.Errorf("findings sharing a row must not move it: %s events %+v", lsevChanged, got)
	}
}

// (d) the same severity writes nothing; a change writes exactly one event.
func TestLineageSeverity0110_SameSeverityNoEventThenOneOnChange(t *testing.T) {
	h := newCidHarness(t,
		lsevScript(t, lsevKey(t, "medium", 9)),
		lsevScript(t, lsevKey(t, "medium", 9)),
		lsevScript(t, lsevKey(t, "low", 9)))
	h.scan(t)
	row := lsevWaitRow(t, h, "medium")

	a2 := h.scan(t)
	lsevWaitReported(t, h, row.ID, a2.ID)
	if got := lsevDetail(t, h.env.addr, row.ID).changes(); len(got) != 0 {
		t.Errorf("a rescan at the same severity must write no %s event, got %+v", lsevChanged, got)
	}

	a3 := h.scan(t)
	lsevWaitReported(t, h, row.ID, a3.ID)
	d := lsevDetail(t, h.env.addr, row.ID)
	d.wantRow(t, "low", string(model.LineageStatusOpen))
	d.wantOneChange(t, a3.ID, "medium->low")
}

// lsevWantLLMTier: the audit kept the key finding as LLM-tier and the stored
// row carries that provenance. A precondition: if the pipeline dropped or
// rewrote the provenance, (e) would exercise the deterministic path instead.
func lsevWantLLMTier(t *testing.T, h *cidHarness, a cbomAuditView, id string) {
	t.Helper()
	for _, f := range a.Findings {
		if f.FilePath == cidKeyFile && model.TierOf(f.Provenance) != model.TierLLM {
			t.Fatalf("audit %s: key finding provenance %q is not LLM-tier", a.ID, f.Provenance)
		}
	}
	if prov := lsevRowProvenance(t, h, id); model.TierOf(prov) != model.TierLLM {
		t.Fatalf("row %s provenance %q is not LLM-tier", id, prov)
	}
}

func lsevRowProvenance(t *testing.T, h *cidHarness, id string) string {
	t.Helper()
	var prov string
	if err := h.sql.QueryRow(`SELECT COALESCE(provenance, '') FROM finding_lineage WHERE id = ?`, id).Scan(&prov); err != nil {
		t.Fatalf("read provenance of row %s: %v", id, err)
	}
	return prov
}

// lsevWantRatcheted: after audit a, the row is still the one row at the key
// file, high and accepted, with the single medium->high event of audit raised
// and no status_change from a.
func lsevWantRatcheted(t *testing.T, h *cidHarness, id string, a cbomAuditView, raised string) {
	t.Helper()
	if now := h.onlyRow(t, cidKeyFile); now.ID != id {
		t.Fatalf("audit %s moved the finding off row %s: now %+v", a.ID, id, now)
	}
	d := lsevDetail(t, h.env.addr, id)
	d.wantRow(t, "high", string(model.LineageStatusAcceptedRisk))
	d.wantOneChange(t, raised, "medium->high")
	if d.has(string(model.LineageEventStatusChange), a.ID) {
		t.Errorf("audit %s: a severity change must not write a status_change event: %+v", a.ID, d.Events)
	}
}

// (e) scan 1 creates the row at medium and it is accepted; scan 2 raises it
// to high (one event); scans 3 (medium) and 4 (high) change nothing. Checked
// after every scan, so an implementation that follows the latest LLM answer
// fails at scan 3, not only at the end.
func TestLineageSeverity0110_LLMRowRatchetsOnAcceptedRisk(t *testing.T) {
	var scripts [][]cbomStep
	for _, sev := range []string{"medium", "high", "medium", "high"} {
		scripts = append(scripts, lsevScript(t, lsevWire(t, sev, "llm", 9)))
	}
	h := newCidHarness(t, scripts...)
	a1 := h.scan(t)
	row := lsevWaitRow(t, h, "medium")
	lsevWantLLMTier(t, h, a1, row.ID)
	h.triage(t, row.ID, model.LineageStatusAcceptedRisk)

	raised := h.scan(t)
	lsevWantRatcheted(t, h, row.ID, raised, raised.ID)
	for range 2 {
		lsevWantRatcheted(t, h, row.ID, h.scan(t), raised.ID)
	}
	lsevWantAggregate(t, h.env.addr, raised.ID, "status=all&page_size=100", row.ID, "high", string(model.LineageStatusAcceptedRisk))
}
