//go:build e2e

package e2e

// Feature 0110 D36 (round 3c, RED-B): what lineage does with a CBOM key
// finding whose identity stays the same while its severity and description
// follow an inferred use.
//
// D36 makes check_id, category and title come from the line's own item, so a
// signing call added in ANOTHER file changes only the severity and the
// description of the key's finding. These tests pin what the backend then does
// with the stored row, through the real pipeline: a scripted cbom agent, the
// real stream handler (it computes v1 = title|path|category|agent and
// v2 = check_id|path|category|agent), the real lineage service and SQLite.
//
//	(i)   a triaged row (accepted_risk, false_positive) re-reported with a
//	      LOWER severity and a new description, then a HIGHER one: same row,
//	      same ref, status kept, no new row, no fixed event. What the update
//	      does to the row's own severity is RECORDED (t.Logf), not asserted.
//	(ii)  an open row re-reported with a new severity stays open, same ref,
//	      no fixed event.
//	(iii) a row matched on v1 only (blank fingerprint_v2) still resolves.
//	(iv)  CONTROL, the defect D36 removes: the same key reported with the
//	      inferred identity (cbom.signature.rsa / "RSA-2048 signature" /
//	      pqc.signature) is a different finding to lineage and mints a row.

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vulture/backend/internal/model"
)

const (
	cidKeyFile   = "app/keys.go"
	cidNoiseFile = "app/noise.go"
)

// cidFinding is one deterministic cbom finding of the agent wire.
type cidFinding struct {
	checkID, title, category, severity, description, file string
}

// cidKey is the key finding with the line's own identity (D36).
func cidKey(severity, description string) cidFinding {
	return cidFinding{checkID: "cbom.key_establishment.rsa", title: "RSA-2048 key", category: "CWE-326",
		severity: severity, description: description, file: cidKeyFile}
}

// cidInferredKey is the same key with the identity round 3 gave it once a
// signing call was seen elsewhere: the pre-D36 defect.
func cidInferredKey() cidFinding {
	return cidFinding{checkID: "cbom.signature.rsa", title: "RSA-2048 signature", category: "pqc.signature",
		severity: "medium", description: "used for signing", file: cidKeyFile}
}

// cidNoise is reported by every scan. Its "reported" event marks the point at
// which the scan's closure pass over the cbom rows has run.
func cidNoise() cidFinding {
	return cidFinding{checkID: "cbom.hash.md5", title: "MD5 hash", category: "CWE-327",
		severity: "low", description: "d", file: cidNoiseFile}
}

func (f cidFinding) wire(t *testing.T) string {
	t.Helper()
	b, err := json.Marshal(map[string]interface{}{
		"severity": f.severity, "category": f.category, "title": f.title, "description": f.description,
		"file_path": f.file, "line_start": 9, "line_end": 9, "recommendation": "r",
		"provenance": "skill", "check_id": f.checkID,
	})
	if err != nil {
		t.Fatalf("marshal finding: %v", err)
	}
	return string(b)
}

// cidScript is one agent run that reports fs plus the noise finding.
func cidScript(t *testing.T, fs ...cidFinding) []cbomStep {
	t.Helper()
	wires := []string{cidNoise().wire(t)}
	for _, f := range fs {
		wires = append(wires, f.wire(t))
	}
	return cbomPlain(wires, cbomResult(wires, "", "", ""))
}

// cidRow is a lineage row as stored.
type cidRow struct {
	ID, Status, Severity, V1, V2, LatestAudit string
	Ref                                       int
}

type cidHarness struct {
	env *cbomEnv
	sql *sql.DB
}

// cidWriteSource puts a file where the scripted findings point, so the scan's
// scope check finds them on disk.
func cidWriteSource(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(p, []byte("package app\n"), 0o644); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
}

func newCidHarness(t *testing.T, scripts ...[]cbomStep) *cidHarness {
	t.Helper()
	env := newCbomEnv(t, map[string]*cbomAgent{"cbom": newCbomAgent(t, scripts...)})
	dir := cbomSourceDir(t, env)
	for _, f := range []string{cidKeyFile, cidNoiseFile} {
		cidWriteSource(t, filepath.Join(dir, f))
	}
	db, err := sql.Open("sqlite", env.cfg.DBPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("open %s: %v", env.cfg.DBPath, err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return &cidHarness{env: env, sql: db}
}

// rowsAt returns every cbom lineage row whose file_path ends with file, in any
// status (the API listing shows active rows only).
func (h *cidHarness) rowsAt(t *testing.T, file string) []cidRow {
	t.Helper()
	rs, err := h.sql.Query(`SELECT id, COALESCE(ref_number, 0), current_status, COALESCE(severity, ''),
		fingerprint, COALESCE(fingerprint_v2, ''), COALESCE(latest_audit_id, '')
		FROM finding_lineage WHERE agent_type = 'cbom' AND file_path LIKE ? ORDER BY ref_number`, "%"+file)
	if err != nil {
		t.Fatalf("query lineage rows: %v", err)
	}
	defer rs.Close()
	var out []cidRow
	for rs.Next() {
		var r cidRow
		if err := rs.Scan(&r.ID, &r.Ref, &r.Status, &r.Severity, &r.V1, &r.V2, &r.LatestAudit); err != nil {
			t.Fatalf("scan lineage row: %v", err)
		}
		out = append(out, r)
	}
	return out
}

func (h *cidHarness) onlyRow(t *testing.T, file string) cidRow {
	t.Helper()
	rows := h.rowsAt(t, file)
	if len(rows) != 1 {
		t.Fatalf("want exactly one cbom lineage row at %s, got %d: %+v", file, len(rows), rows)
	}
	return rows[0]
}

// scan runs one cbom audit and waits until its lineage pass has run.
func (h *cidHarness) scan(t *testing.T) cbomAuditView {
	t.Helper()
	a := h.env.run(t, "cbom")
	if a.Status != model.AuditStatusCompleted {
		t.Fatalf("audit %s ended %q, want completed", a.ID, a.Status)
	}
	waitFor(t, 10*time.Second, "the lineage pass of "+a.ID, func() bool {
		rows := h.rowsAt(t, cidNoiseFile)
		if len(rows) != 1 {
			return false
		}
		_, events := lineageDetail(t, h.env.addr, rows[0].ID)
		return slicesContain(events, string(model.LineageEventDetected)+"@"+a.ID) ||
			slicesContain(events, string(model.LineageEventReported)+"@"+a.ID)
	})
	return a
}

func (h *cidHarness) triage(t *testing.T, id string, status model.LineageStatus) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"status": string(status)})
	req, err := http.NewRequest(http.MethodPatch, "http://"+h.env.addr+"/api/lineage/"+id, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("build PATCH: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PATCH /api/lineage/%s: %v", id, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH /api/lineage/%s -> %s: status %d", id, status, resp.StatusCode)
	}
}

// auditLineageHas reports whether GET /api/audits/{id}/lineage returns row id.
func (h *cidHarness) auditLineageHas(t *testing.T, auditID, id string) bool {
	t.Helper()
	resp, err := httpGet(h.env.addr, "/api/audits/"+auditID+"/lineage")
	if err != nil {
		t.Fatalf("GET /api/audits/%s/lineage: %v", auditID, err)
	}
	var rows []lineageAPIRow
	readJSON(t, resp, &rows)
	for _, r := range rows {
		if r.ID == id {
			return true
		}
	}
	return false
}

// findingSeverity is the severity of the audit's finding at file.
func findingSeverity(a cbomAuditView, file string) string {
	for _, f := range a.Findings {
		if f.FilePath == file {
			return string(f.Severity)
		}
	}
	return ""
}

// wantSameRow requires that audit a resolved the key finding to row was: one
// row at the key file, same id and ref, status kept, seen by a, returned by
// the audit's lineage read, and never closed as fixed.
func (h *cidHarness) wantSameRow(t *testing.T, was cidRow, a cbomAuditView) cidRow {
	t.Helper()
	now := h.onlyRow(t, cidKeyFile)
	if kept, got := [3]any{was.ID, was.Ref, was.Status}, [3]any{now.ID, now.Ref, now.Status}; kept != got {
		t.Errorf("audit %s: row (id, ref, status) %v became %v", a.ID, kept, got)
	}
	if now.LatestAudit != a.ID {
		t.Errorf("audit %s did not re-find the row (latest_audit_id %q)", a.ID, now.LatestAudit)
	}
	h.wantVisibleNotFixed(t, was.ID, a.ID)
	return now
}

// wantVisibleNotFixed: the audit's lineage read returns the row, and the row's
// timeline has no fixed event.
func (h *cidHarness) wantVisibleNotFixed(t *testing.T, id, auditID string) {
	t.Helper()
	if !h.auditLineageHas(t, auditID, id) {
		t.Errorf("GET /api/audits/%s/lineage does not return row %s", auditID, id)
	}
	if _, events := lineageDetail(t, h.env.addr, id); hasFixedEvent(events) {
		t.Errorf("row %s has a fixed event: %v", id, events)
	}
}

func hasFixedEvent(events []string) bool {
	prefix := string(model.LineageEventFixed) + "@"
	for _, e := range events {
		if len(e) >= len(prefix) && e[:len(prefix)] == prefix {
			return true
		}
	}
	return false
}

// cidSeverityScripts: first seen (and triaged) at medium, then LOWER (low, a
// new description), then HIGHER than the triaged level (high: the evidence
// that lowered it removed).
func cidSeverityScripts(t *testing.T) [][]cbomStep {
	return [][]cbomStep{
		cidScript(t, cidKey("medium", "used for signing (inferred from app/sign.go)")),
		cidScript(t, cidKey("low", "used for signing only, new evidence")),
		cidScript(t, cidKey("high", "use not shown in the code, treated as key establishment")),
	}
}

// (i)
func TestCbomIdentity0110_TriagedRowKeepsIdentityAcrossSeverity(t *testing.T) {
	for _, status := range []model.LineageStatus{model.LineageStatusAcceptedRisk, model.LineageStatusFalsePositive} {
		t.Run(string(status), func(t *testing.T) {
			h := newCidHarness(t, cidSeverityScripts(t)...)
			h.scan(t)
			row := h.onlyRow(t, cidKeyFile)
			h.triage(t, row.ID, status)
			row = h.onlyRow(t, cidKeyFile)
			t.Logf("RECORDED %s: first seen, row severity %q", status, row.Severity)
			for _, step := range []string{"lower (low)", "higher than triaged (high)"} {
				a := h.scan(t)
				now := h.wantSameRow(t, row, a)
				t.Logf("RECORDED %s: re-reported %s: finding severity %q, lineage row severity %q, status %q",
					status, step, findingSeverity(a, cidKeyFile), now.Severity, now.Status)
			}
		})
	}
}

// (ii)
func TestCbomIdentity0110_OpenRowKeepsRefAcrossSeverity(t *testing.T) {
	h := newCidHarness(t, cidSeverityScripts(t)...)
	h.scan(t)
	row := h.onlyRow(t, cidKeyFile)
	for range 2 {
		a := h.scan(t)
		waitFor(t, 10*time.Second, "the reported event of "+a.ID+" on the open row", func() bool {
			_, events := lineageDetail(t, h.env.addr, row.ID)
			return slicesContain(events, string(model.LineageEventReported)+"@"+a.ID)
		})
		h.wantSameRow(t, row, a)
	}
}

// (iii)
func TestCbomIdentity0110_V1OnlyRowStillResolves(t *testing.T) {
	h := newCidHarness(t, cidScript(t, cidKey("high", "d")))
	h.scan(t)
	row := h.onlyRow(t, cidKeyFile)
	if _, err := h.sql.Exec(`UPDATE finding_lineage SET fingerprint_v2 = '' WHERE id = ?`, row.ID); err != nil {
		t.Fatalf("blank fingerprint_v2: %v", err)
	}
	row.V2 = ""
	a := h.scan(t)
	now := h.wantSameRow(t, row, a)
	t.Logf("RECORDED v1-only match: fingerprint_v2 after the re-scan %q (restamped: %t)", now.V2, now.V2 != "")
}

// (iv) CONTROL: documents why D36 exists. The backend keys a finding by its
// check_id / title / category, so an agent that lets an inferred use move
// them makes the same key a new finding.
func TestCbomIdentity0110_InferredIdentityMintsNewRow_Control(t *testing.T) {
	h := newCidHarness(t, cidScript(t, cidKey("high", "d")), cidScript(t, cidInferredKey()))
	h.scan(t)
	old := h.onlyRow(t, cidKeyFile)
	a := h.scan(t)
	rows := h.rowsAt(t, cidKeyFile)
	if len(rows) != 2 {
		t.Fatalf("control: a moved identity must mint a second row, got %d: %+v", len(rows), rows)
	}
	if h.auditLineageHas(t, a.ID, old.ID) {
		t.Errorf("control: audit %s still resolves to the old row %s", a.ID, old.ID)
	}
	status, events := lineageDetail(t, h.env.addr, old.ID)
	t.Logf("RECORDED control: old row VLT-%04d status %q events %v; new row VLT-%04d", old.Ref, status, events, rows[1].Ref)
}
