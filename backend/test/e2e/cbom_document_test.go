//go:build e2e

package e2e

// Feature 0110 §5.12 / §10.6 / §8 (F5, F12, F14): the backend stores the CBOM
// agent's CycloneDX document beside the audit, serves it at
// GET /api/audits/{id}/cbom (as is, or as CSV), keeps the agent's
// pqc_readiness block on the audit row, and keeps the document out of every
// SSE frame, the broadcast history and the replay.
//
// Every agent here is a scripted httptest server that speaks the agent SSE
// wire (agent_start / thinking / finding / result / agent_end). A result line
// is built by string concatenation, never by json.Marshal, so the CycloneDX
// document reaches the backend with the exact bytes the test later expects
// back from /cbom.

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vulture/backend/internal/config"
	"github.com/vulture/backend/internal/model"
	"github.com/vulture/backend/pkg/agentregistry"
	"github.com/vulture/backend/pkg/cbomcsv"
)

const (
	cbomMediaType = "application/vnd.cyclonedx+json"
	// cbomSentinel is in every document this file sends, so a frame or a body
	// that carries any part of a document is found by one substring search.
	cbomSentinel = "urn:uuid:5e171e1a-0110-4cb0-8000-5e171e1a0110"
	// cbomDoc is hand-written: keys out of order, odd spacing and a \u escape,
	// so "the stored bytes as they are" cannot be met by a re-encoding. Every
	// CSV cell it yields that starts with = + - @ must come back guarded.
	cbomDoc = `{"specVersion": "1.6",  "bomFormat":"CycloneDX","serialNumber":"` + cbomSentinel + `",` +
		`"version":1,"metadata":{"component":{"type":"application","name":"café"}},` +
		`"components":[{"type":"library","bom-ref":"lib-1","name":"-evil-lib","version":"1.0"},` +
		`{"type":"cryptographic-asset","bom-ref":"asset-1","name":"=SUM(1+1)",` +
		`"cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"pke","parameterSetIdentifier":"2048"}},` +
		`"evidence":{"occurrences":[{"location":"+src/main.go","line":3,"additionalContext":"owners=@team-crypto"}]},` +
		`"properties":[{"name":"vulture:pqc_class","value":"quantum_vulnerable"},{"name":"vulture:quantum","value":"shor"}]}],` +
		`"dependencies":[{"ref":"lib-1","provides":["asset-1"]}]}`
	// cbomDocB is the document a re-run of the same audit sends.
	cbomDocB = `{"bomFormat":"CycloneDX","specVersion":"1.6","serialNumber":"` + cbomSentinel + `-rerun","version":2,"components":[]}`
	// cbomChaosDoc is what a NON-cbom agent puts under the same key.
	cbomChaosDoc = `{"bomFormat":"CycloneDX","specVersion":"1.6","serialNumber":"urn:uuid:c4a05c4a-05c4-405c-805c-c4a05c4a05c4","components":[]}`
)

// cbomReadiness renders a pqc_readiness block as the agent sends it.
func cbomReadiness(status, document string) string {
	return `{"status":"` + status + `","scope":"full","policy":{"id":"cnsa-2.0","sha256":"ab12"},` +
		`"in_scope_total":1,"ready":0,"not_ready":1,"counts":{"quantum_vulnerable":1},` +
		`"incomplete_sources":[],"incomplete_sources_total":0,"document":"` + document + `"}`
}

// cbomFinding is one deterministic finding row of the agent wire.
func cbomFinding(t *testing.T, title, file string, line int) string {
	t.Helper()
	b, err := json.Marshal(map[string]interface{}{
		"severity": "high", "category": "CWE-327", "title": title, "description": "d",
		"file_path": file, "line_start": line, "line_end": line, "recommendation": "r",
		"provenance": "skill", "check_id": "cbom.quantum_vulnerable." + strings.ToLower(strings.ReplaceAll(title, " ", "_")),
	})
	if err != nil {
		t.Fatalf("marshal finding: %v", err)
	}
	return string(b)
}

// cbomResult builds a result payload by concatenation. An empty readiness
// leaves the key out; an empty doc sends `"cbom_document":null`, as the agent
// does when no document was built or it was dropped for size. A failed or
// partial readiness carries score 0 (D8); the score lives only in `score`,
// never in the block (§5.10).
func cbomResult(findings []string, readiness, doc, extra string) string {
	score := "40"
	if strings.Contains(readiness, `"status":"failed"`) || strings.Contains(readiness, `"status":"partial"`) {
		score = "0"
	}
	var b strings.Builder
	b.WriteString(`{"findings":[` + strings.Join(findings, ",") + `],"score":` + score + `,"summary":"cbom-live-marker"`)
	if readiness != "" {
		b.WriteString(`,"pqc_readiness":` + readiness)
		if doc == "" {
			doc = "null"
		}
		b.WriteString(`,"cbom_document":` + doc)
	}
	if extra != "" {
		b.WriteString("," + extra)
	}
	b.WriteString("}")
	return b.String()
}

// ── scripted agents ──────────────────────────────────────────────────────────

// cbomStep writes part of one agent /run answer.
type cbomStep func(w http.ResponseWriter, f http.Flusher, r *http.Request)

func cbomFrame(event, data string) cbomStep {
	return func(w http.ResponseWriter, f http.Flusher, _ *http.Request) { writeSSE(w, f, event, data) }
}

// cbomPlain is the full stream of an agent that finishes normally.
func cbomPlain(findings []string, result string) []cbomStep {
	steps := []cbomStep{cbomFrame("agent_start", `{"run_id":"r"}`)}
	for _, f := range findings {
		steps = append(steps, cbomFrame("finding", f))
	}
	return append(steps, cbomFrame("result", result), cbomFrame("agent_end", `{"status":"completed"}`))
}

// cbomAgent answers its i-th /run with scripts[i] (the last one repeats).
type cbomAgent struct {
	mu      sync.Mutex
	scripts [][]cbomStep
	calls   int
	srv     *httptest.Server
}

func newCbomAgent(t *testing.T, scripts ...[]cbomStep) *cbomAgent {
	t.Helper()
	a := &cbomAgent{scripts: scripts}
	a.srv = httptest.NewServer(http.HandlerFunc(a.serve))
	t.Cleanup(a.srv.Close)
	return a
}

func (a *cbomAgent) serve(w http.ResponseWriter, r *http.Request) {
	if !strings.HasSuffix(r.URL.Path, "/run") {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = io.Copy(io.Discard, r.Body)
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	f, _ := w.(http.Flusher)
	for _, step := range a.next() {
		step(w, f, r)
	}
}

func (a *cbomAgent) next() []cbomStep {
	a.mu.Lock()
	defer a.mu.Unlock()
	i := min(a.calls, len(a.scripts)-1)
	a.calls++
	return a.scripts[i]
}

func (a *cbomAgent) callCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.calls
}

// ── server and API helpers ───────────────────────────────────────────────────

// cbomEnv is one backend (local mode, SQLite) with scripted agents and one
// local source.
type cbomEnv struct {
	addr, sourceID string
	cfg            *config.Config
	stop           func()
}

func newCbomEnv(t *testing.T, agents map[string]*cbomAgent) *cbomEnv {
	t.Helper()
	cfg := testConfig(t)
	for at, a := range agents {
		cfg.Agents[at] = config.AgentConfig{Name: strings.ToUpper(at), Type: at, URL: a.srv.URL}
	}
	addr, stop := startTestServer(t, cfg)
	t.Cleanup(stop)
	return &cbomEnv{addr: addr, cfg: cfg, stop: stop, sourceID: createDispatchSource(t, addr)}
}

// restart stops this server and starts another on the same database, so the
// new one has no broadcaster for any earlier run (replay is the only path).
func (e *cbomEnv) restart(t *testing.T, mutate func(*config.Config)) string {
	t.Helper()
	e.stop()
	cfg := *e.cfg
	if mutate != nil {
		mutate(&cfg)
	}
	addr, stop := startTestServer(t, &cfg)
	t.Cleanup(stop)
	return addr
}

// start POSTs an audit over the env's source and returns its id.
func (e *cbomEnv) start(t *testing.T, types ...string) string {
	t.Helper()
	resp, err := httpPost(e.addr, "/api/audits", map[string]interface{}{"source_id": e.sourceID, "types": types})
	if err != nil {
		t.Fatalf("POST /api/audits: %v", err)
	}
	var created map[string]interface{}
	readJSON(t, resp, &created)
	id, _ := created["id"].(string)
	if id == "" {
		t.Fatalf("POST /api/audits %v: no id in %v", types, created)
	}
	return id
}

// run starts an audit and waits for its terminal state.
func (e *cbomEnv) run(t *testing.T, types ...string) cbomAuditView {
	t.Helper()
	id := e.start(t, types...)
	pollAuditStatus(t, e.addr, id, 15*time.Second)
	return cbomGetAudit(t, e.addr, id, "")
}

// cbomAuditView is the subset of GET /api/audits/{id} these tests read, plus
// the raw body.
type cbomAuditView struct {
	ID             string            `json:"id"`
	Status         model.AuditStatus `json:"status"`
	DegradedReason string            `json:"degraded_reason"`
	CancelReason   string            `json:"cancel_reason"`
	Scores         map[string]int    `json:"scores"`
	Findings       []model.Finding   `json:"findings"`
	PQCReadiness   json.RawMessage   `json:"pqc_readiness"`
	raw            []byte
}

func cbomGetAudit(t *testing.T, addr, id, token string) cbomAuditView {
	t.Helper()
	rep := cbomGET(t, addr, "/api/audits/"+id, token)
	if rep.status != http.StatusOK {
		t.Fatalf("GET /api/audits/%s: status %d body %s", id, rep.status, rep.body)
	}
	var a cbomAuditView
	if err := json.Unmarshal(rep.body, &a); err != nil {
		t.Fatalf("decode audit %s: %v", rep.body, err)
	}
	a.raw = rep.body
	return a
}

type cbomReply struct {
	status int
	header http.Header
	body   []byte
}

func cbomGET(t *testing.T, addr, path, token string) cbomReply {
	t.Helper()
	resp, err := httpGetWithAuth(addr, path, token)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return cbomReply{status: resp.StatusCode, header: resp.Header, body: body}
}

// cbomWantDocument requires /cbom to answer 200 CycloneDX with exactly doc.
func cbomWantDocument(t *testing.T, addr, id, token, doc string) {
	t.Helper()
	rep := cbomGET(t, addr, "/api/audits/"+id+"/cbom", token)
	if rep.status != http.StatusOK {
		t.Errorf("GET /cbom of %s: status %d, want 200; body %.300s", id, rep.status, rep.body)
		return
	}
	if mt, _, err := mime.ParseMediaType(rep.header.Get("Content-Type")); err != nil || mt != cbomMediaType {
		t.Errorf("GET /cbom of %s: Content-Type %q, want %s", id, rep.header.Get("Content-Type"), cbomMediaType)
	}
	if !bytes.Equal(rep.body, []byte(doc)) {
		t.Errorf("GET /cbom of %s: body is not the stored bytes as they are\n got: %.300s\nwant: %.300s", id, rep.body, doc)
	}
}

// cbomWant404 requires /cbom to answer 404 {"error":"no cbom document","reason":reason}.
func cbomWant404(t *testing.T, addr, id, reason string) {
	t.Helper()
	rep := cbomGET(t, addr, "/api/audits/"+id+"/cbom", "")
	if rep.status != http.StatusNotFound {
		t.Errorf("GET /cbom of %s: status %d, want 404 reason %q; body %.300s", id, rep.status, reason, rep.body)
		return
	}
	var body map[string]interface{}
	if err := json.Unmarshal(rep.body, &body); err != nil {
		t.Errorf("GET /cbom of %s: 404 body is not JSON: %s", id, rep.body)
		return
	}
	if body["error"] != "no cbom document" || body["reason"] != reason {
		t.Errorf("GET /cbom of %s: 404 body %s, want error %q and reason %q", id, rep.body, "no cbom document", reason)
	}
}

// cbomJSONEqual compares two JSON texts as values.
func cbomJSONEqual(a, b []byte) bool {
	var va, vb interface{}
	if json.Unmarshal(a, &va) != nil || json.Unmarshal(b, &vb) != nil {
		return false
	}
	return reflect.DeepEqual(va, vb)
}

// cbomWantReadiness requires the audit to carry exactly the readiness block.
func cbomWantReadiness(t *testing.T, a cbomAuditView, want string) {
	t.Helper()
	if !cbomJSONEqual(a.PQCReadiness, []byte(want)) {
		t.Errorf("audit %s: pqc_readiness = %s, want the block as sent %s", a.ID, a.PQCReadiness, want)
	}
}

func cbomWantNoReadiness(t *testing.T, a cbomAuditView) {
	t.Helper()
	if len(a.PQCReadiness) != 0 && string(a.PQCReadiness) != "null" {
		t.Errorf("audit %s: pqc_readiness = %s, want none", a.ID, a.PQCReadiness)
	}
}

func cbomWantStatus(t *testing.T, a cbomAuditView, status model.AuditStatus) {
	t.Helper()
	if a.Status != status {
		t.Fatalf("audit %s ended %q (degraded_reason %q), want %q", a.ID, a.Status, a.DegradedReason, status)
	}
}

// ── SSE helpers ──────────────────────────────────────────────────────────────

// cbomSSEFrame is one frame the backend sent a browser.
type cbomSSEFrame struct {
	Event string
	Data  []byte
}

type cbomFrameBody struct {
	Type      string          `json:"type"`
	AgentType string          `json:"agentType"`
	Snapshot  json.RawMessage `json:"snapshot"`
}

func (f cbomSSEFrame) decode() cbomFrameBody {
	var b cbomFrameBody
	_ = json.Unmarshal(f.Data, &b)
	return b
}

// cbomStream reads the audit's SSE stream to its end. onFrame, when non-nil,
// sees each frame as it arrives; returning true stops the read.
func cbomStream(t *testing.T, addr, id string, onFrame func(cbomSSEFrame) bool) []cbomSSEFrame {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/api/audits/"+id+"/stream", nil)
	if err != nil {
		t.Fatalf("build stream request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET stream: %v", err)
	}
	defer resp.Body.Close()
	return cbomScanFrames(t, resp.Body, onFrame)
}

func cbomScanFrames(t *testing.T, body io.Reader, onFrame func(cbomSSEFrame) bool) []cbomSSEFrame {
	t.Helper()
	sc := bufio.NewScanner(body)
	sc.Buffer(make([]byte, 0, 1<<20), agentregistry.MaxAgentFrameBytes+(1<<20))
	var out []cbomSSEFrame
	var cur cbomSSEFrame
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "event: "):
			cur = cbomSSEFrame{Event: strings.TrimPrefix(line, "event: ")}
		case strings.HasPrefix(line, "data: "):
			cur.Data = []byte(strings.TrimPrefix(line, "data: "))
			out = append(out, cur)
			if onFrame != nil && onFrame(cur) {
				return out
			}
		}
	}
	return out
}

// cbomWantNoDocumentInFrames fails when any frame carries a document.
func cbomWantNoDocumentInFrames(t *testing.T, what string, frames []cbomSSEFrame) {
	t.Helper()
	for _, f := range frames {
		if bytes.Contains(f.Data, []byte("cbom_document")) || bytes.Contains(f.Data, []byte(cbomSentinel)) {
			t.Errorf("%s: frame %s carries the CBOM document: %.300s", what, f.Event, f.Data)
		}
	}
}

// cbomSnapshotReadiness returns the pqc_readiness of the cbom StateSnapshot
// frames (the last one that carries it), or nil.
func cbomSnapshotReadiness(frames []cbomSSEFrame) json.RawMessage {
	var got json.RawMessage
	for _, f := range frames {
		b := f.decode()
		if b.Type != string(model.EventStateSnapshot) || b.AgentType != "cbom" {
			continue
		}
		var snap struct {
			PQCReadiness json.RawMessage `json:"pqc_readiness"`
		}
		if json.Unmarshal(b.Snapshot, &snap) == nil && len(snap.PQCReadiness) > 0 {
			got = snap.PQCReadiness
		}
	}
	return got
}

func isCbomSnapshot(f cbomSSEFrame) bool {
	b := f.decode()
	return b.Type == string(model.EventStateSnapshot) && b.AgentType == "cbom"
}

// ── tests ────────────────────────────────────────────────────────────────────

// Store and get: the document comes back as the stored bytes, the readiness
// block round-trips on GET /api/audits/{id}, and the audit JSON itself never
// carries the document.
func TestCbomDocument_StoreAndGet(t *testing.T) {
	readiness := cbomReadiness("complete", "included")
	agent := newCbomAgent(t, cbomPlain(nil, cbomResult([]string{cbomFinding(t, "RSA key", "src/main.go", 3)}, readiness, cbomDoc, "")))
	env := newCbomEnv(t, map[string]*cbomAgent{"cbom": agent})

	a := env.run(t, "cbom")
	cbomWantStatus(t, a, model.AuditStatusCompleted)
	if len(a.Findings) != 1 {
		t.Errorf("audit %s: %d findings, want the 1 the agent sent", a.ID, len(a.Findings))
	}
	cbomWantDocument(t, env.addr, a.ID, "", cbomDoc)
	cbomWantReadiness(t, a, readiness)
	// [V] the audit JSON never carries the document.
	if bytes.Contains(a.raw, []byte(cbomSentinel)) || bytes.Contains(a.raw, []byte("cbom_document")) {
		t.Errorf("GET /api/audits/%s carries the document; it is served only by /cbom: %.300s", a.ID, a.raw)
	}
}

// A re-run of the same audit id overwrites the (audit, cbom, cbom) row. [V]
// There is no HTTP re-run route, so the second run is the lazy dispatch of a server
// restarted with VULTURE_AUDIT_AUTODISPATCH=false over the audit set back to
// pending.
func TestCbomDocument_RerunOverwritesSameKey(t *testing.T) {
	readiness := cbomReadiness("complete", "included")
	agent := newCbomAgent(t,
		cbomPlain(nil, cbomResult(nil, readiness, cbomDoc, "")),
		cbomPlain(nil, cbomResult(nil, readiness, cbomDocB, "")))
	env := newCbomEnv(t, map[string]*cbomAgent{"cbom": agent})

	a := env.run(t, "cbom")
	cbomWantStatus(t, a, model.AuditStatusCompleted)
	cbomWantDocument(t, env.addr, a.ID, "", cbomDoc)

	t.Setenv("VULTURE_AUDIT_AUTODISPATCH", "false")
	cbomSetPending(t, env.cfg.DBPath, a.ID)
	addr := env.restart(t, nil)
	cbomStream(t, addr, a.ID, nil) // the lazy dispatch: runs the audit again
	pollAuditStatus(t, addr, a.ID, 15*time.Second)
	if n := agent.callCount(); n != 2 {
		t.Fatalf("the cbom agent was called %d times, want 2 (one per run of audit %s)", n, a.ID)
	}
	cbomWantDocument(t, addr, a.ID, "", cbomDocB)
}

func cbomSetPending(t *testing.T, dbPath, id string) {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("open %s: %v", dbPath, err)
	}
	defer db.Close()
	res, err := db.Exec(`UPDATE audits SET status = 'pending' WHERE id = ?`, id)
	if err != nil {
		t.Fatalf("reset audit %s to pending: %v", id, err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("reset audit %s to pending: %d rows, want 1", id, n)
	}
}

// 404 not_requested: no cbom in the audit's types.
func TestCbomDocument_404NotRequested(t *testing.T) {
	chaos := newCbomAgent(t, cbomPlain(nil, cbomResult(nil, "", "", "")))
	env := newCbomEnv(t, map[string]*cbomAgent{"chaos": chaos})
	a := env.run(t, "chaos")
	cbomWantStatus(t, a, model.AuditStatusCompleted)
	cbomWant404(t, env.addr, a.ID, "not_requested")
}

// 404 not_built, a run that failed before a document existed: an ERROR line,
// no finding, readiness `failed` with document `not_built`. The audit fails;
// D8: the block is still stored. (F1 proper, which still sends a document, is
// TestCbomDocument_FailedRunStoresDocument.)
func TestCbomDocument_404NotBuiltOnFailedRun(t *testing.T) {
	readiness := cbomReadiness("failed", "not_built")
	steps := []cbomStep{
		cbomFrame("agent_start", `{"run_id":"r"}`),
		cbomFrame("thinking", `{"content":"ERROR: cbom inventory failed: ValueError"}`),
		cbomFrame("result", cbomResult(nil, readiness, "", `"scan_truncated":true,"degraded_reason":"cbom inventory failed: ValueError"`)),
		cbomFrame("agent_end", `{"status":"completed"}`),
	}
	env := newCbomEnv(t, map[string]*cbomAgent{"cbom": newCbomAgent(t, steps)})
	a := env.run(t, "cbom")
	cbomWantStatus(t, a, model.AuditStatusFailed)
	cbomWant404(t, env.addr, a.ID, "not_built")
	cbomWantReadiness(t, a, readiness)
}

// 404 not_built, partial run (F4: the runner deadline hit before the skill
// returned): findings so far, readiness `partial` with no document yet.
func TestCbomDocument_404NotBuiltOnPartialRun(t *testing.T) {
	readiness := cbomReadiness("partial", "not_built")
	result := cbomResult([]string{cbomFinding(t, "RSA key", "src/main.go", 3)}, readiness, "",
		`"scan_truncated":true,"degraded_reason":"cbom inventory incomplete: deadline"`)
	env := newCbomEnv(t, map[string]*cbomAgent{"cbom": newCbomAgent(t, cbomPlain(nil, result))})
	a := env.run(t, "cbom")
	cbomWantStatus(t, a, model.AuditStatusCompleted)
	cbomWant404(t, env.addr, a.ID, "not_built")
	cbomWantReadiness(t, a, readiness)
}

// F1 / D8: the inventory failed, the agent still sends a document whose
// compositions say incomplete, an ERROR line and no finding. The audit fails,
// and the document and the failed block are stored all the same: storage is
// never on the success path only.
func TestCbomDocument_FailedRunStoresDocument(t *testing.T) {
	readiness := cbomReadiness("failed", "included")
	steps := []cbomStep{
		cbomFrame("agent_start", `{"run_id":"r"}`),
		cbomFrame("thinking", `{"content":"ERROR: cbom inventory failed: ValueError"}`),
		cbomFrame("result", cbomResult(nil, readiness, cbomDoc, `"scan_truncated":true,"degraded_reason":"cbom inventory failed: ValueError"`)),
		cbomFrame("agent_end", `{"status":"completed"}`),
	}
	env := newCbomEnv(t, map[string]*cbomAgent{"cbom": newCbomAgent(t, steps)})
	a := env.run(t, "cbom")
	cbomWantStatus(t, a, model.AuditStatusFailed)
	cbomWantReadiness(t, a, readiness)
	cbomWantDocument(t, env.addr, a.ID, "", cbomDoc)
}

// 404 dropped_for_size (F13): the agent dropped the document; findings kept.
func TestCbomDocument_404DroppedForSize(t *testing.T) {
	readiness := cbomReadiness("complete", "dropped_for_size")
	result := cbomResult([]string{cbomFinding(t, "RSA key", "src/main.go", 3)}, readiness, "", "")
	env := newCbomEnv(t, map[string]*cbomAgent{"cbom": newCbomAgent(t, cbomPlain(nil, result))})
	a := env.run(t, "cbom")
	cbomWantStatus(t, a, model.AuditStatusCompleted)
	if len(a.Findings) != 1 {
		t.Errorf("audit %s: %d findings, want the 1 the agent sent", a.ID, len(a.Findings))
	}
	cbomWant404(t, env.addr, a.ID, "dropped_for_size")
	cbomWantReadiness(t, a, readiness)
}

// F14 / 404 not_stored: the document insert fails ([V] a SQLite trigger
// refuses every write to audit_documents; the request-id log line is not
// checked, the run is in the background). The audit still completes, says why in
// degraded_reason, its readiness reads document=not_stored, and no finding is
// lost.
func TestCbomDocument_InsertFailureCompletesDegraded(t *testing.T) {
	readiness := cbomReadiness("complete", "included")
	findings := []string{cbomFinding(t, "RSA key", "src/main.go", 3), cbomFinding(t, "ECDH exchange", "src/tls.go", 9)}
	env := newCbomEnv(t, map[string]*cbomAgent{"cbom": newCbomAgent(t, cbomPlain(nil, cbomResult(findings, readiness, cbomDoc, "")))})
	cbomBreakDocumentWrites(t, env.cfg.DBPath)

	a := env.run(t, "cbom")
	cbomWantStatus(t, a, model.AuditStatusCompleted)
	if !strings.Contains(a.DegradedReason, "cbom document not stored") {
		t.Errorf("audit %s: degraded_reason %q, want it to contain %q", a.ID, a.DegradedReason, "cbom document not stored")
	}
	if len(a.Findings) != len(findings) {
		t.Errorf("audit %s: %d findings persisted, want all %d", a.ID, len(a.Findings), len(findings))
	}
	// [V] the block as sent, with only `document` changed.
	want := strings.Replace(readiness, `"document":"included"`, `"document":"not_stored"`, 1)
	cbomWantReadiness(t, a, want)
	cbomWant404(t, env.addr, a.ID, "not_stored")
}

// cbomBreakDocumentWrites makes every insert or update of audit_documents
// fail, while reads keep working (a renamed table would also break the read).
func cbomBreakDocumentWrites(t *testing.T, dbPath string) {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("open %s: %v", dbPath, err)
	}
	defer db.Close()
	for _, stmt := range []string{
		`CREATE TRIGGER cbom_doc_insert_fails BEFORE INSERT ON audit_documents BEGIN SELECT RAISE(ABORT, 'injected document insert failure'); END`,
		`CREATE TRIGGER cbom_doc_update_fails BEFORE UPDATE ON audit_documents BEGIN SELECT RAISE(ABORT, 'injected document update failure'); END`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("install the audit_documents write fault (%s): %v", stmt, err)
		}
	}
}

// Only the agent the BACKEND calls cbom may write the audit's document and
// readiness. A chaos result carrying both keys is ignored: alone (not
// requested), beside a cbom agent that sent neither (not built), and beside a
// cbom agent that sent its own (the cbom agent's are kept).
func TestCbomDocument_NonCbomAgentKeysIgnored(t *testing.T) {
	chaosReadiness := cbomReadiness("complete", "included")
	chaosResult := cbomResult(nil, chaosReadiness, cbomChaosDoc, "")
	cbomReady := cbomReadiness("partial", "included")

	t.Run("chaos alone", func(t *testing.T) {
		env := newCbomEnv(t, map[string]*cbomAgent{"chaos": newCbomAgent(t, cbomPlain(nil, chaosResult))})
		a := env.run(t, "chaos")
		cbomWantStatus(t, a, model.AuditStatusCompleted)
		cbomWantNoReadiness(t, a)
		cbomWant404(t, env.addr, a.ID, "not_requested")
	})
	t.Run("beside a cbom agent that sent neither key", func(t *testing.T) {
		env := newCbomEnv(t, map[string]*cbomAgent{
			"chaos": newCbomAgent(t, cbomPlain(nil, chaosResult)),
			"cbom":  newCbomAgent(t, cbomPlain(nil, cbomResult(nil, "", "", ""))),
		})
		a := env.run(t, "chaos", "cbom")
		cbomWantStatus(t, a, model.AuditStatusCompleted)
		cbomWantNoReadiness(t, a)
		cbomWant404(t, env.addr, a.ID, "not_built")
	})
	t.Run("beside a cbom agent that sent its own", func(t *testing.T) {
		env := newCbomEnv(t, map[string]*cbomAgent{
			"chaos": newCbomAgent(t, cbomPlain(nil, chaosResult)),
			"cbom":  newCbomAgent(t, cbomPlain(nil, cbomResult(nil, cbomReady, cbomDoc, ""))),
		})
		a := env.run(t, "chaos", "cbom")
		cbomWantStatus(t, a, model.AuditStatusCompleted)
		cbomWantReadiness(t, a, cbomReady)
		cbomWantDocument(t, env.addr, a.ID, "", cbomDoc)
	})
}

// ?format=csv: the document rendered by backend/pkg/cbomcsv (D7), as a
// download, with every formula-leading cell guarded.
func TestCbomDocument_CSVDownload(t *testing.T) {
	result := cbomResult(nil, cbomReadiness("complete", "included"), cbomDoc, "")
	env := newCbomEnv(t, map[string]*cbomAgent{"cbom": newCbomAgent(t, cbomPlain(nil, result))})
	a := env.run(t, "cbom")
	cbomWantStatus(t, a, model.AuditStatusCompleted)

	rep := cbomGET(t, env.addr, "/api/audits/"+a.ID+"/cbom?format=csv", "")
	if rep.status != http.StatusOK {
		t.Fatalf("GET /cbom?format=csv: status %d, want 200; body %.300s", rep.status, rep.body)
	}
	if got := rep.header.Get("Content-Type"); got != "text/csv; charset=utf-8" {
		t.Errorf("Content-Type = %q, want %q", got, "text/csv; charset=utf-8")
	}
	wantCD := `attachment; filename="vulture-cbom-` + a.ID + `.csv"`
	if got := rep.header.Get("Content-Disposition"); got != wantCD {
		t.Errorf("Content-Disposition = %q, want %q", got, wantCD)
	}
	var want bytes.Buffer
	if err := cbomcsv.Write(&want, []byte(cbomDoc)); err != nil {
		t.Fatalf("cbomcsv.Write on the fixture: %v", err)
	}
	if !bytes.Equal(rep.body, want.Bytes()) {
		t.Errorf("CSV body is not cbomcsv.Write of the stored document\n got: %s\nwant: %s", rep.body, want.Bytes())
	}
	cbomWantGuardedRow(t, rep.body)
}

// cbomWantGuardedRow checks the fixture's one row: =, +, - and @ cells all
// start with a single quote.
func cbomWantGuardedRow(t *testing.T, body []byte) {
	t.Helper()
	rows, err := csv.NewReader(bytes.NewReader(body)).ReadAll()
	if err != nil {
		t.Fatalf("parse CSV: %v", err)
	}
	if len(rows) != 2 || !reflect.DeepEqual(rows[0], cbomcsv.Header) {
		t.Fatalf("CSV rows = %q, want the header and one row", rows)
	}
	want := []string{"'=SUM(1+1)", "pke", "quantum_vulnerable", "shor", "2048",
		"'+src/main.go", "3", "'-evil-lib", "1.0", "'@team-crypto"}
	if !reflect.DeepEqual(rows[1], want) {
		t.Errorf("CSV row = %q, want %q", rows[1], want)
	}
}

// Any other format is a 400 with a literal message. [V] the same text for
// every unknown value, never echoing it (the design gives no text).
func TestCbomDocument_UnknownFormatIs400Literal(t *testing.T) {
	result := cbomResult(nil, cbomReadiness("complete", "included"), cbomDoc, "")
	env := newCbomEnv(t, map[string]*cbomAgent{"cbom": newCbomAgent(t, cbomPlain(nil, result))})
	a := env.run(t, "cbom")

	var msgs []string
	for _, format := range []string{"xml", "%3Cscript%3Ezz9", "CSVX"} {
		rep := cbomGET(t, env.addr, "/api/audits/"+a.ID+"/cbom?format="+format, "")
		if rep.status != http.StatusBadRequest {
			t.Errorf("format=%s: status %d, want 400; body %.300s", format, rep.status, rep.body)
			continue
		}
		var body struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(rep.body, &body) != nil || body.Error == "" {
			t.Errorf("format=%s: 400 body has no error text: %s", format, rep.body)
			continue
		}
		for _, echo := range []string{"xml", "script", "zz9", "CSVX"} {
			if bytes.Contains(rep.body, []byte(echo)) {
				t.Errorf("format=%s: 400 body echoes the caller's value %q: %s", format, echo, rep.body)
			}
		}
		msgs = append(msgs, body.Error)
	}
	for _, m := range msgs[min(1, len(msgs)):] {
		if m != msgs[0] {
			t.Errorf("unknown formats got different messages %q and %q; want one literal", msgs[0], m)
		}
	}
}

// Live: a client attached while the run is going sees the cbom snapshot with
// its readiness and never the document.
func TestCbomDocument_LiveFramesCarryNoDocument(t *testing.T) {
	readiness := cbomReadiness("complete", "included")
	release := make(chan struct{})
	steps := []cbomStep{
		cbomFrame("agent_start", `{"run_id":"r"}`),
		func(http.ResponseWriter, http.Flusher, *http.Request) { <-release },
	}
	steps = append(steps, cbomPlain(nil, cbomResult([]string{cbomFinding(t, "RSA key", "src/main.go", 3)}, readiness, cbomDoc, ""))[1:]...)
	agent := newCbomAgent(t, steps)
	env := newCbomEnv(t, map[string]*cbomAgent{"cbom": agent})

	var once sync.Once
	letFinish := func() { once.Do(func() { close(release) }) }
	t.Cleanup(letFinish) // never leave the agent blocked if the test stops early
	id := env.start(t, "cbom")
	waitFor(t, 10*time.Second, "the cbom agent called", func() bool { return agent.callCount() == 1 })
	frames := cbomStream(t, env.addr, id, func(cbomSSEFrame) bool {
		letFinish() // attached mid-run: let the agent finish
		return false
	})
	pollAuditStatus(t, env.addr, id, 15*time.Second)

	if !cbomHasFrame(frames, isCbomSnapshot) {
		t.Fatalf("the live stream has no cbom StateSnapshot; frames=%d", len(frames))
	}
	cbomWantNoDocumentInFrames(t, "live stream", frames)
	if got := cbomSnapshotReadiness(frames); !cbomJSONEqual(got, []byte(readiness)) {
		t.Errorf("live cbom snapshot pqc_readiness = %s, want %s", got, readiness)
	}
}

func cbomHasFrame(frames []cbomSSEFrame, pred func(cbomSSEFrame) bool) bool {
	for _, f := range frames {
		if pred(f) {
			return true
		}
	}
	return false
}

// Replay: a server with no broadcaster for the run synthesizes the stream from
// the stored audit. It re-sends the stored readiness in a cbom snapshot and
// never the document.
func TestCbomDocument_ReplayResendsReadinessNotDocument(t *testing.T) {
	readiness := cbomReadiness("complete", "included")
	result := cbomResult([]string{cbomFinding(t, "RSA key", "src/main.go", 3)}, readiness, cbomDoc, "")
	env := newCbomEnv(t, map[string]*cbomAgent{"cbom": newCbomAgent(t, cbomPlain(nil, result))})
	a := env.run(t, "cbom")
	cbomWantStatus(t, a, model.AuditStatusCompleted)

	addr := env.restart(t, nil)
	frames := cbomStream(t, addr, a.ID, nil)
	if cbomHasFrame(frames, func(f cbomSSEFrame) bool { return bytes.Contains(f.Data, []byte("cbom-live-marker")) }) {
		t.Fatalf("the restarted server served the live history, not the replay; the test proves nothing")
	}
	if !cbomHasFrame(frames, isCbomSnapshot) {
		t.Fatalf("the replay has no cbom StateSnapshot; frames=%d", len(frames))
	}
	cbomWantNoDocumentInFrames(t, "replay", frames)
	if got := cbomSnapshotReadiness(frames); !cbomJSONEqual(got, []byte(readiness)) {
		t.Errorf("replayed cbom snapshot pqc_readiness = %s, want the stored %s", got, readiness)
	}
}

// The broadcast history is bounded in bytes; the document must not count
// against it. With a 256 KB budget and a ~1 MB document, a counted document
// would evict every earlier frame (and itself) from the history a late client
// is given.
func TestCbomDocument_BroadcastBytesExcludeDocument(t *testing.T) {
	const budget = 256 << 10
	t.Setenv("VULTURE_AUDIT_BROADCAST_HISTORY_BYTES", fmt.Sprint(budget))
	bigDoc := `{"bomFormat":"CycloneDX","specVersion":"1.6","serialNumber":"` + cbomSentinel + `",` +
		`"components":[],"properties":[{"name":"pad","value":"` + strings.Repeat("p", 1<<20) + `"}]}`
	steps := []cbomStep{cbomFrame("agent_start", `{"run_id":"r"}`)}
	for i := 0; i < 3; i++ {
		steps = append(steps, cbomFrame("thinking", fmt.Sprintf(`{"content":"early-frame-marker-%d"}`, i)))
	}
	steps = append(steps, cbomPlain(nil, cbomResult(nil, cbomReadiness("complete", "included"), bigDoc, ""))[1:]...)
	env := newCbomEnv(t, map[string]*cbomAgent{"cbom": newCbomAgent(t, steps)})

	a := env.run(t, "cbom")
	cbomWantStatus(t, a, model.AuditStatusCompleted)
	cbomWantDocument(t, env.addr, a.ID, "", bigDoc)

	// Within the broadcast TTL: the late client gets the run's real history.
	frames := cbomStream(t, env.addr, a.ID, nil)
	total := 0
	for _, f := range frames {
		total += len(f.Data)
	}
	for i := 0; i < 3; i++ {
		marker := []byte(fmt.Sprintf("early-frame-marker-%d", i))
		if !cbomHasFrame(frames, func(f cbomSSEFrame) bool { return bytes.Contains(f.Data, marker) }) {
			t.Errorf("history lost %s: the document was counted against the %d-byte budget", marker, budget)
		}
	}
	if !cbomHasFrame(frames, isCbomSnapshot) {
		t.Errorf("history has no cbom StateSnapshot")
	}
	if total >= budget {
		t.Errorf("history served %d bytes, want under the %d-byte budget without the document", total, budget)
	}
	cbomWantNoDocumentInFrames(t, "broadcast history", frames)
}

// F5: a run cancelled after the cbom result arrived is failed with a
// cancel_reason, its scores dropped, and its readiness kept as sent.
func TestCbomDocument_CancelledRunKeepsReadinessDropsScores(t *testing.T) {
	boundProxyTimeout(t)
	readiness := cbomReadiness("complete", "included")
	steps := cbomPlain([]string{cbomFinding(t, "RSA key", "src/main.go", 3)},
		cbomResult([]string{cbomFinding(t, "RSA key", "src/main.go", 3)}, readiness, cbomDoc, ""))
	steps = append(steps[:len(steps)-1], func(_ http.ResponseWriter, _ http.Flusher, r *http.Request) { <-r.Context().Done() })
	env := newCbomEnv(t, map[string]*cbomAgent{"cbom": newCbomAgent(t, steps)})

	id := env.start(t, "cbom")
	cbomStream(t, env.addr, id, isCbomSnapshot) // the reducer has taken the result
	if code := postCancel(t, env.addr, id); code != http.StatusAccepted {
		t.Fatalf("POST cancel: %d, want 202", code)
	}
	pollAuditStatus(t, env.addr, id, 15*time.Second)
	a := cbomGetAudit(t, env.addr, id, "")

	cbomWantStatus(t, a, model.AuditStatusFailed)
	if a.CancelReason == "" {
		t.Errorf("audit %s: no cancel_reason on a cancelled run", id)
	}
	if len(a.Scores) != 0 {
		t.Errorf("audit %s: scores %v kept on a cancelled run, want none", id, a.Scores)
	}
	if len(a.Findings) == 0 {
		t.Errorf("audit %s: the streamed finding was lost on cancel", id)
	}
	cbomWantReadiness(t, a, readiness)
}

// F12: the cbom result line is over MaxAgentFrameBytes. [V] the status
// `completed` is what today's drain gives (§8 F12 defers to the code). The proxy's scanner
// gives up on the line, so the agent sends no snapshot, no score and no
// agent_end the backend reads; the finding it streamed is kept by the delta
// rescue. That finding is the agent's report (missingRequestedAgents), and the
// proxy's notice carries no "ERROR:", so the existing drain completes the
// audit. Lineage treats the run as no-result and closes nothing; the readiness
// and the document are lost: /cbom 404 not_built.
func TestCbomDocument_OversizedResultLine(t *testing.T) {
	fA := cbomFinding(t, "RSA key", "src/main.go", 3)
	fB := cbomFinding(t, "ECDH exchange", "src/tls.go", 9)
	readiness := cbomReadiness("complete", "included")
	huge := `{"findings":[` + fA + `],"score":40,"pqc_readiness":` + readiness +
		`,"cbom_document":{"bomFormat":"CycloneDX","specVersion":"1.6","pad":"` +
		strings.Repeat("x", agentregistry.MaxAgentFrameBytes) + `"}}`
	run2 := []cbomStep{
		cbomFrame("agent_start", `{"run_id":"r"}`),
		cbomFrame("finding", fA),
		cbomFrame("result", huge),
		cbomFrame("agent_end", `{"status":"completed"}`),
	}
	agent := newCbomAgent(t, cbomPlain(nil, cbomResult([]string{fA, fB}, readiness, cbomDoc, "")), run2)
	env := newCbomEnv(t, map[string]*cbomAgent{"cbom": agent})
	dir := cbomSourceDir(t, env)

	first := env.run(t, "cbom")
	cbomWantStatus(t, first, model.AuditStatusCompleted)
	rows := waitForLineage(t, env.addr, dir, "two cbom lineage rows", func(r map[string]lineageAPIRow) bool {
		_, n := rowOfAgent(r, "cbom")
		return n == 2
	})

	a := env.run(t, "cbom")
	cbomWantStatus(t, a, model.AuditStatusCompleted)
	if len(a.Findings) != 1 || a.Findings[0].Title != "RSA key" {
		t.Errorf("audit %s: findings %+v, want the one streamed finding rescued", a.ID, a.Findings)
	}
	cbomWantNoReadiness(t, a)
	cbomWant404(t, env.addr, a.ID, "not_built")
	cbomWantNothingClosed(t, env.addr, rows, a.ID)
}

// cbomSourceDir returns the path of the env's source.
func cbomSourceDir(t *testing.T, env *cbomEnv) string {
	t.Helper()
	resp, err := httpGet(env.addr, "/api/sources/"+env.sourceID)
	if err != nil {
		t.Fatalf("GET source: %v", err)
	}
	var src struct {
		Path string `json:"path"`
	}
	readJSON(t, resp, &src)
	if src.Path == "" {
		t.Fatalf("source %s has no path", env.sourceID)
	}
	return src.Path
}

// cbomWantNothingClosed waits until the no-result run's lineage pass has
// recorded scope_unknown on the row it did not report, then requires every
// cbom row still open and none fixed by that run.
func cbomWantNothingClosed(t *testing.T, addr string, rows map[string]lineageAPIRow, auditID string) {
	t.Helper()
	passed := string(model.LineageEventScopeUnknown) + "@" + auditID
	waitFor(t, 10*time.Second, "the no-result run's lineage pass", func() bool {
		for id, r := range rows {
			if r.AgentType != "cbom" {
				continue
			}
			if _, events := lineageDetail(t, addr, id); slicesContain(events, passed) {
				return true
			}
		}
		return false
	})
	for id, r := range rows {
		if r.AgentType != "cbom" {
			continue
		}
		status, events := lineageDetail(t, addr, id)
		if status != string(model.LineageStatusOpen) || slicesContain(events, string(model.LineageEventFixed)+"@"+auditID) {
			t.Errorf("lineage row %s: status %q events %v; a no-result run must close nothing", id, status, events)
		}
	}
}

func slicesContain(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// ── authorization and read-only ──────────────────────────────────────────────

// /cbom has the authorization of GET /api/audits/{id}: no credential is a
// 401, and another non-admin user gets whatever status the audit read gives.
// [V] today that read has no owner check, so the other user gets 200 and the
// document.
func TestCbomDocument_Authorization(t *testing.T) {
	agent := newCbomAgent(t, cbomPlain(nil, cbomResult(nil, cbomReadiness("complete", "included"), cbomDoc, "")))
	cfg, dbPath := ciTestConfig(t)
	cfg.Agents["cbom"] = config.AgentConfig{Name: "CBOM", Type: "cbom", URL: agent.srv.URL}
	addr, stop := startTestServer(t, cfg)
	t.Cleanup(stop)
	owner := registerAndLogin(t, addr, dbPath, "owner@example.test", "owner-password-1", true)
	other := registerAndLogin(t, addr, dbPath, "other@example.test", "other-password-1", false)

	id := cbomAuthedAudit(t, addr, owner)
	cbomWantDocument(t, addr, id, owner, cbomDoc)

	if rep := cbomGET(t, addr, "/api/audits/"+id+"/cbom", ""); rep.status != http.StatusUnauthorized {
		t.Errorf("GET /cbom with no credential: status %d, want 401", rep.status)
	}
	auditRead := cbomGET(t, addr, "/api/audits/"+id, other).status
	cbomRead := cbomGET(t, addr, "/api/audits/"+id+"/cbom", other)
	if cbomRead.status != auditRead {
		t.Errorf("another non-admin user: /cbom status %d, GET /api/audits/{id} status %d; want the same", cbomRead.status, auditRead)
	}
	if auditRead == http.StatusOK && !bytes.Equal(cbomRead.body, []byte(cbomDoc)) {
		t.Errorf("another user who may read the audit got a /cbom body that is not the document: %.300s", cbomRead.body)
	}
}

// cbomAuthedAudit creates a source and a cbom audit with token and waits for
// it to complete.
func cbomAuthedAudit(t *testing.T, addr, token string) string {
	t.Helper()
	resp, err := httpPostWithAuth(addr, "/api/sources", token, map[string]string{"type": "local", "path": createTestSourceDir(t)})
	if err != nil {
		t.Fatalf("POST /api/sources: %v", err)
	}
	var src map[string]interface{}
	readJSON(t, resp, &src)
	sourceID, _ := src["id"].(string)
	resp, err = httpPostWithAuth(addr, "/api/audits", token, map[string]interface{}{"source_id": sourceID, "types": []string{"cbom"}})
	if err != nil {
		t.Fatalf("POST /api/audits: %v", err)
	}
	var created map[string]interface{}
	readJSON(t, resp, &created)
	id, _ := created["id"].(string)
	if id == "" {
		t.Fatalf("no audit id: source %v audit %v", src, created)
	}
	waitFor(t, 15*time.Second, "audit "+id+" completed", func() bool {
		var a map[string]interface{}
		rep := cbomGET(t, addr, "/api/audits/"+id, token)
		return json.Unmarshal(rep.body, &a) == nil && a["status"] == string(model.AuditStatusCompleted)
	})
	return id
}

// A read-only viewer over the same database serves /cbom, both forms.
func TestCbomDocument_ReadOnlyServes(t *testing.T) {
	result := cbomResult(nil, cbomReadiness("complete", "included"), cbomDoc, "")
	env := newCbomEnv(t, map[string]*cbomAgent{"cbom": newCbomAgent(t, cbomPlain(nil, result))})
	a := env.run(t, "cbom")
	cbomWantStatus(t, a, model.AuditStatusCompleted)

	addr := env.restart(t, func(c *config.Config) { c.ReadOnly = true })
	cbomWantDocument(t, addr, a.ID, "", cbomDoc)
	if rep := cbomGET(t, addr, "/api/audits/"+a.ID+"/cbom?format=csv", ""); rep.status != http.StatusOK {
		t.Errorf("read-only GET /cbom?format=csv: status %d, want 200; body %.300s", rep.status, rep.body)
	}
}
