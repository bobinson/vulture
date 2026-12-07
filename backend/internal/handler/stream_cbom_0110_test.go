package handler

// Feature 0110 §5.12 (D8, D17), failure modes F5, F14: the drain and the run's
// persistence of a cbom result.
//
//   - Only a result whose BACKEND-assigned agent type is cbom feeds
//     pqc_readiness and the document into DrainResult; the same keys from any
//     other agent are ignored.
//   - The drain takes evt.Document for storage and sets it to nil before
//     sink.Send, so no sink, buffer or history keeps it.
//   - After the drain: (1) upsert the document, (2) set audit.PQCReadiness,
//     (3) persist, which makes the status terminal and saves the column in the
//     same update. A failed upsert logs, marks pqc_readiness.document
//     "not_stored", adds "cbom document not stored" to degraded_reason and
//     still completes the audit with its findings.
//
// [V] Calls made where the design names no shape:
//   - DrainResult fields PQCReadiness json.RawMessage and CbomDocument
//     json.RawMessage.
//   - The upsert is AuditService.SaveDocument with AgentType "cbom", Kind
//     "cbom", ContentType "application/vnd.cyclonedx+json".
//   - No upsert when the result carries no document (absent or JSON null),
//     e.g. a document dropped for size; the readiness block is stored as sent.
//   - The replay's synthesized cbom snapshot carries the stored pqc_readiness.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/vulture/backend/internal/agui"
	"github.com/vulture/backend/internal/config"
	"github.com/vulture/backend/internal/model"
)

const (
	docMarker0110 = "cbom-0110-stream-doc-marker"
	readiness0110 = `{"status":"complete","scope":"full","in_scope_total":5,"ready":2,"not_ready":3,"document":"included"}`
)

var cbomDoc0110 = json.RawMessage("{ \"bomFormat\":\"CycloneDX\", \"specVersion\":\"1.6\",\n \"serialNumber\":\"urn:uuid:" + docMarker0110 + "\", \"components\":[] }")

const cbomFinding0110 = `{"title":"RSA-2048 key establishment","severity":"high","category":"CWE-327","file_path":"app/keys.py","line_start":3,"line_end":3,"description":"not quantum safe"}`

func cbomSnapshot0110(readiness string) json.RawMessage {
	s := `{"findings":[` + cbomFinding0110 + `],"score":40,"summary":"cbom"`
	if readiness != "" {
		s += `,"pqc_readiness":` + readiness
	}
	return json.RawMessage(s + `}`)
}

// recordingSink0110 records, at Send time, whether each event still held a
// Document and the encoded frame bytes.
type recordingSink0110 struct {
	mu        sync.Mutex
	withDoc   int
	sent      int
	encoded   [][]byte
	lastTypes []model.AgUIEventType
}

func (s *recordingSink0110) Send(evt *model.AgUIEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent++
	if evt.Document != nil {
		s.withDoc++
	}
	b, _ := agui.EncodeFrame(evt)
	s.encoded = append(s.encoded, b)
	s.lastTypes = append(s.lastTypes, evt.Type)
}

func drain0110(t *testing.T, sink EventSink, evts ...*model.AgUIEvent) DrainResult {
	t.Helper()
	ch := make(chan *model.AgUIEvent, len(evts))
	for _, e := range evts {
		ch <- e
	}
	close(ch)
	return drainResult(ch, "audit-0110", sink)
}

func sameJSON0110(t *testing.T, a, b []byte) bool {
	t.Helper()
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	return reflect.DeepEqual(x, y)
}

func TestDrain_CbomResultFeedsReadinessAndDocument_0110(t *testing.T) {
	sink := &recordingSink0110{}
	res := drain0110(t, sink, &model.AgUIEvent{
		Type: model.EventStateSnapshot, AgentType: "cbom",
		Snapshot: cbomSnapshot0110(readiness0110), Document: cbomDoc0110,
	})
	if !sameJSON0110(t, res.PQCReadiness, []byte(readiness0110)) {
		t.Errorf("DrainResult.PQCReadiness = %s, want %s", res.PQCReadiness, readiness0110)
	}
	if !bytes.Equal(res.CbomDocument, cbomDoc0110) {
		t.Errorf("DrainResult.CbomDocument = %q, want the event's document byte for byte", res.CbomDocument)
	}
	if len(res.Findings) != 1 {
		t.Errorf("findings = %d, want the cbom finding kept", len(res.Findings))
	}
}

func TestDrain_ClearsDocumentBeforeSinkSend_0110(t *testing.T) {
	sink := &recordingSink0110{}
	evt := &model.AgUIEvent{
		Type: model.EventStateSnapshot, AgentType: "cbom",
		Snapshot: cbomSnapshot0110(readiness0110), Document: cbomDoc0110,
	}
	res := drain0110(t, sink,
		&model.AgUIEvent{Type: model.EventStepStarted, AgentType: "cbom", StepName: "CBOM"},
		evt,
		&model.AgUIEvent{Type: model.EventStepFinished, AgentType: "cbom", RunStatus: "completed"},
	)
	if sink.sent != 3 {
		t.Fatalf("sink got %d events, want 3", sink.sent)
	}
	if sink.withDoc != 0 {
		t.Errorf("%d event(s) reached sink.Send still holding a Document; the drain must nil it first", sink.withDoc)
	}
	if evt.Document != nil {
		t.Error("the event kept its Document after the drain; a fan-out sink retains the pointer")
	}
	for _, f := range sink.encoded {
		if bytes.Contains(f, []byte(docMarker0110)) {
			t.Fatalf("an encoded frame carries the document: %s", f)
		}
	}
	if len(res.CbomDocument) == 0 {
		t.Error("clearing the event lost the document for storage")
	}
}

// The same keys from any other agent, and a Document on another agent's
// event, are ignored: the backend-assigned type decides, never the payload.
func TestDrain_IgnoresCbomKeysFromOtherAgents_0110(t *testing.T) {
	sink := &recordingSink0110{}
	forged := `{"findings":[],"score":90,"pqc_readiness":` + readiness0110 + `,"cbom_document":` + string(cbomDoc0110) + `}`
	res := drain0110(t, sink,
		&model.AgUIEvent{Type: model.EventStateSnapshot, AgentType: "cwe", Snapshot: json.RawMessage(forged)},
		&model.AgUIEvent{Type: model.EventStateSnapshot, AgentType: "semgrep",
			Snapshot: json.RawMessage(`{"findings":[],"score":80}`), Document: cbomDoc0110},
	)
	if len(res.PQCReadiness) != 0 {
		t.Errorf("a cwe snapshot's pqc_readiness was taken: %s", res.PQCReadiness)
	}
	if len(res.CbomDocument) != 0 {
		t.Errorf("a non-cbom document was taken for storage: %q", res.CbomDocument)
	}
	if sink.withDoc != 0 {
		t.Error("a non-cbom event reached the sink with its Document")
	}
}

// --- the run: drain, upsert, readiness, persist ---

type cbomRun0110 struct {
	calls    []string
	saved    []*model.AuditDocument
	updates  []model.Audit
	findings []model.Finding
	b        *broadcaster
}

// runCbom0110 runs one audit of the given types through runAudit with a stream
// that sends evts (built by mk with the run's broadcaster), and records every
// SaveDocument and Update call in order.
func runCbom0110(t *testing.T, types []string, saveErr error, mk func(b *broadcaster) []*model.AgUIEvent) *cbomRun0110 {
	t.Helper()
	run := &cbomRun0110{}
	base := &mockAuditService{
		getFn: func(id string) (*model.Audit, error) {
			return &model.Audit{ID: id, Types: types, Status: model.AuditStatusPending, Scores: map[string]int{}}, nil
		},
		updateFn: func(a *model.Audit) error {
			run.calls = append(run.calls, "Update:"+string(a.Status))
			cp := *a
			cp.PQCReadiness = append(json.RawMessage(nil), a.PQCReadiness...)
			run.updates = append(run.updates, cp)
			return nil
		},
		saveFindingsFn: func(_ string, f []model.Finding) error {
			run.findings = append(run.findings, f...)
			return nil
		},
	}
	svc := &cbomSvc0110{
		mockAuditService: base,
		calls:            &run.calls,
		saveDocFn: func(d *model.AuditDocument) error {
			cp := *d
			cp.Body = append([]byte(nil), d.Body...)
			run.saved = append(run.saved, &cp)
			return saveErr
		},
	}
	stream := &mockStreamService{
		streamWithContextFn: func(_ context.Context, _ *model.Audit, _ string, _ map[string]config.AgentConfig, _ map[string][]model.PriorFinding, ch chan<- *model.AgUIEvent) {
			for _, e := range mk(run.b) {
				ch <- e
			}
			close(ch)
		},
	}
	h := NewStreamHandler(svc, &mockSourceService{}, stream, nil)
	b, ok := h.runs.Open("a-cbom-0110", 8192)
	if !ok {
		t.Fatal("could not open the run")
	}
	run.b = b
	h.runAudit("a-cbom-0110", b)
	return run
}

// terminal returns the last Update, which must be the terminal one.
func (r *cbomRun0110) terminal(t *testing.T) model.Audit {
	t.Helper()
	if len(r.updates) == 0 {
		t.Fatal("the audit was never updated")
	}
	return r.updates[len(r.updates)-1]
}

func cbomEvents0110(snapshot json.RawMessage, doc json.RawMessage) func(*broadcaster) []*model.AgUIEvent {
	return func(*broadcaster) []*model.AgUIEvent {
		return []*model.AgUIEvent{
			{Type: model.EventStepStarted, AgentType: "cbom", StepName: "CBOM", StepID: "step-cbom"},
			{Type: model.EventStateSnapshot, AgentType: "cbom", Snapshot: snapshot, Document: doc},
			{Type: model.EventStepFinished, AgentType: "cbom", StepID: "step-cbom", RunStatus: "completed"},
		}
	}
}

func TestRun_UpsertThenReadinessThenPersist_0110(t *testing.T) {
	run := runCbom0110(t, []string{"cbom"}, nil, cbomEvents0110(cbomSnapshot0110(readiness0110), cbomDoc0110))

	if len(run.saved) != 1 {
		t.Fatalf("SaveDocument called %d times, want 1", len(run.saved))
	}
	d := run.saved[0]
	if d.AuditID != "a-cbom-0110" || d.AgentType != "cbom" || d.Kind != "cbom" || d.ContentType != "application/vnd.cyclonedx+json" {
		t.Errorf("saved document key/type = (%s, %s, %s, %s)", d.AuditID, d.AgentType, d.Kind, d.ContentType)
	}
	if !bytes.Equal(d.Body, cbomDoc0110) {
		t.Errorf("saved body = %q, want the agent's document byte for byte", d.Body)
	}
	// Order: the document is upserted before the terminal update.
	save, term := -1, -1
	for i, c := range run.calls {
		if c == "SaveDocument" && save < 0 {
			save = i
		}
		if c == "Update:"+string(model.AuditStatusCompleted) || c == "Update:"+string(model.AuditStatusFailed) {
			term = i
		}
	}
	if save < 0 || term < 0 || save > term {
		t.Fatalf("call order %v: want SaveDocument before the terminal Update", run.calls)
	}
	final := run.terminal(t)
	if final.Status != model.AuditStatusCompleted {
		t.Errorf("status = %s, want completed", final.Status)
	}
	if !sameJSON0110(t, final.PQCReadiness, []byte(readiness0110)) {
		t.Errorf("terminal update pqc_readiness = %s, want %s (saved in the same update)", final.PQCReadiness, readiness0110)
	}
	if len(run.findings) != 1 {
		t.Errorf("findings saved = %d, want 1", len(run.findings))
	}
}

// F14: the insert fails; the audit completes, findings kept, and the stored
// readiness says not_stored with the degraded reason.
func TestRun_DocumentInsertFailureCompletesDegraded_0110(t *testing.T) {
	run := runCbom0110(t, []string{"cbom"}, errors.New("disk I/O error"),
		cbomEvents0110(cbomSnapshot0110(readiness0110), cbomDoc0110))
	final := run.terminal(t)
	if final.Status != model.AuditStatusCompleted {
		t.Fatalf("status = %s, want completed: a lost document never loses the audit (F14)", final.Status)
	}
	if !strings.Contains(final.DegradedReason, "cbom document not stored") {
		t.Errorf("degraded_reason = %q, want it to contain \"cbom document not stored\"", final.DegradedReason)
	}
	if strings.Contains(final.DegradedReason, "disk I/O") {
		t.Errorf("degraded_reason carries the storage error text: %q", final.DegradedReason)
	}
	var block map[string]any
	if err := json.Unmarshal(final.PQCReadiness, &block); err != nil {
		t.Fatalf("pqc_readiness %q: %v", final.PQCReadiness, err)
	}
	if block["document"] != "not_stored" {
		t.Errorf("pqc_readiness.document = %v, want not_stored", block["document"])
	}
	// Every other key is kept as sent (§5.10 shape; the block carries no score).
	var sent map[string]any
	_ = json.Unmarshal([]byte(readiness0110), &sent)
	sent["document"] = "not_stored"
	if !reflect.DeepEqual(block, sent) {
		t.Errorf("pqc_readiness = %v, want the block as sent with only document changed: %v", block, sent)
	}
	if len(run.findings) != 1 {
		t.Errorf("findings saved = %d, want 1: no finding is lost (F14)", len(run.findings))
	}
}

// A degraded reason the agent already sent is kept beside the new one.
func TestRun_DocumentInsertFailureKeepsAgentDegradedReason_0110(t *testing.T) {
	snap := json.RawMessage(`{"findings":[` + cbomFinding0110 + `],"score":40,"degraded_reason":"llm phase failed","pqc_readiness":` + readiness0110 + `}`)
	run := runCbom0110(t, []string{"cbom"}, errors.New("boom"), cbomEvents0110(snap, cbomDoc0110))
	final := run.terminal(t)
	if !strings.Contains(final.DegradedReason, "cbom document not stored") || !strings.Contains(final.DegradedReason, "llm phase failed") {
		t.Errorf("degraded_reason = %q, want both the agent's reason and \"cbom document not stored\"", final.DegradedReason)
	}
}

// D8: whatever arrives is stored with its status. A document dropped for size
// arrives as null; nothing is upserted and the block is stored as sent.
func TestRun_NoDocumentStoresReadinessAsSent_0110(t *testing.T) {
	dropped := `{"status":"complete","scope":"full","document":"dropped_for_size"}`
	for name, doc := range map[string]json.RawMessage{"absent": nil, "null": json.RawMessage("null")} {
		t.Run(name, func(t *testing.T) {
			run := runCbom0110(t, []string{"cbom"}, nil, cbomEvents0110(cbomSnapshot0110(dropped), doc))
			if len(run.saved) != 0 {
				t.Errorf("SaveDocument called with %q; there is no document", run.saved[0].Body)
			}
			if final := run.terminal(t); !sameJSON0110(t, final.PQCReadiness, []byte(dropped)) {
				t.Errorf("pqc_readiness = %s, want %s as sent", final.PQCReadiness, dropped)
			}
		})
	}
}

// D8: a failed inventory is stored as failed, never as ready.
func TestRun_FailedReadinessStoredAsSent_0110(t *testing.T) {
	failed := `{"status":"failed","scope":"full","document":"not_built"}`
	run := runCbom0110(t, []string{"cbom"}, nil, cbomEvents0110(json.RawMessage(`{"findings":[],"score":0,"pqc_readiness":`+failed+`}`), nil))
	if final := run.terminal(t); !sameJSON0110(t, final.PQCReadiness, []byte(failed)) {
		t.Errorf("pqc_readiness = %s, want the failed block as sent", final.PQCReadiness)
	}
}

// F1 / D8: a failed inventory still sends a document (its compositions say
// incomplete) with an ERROR line and no finding. The audit fails, and the
// document and the failed block are stored all the same: storage is not on
// the success path only.
func TestRun_FailedRunStillStoresDocument_0110(t *testing.T) {
	failed := `{"status":"failed","scope":"full","in_scope_total":0,"ready":0,"not_ready":0,"document":"included"}`
	errLine, _ := json.Marshal("ERROR: cbom inventory failed: ValueError")
	run := runCbom0110(t, []string{"cbom"}, nil, func(*broadcaster) []*model.AgUIEvent {
		return []*model.AgUIEvent{
			{Type: model.EventStepStarted, AgentType: "cbom", StepName: "CBOM", StepID: "step-cbom"},
			{Type: model.EventTextMessageContent, AgentType: "cbom", Delta: errLine},
			{Type: model.EventStateSnapshot, AgentType: "cbom", Document: cbomDoc0110,
				Snapshot: json.RawMessage(`{"findings":[],"score":0,"scan_truncated":true,"degraded_reason":"cbom inventory failed: ValueError","pqc_readiness":` + failed + `}`)},
			{Type: model.EventStepFinished, AgentType: "cbom", StepID: "step-cbom", RunStatus: "completed"},
		}
	})
	final := run.terminal(t)
	if final.Status != model.AuditStatusFailed {
		t.Errorf("status = %s, want failed (ERROR line, no finding)", final.Status)
	}
	if len(run.saved) != 1 || !bytes.Equal(run.saved[0].Body, cbomDoc0110) {
		t.Errorf("SaveDocument calls = %d, want the failed run's document stored (D8)", len(run.saved))
	}
	if !sameJSON0110(t, final.PQCReadiness, []byte(failed)) {
		t.Errorf("pqc_readiness = %s, want the failed block as sent", final.PQCReadiness)
	}
}

func TestRun_NonCbomAgentKeysIgnored_0110(t *testing.T) {
	forged := json.RawMessage(`{"findings":[],"score":90,"pqc_readiness":` + readiness0110 + `,"cbom_document":` + string(cbomDoc0110) + `}`)
	run := runCbom0110(t, []string{"cwe"}, nil, func(*broadcaster) []*model.AgUIEvent {
		return []*model.AgUIEvent{{Type: model.EventStateSnapshot, AgentType: "cwe", Snapshot: forged}}
	})
	if len(run.saved) != 0 {
		t.Error("a cwe result's cbom_document was stored")
	}
	if final := run.terminal(t); len(final.PQCReadiness) != 0 {
		t.Errorf("a cwe result's pqc_readiness was stored: %s", final.PQCReadiness)
	}
}

// F5: a cancelled run is failed with its cancel reason and no scores, and
// keeps pqc_readiness as sent.
func TestRun_CancelledKeepsReadinessDropsScores_0110(t *testing.T) {
	run := runCbom0110(t, []string{"cbom"}, nil, func(b *broadcaster) []*model.AgUIEvent {
		evts := cbomEvents0110(cbomSnapshot0110(readiness0110), cbomDoc0110)(b)
		b.Cancel("cancelled by user")
		return evts
	})
	final := run.terminal(t)
	if final.Status != model.AuditStatusFailed || final.CancelReason == "" {
		t.Fatalf("status = %s cancel_reason = %q, want failed with the cancel reason", final.Status, final.CancelReason)
	}
	if final.Scores != nil {
		t.Errorf("scores = %v, want dropped on cancel", final.Scores)
	}
	if !sameJSON0110(t, final.PQCReadiness, []byte(readiness0110)) {
		t.Errorf("pqc_readiness = %s, want kept as sent", final.PQCReadiness)
	}
}

// Through the real translator: the stored document is the agent's bytes, and
// neither the broadcast history nor its byte count holds the document.
func TestRun_TranslatedCbomResultNeverReachesBroadcast_0110(t *testing.T) {
	big := append([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","serialNumber":"urn:uuid:`+docMarker0110+`","pad":"`),
		bytes.Repeat([]byte("x"), 1<<20)...)
	big = append(big, []byte(`"}`)...)
	payload := json.RawMessage(`{"findings":[` + cbomFinding0110 + `],"score":40,"pqc_readiness":` + readiness0110 + `,"cbom_document":` + string(big) + `}`)
	run := runCbom0110(t, []string{"cbom"}, nil, func(*broadcaster) []*model.AgUIEvent {
		evts, err := agui.Translate("cbom", "result", payload)
		if err != nil {
			t.Errorf("Translate: %v", err)
		}
		return evts
	})
	if len(run.saved) != 1 || !bytes.Equal(run.saved[0].Body, big) {
		t.Fatalf("stored document is not the agent's bytes (saved %d)", len(run.saved))
	}
	run.b.mu.Lock()
	histBytes := run.b.historyBytes
	run.b.mu.Unlock()
	if histBytes >= len(big) {
		t.Errorf("broadcast history holds %d bytes for a %d-byte document: it counts the document", histBytes, len(big))
	}
	sub := run.b.Subscribe(0)
	for f := range sub.C() {
		if bytes.Contains(f.data, []byte(docMarker0110)) || bytes.Contains(f.data, []byte("cbom_document")) {
			t.Fatalf("a broadcast frame carries the document (%s)", f.typ)
		}
	}
}

// Replay re-sends the stored pqc_readiness in the synthesized cbom snapshot,
// never the document. [V] "exactly once": the block rides only on the cbom
// snapshot, not on any other replayed frame.
func TestReplay_CbomSnapshotCarriesStoredReadiness_0110(t *testing.T) {
	h := NewStreamHandler(&mockAuditService{}, &mockSourceService{}, &mockStreamService{}, nil)
	var buf bytes.Buffer
	audit := &model.Audit{
		ID: "a-replay", Types: []string{"cwe", "cbom"}, Status: model.AuditStatusCompleted,
		Scores: map[string]int{"cwe": 90, "cbom": 40}, PQCReadiness: json.RawMessage(readiness0110),
	}
	h.replayCompletedAudit(agui.NewSSEWriter(&buf, func() {}), audit)
	out := buf.String()
	if strings.Contains(out, "cbom_document") || strings.Contains(out, docMarker0110) {
		t.Fatalf("replay carries the document: %s", out)
	}
	found := false
	for _, block := range strings.Split(out, "\n\n") {
		if !strings.Contains(block, "event: StateSnapshot") || !strings.Contains(block, `"agentType":"cbom"`) {
			continue
		}
		data := block[strings.Index(block, "data: ")+len("data: "):]
		var evt struct {
			Snapshot map[string]json.RawMessage `json:"snapshot"`
		}
		if err := json.Unmarshal([]byte(strings.TrimSpace(data)), &evt); err != nil {
			t.Fatalf("replay cbom frame %q: %v", data, err)
		}
		if sameJSON0110(t, evt.Snapshot["pqc_readiness"], []byte(readiness0110)) {
			found = true
		}
	}
	if !found {
		t.Errorf("no replayed cbom StateSnapshot carries the stored pqc_readiness:\n%s", out)
	}
	if n := strings.Count(out, `"pqc_readiness"`); n != 1 {
		t.Errorf("pqc_readiness appears %d times in the replay, want once (the cbom snapshot only)", n)
	}
}

// F12: the oversized result line is dropped upstream, so the drain sees the
// cbom findings only as deltas and no snapshot. The findings are rescued;
// nothing is stored and no readiness is recorded (/cbom then answers 404
// not_built). The audit status is whatever the existing drain gives and is
// pinned by the E2E suite, not here.
func TestRun_LostResultFrameRescuesFindingsStoresNothing_0110(t *testing.T) {
	patch := json.RawMessage(`[{"op":"add","path":"/findings/-","value":` + cbomFinding0110 + `}]`)
	run := runCbom0110(t, []string{"cbom"}, nil, func(*broadcaster) []*model.AgUIEvent {
		return []*model.AgUIEvent{
			{Type: model.EventStepStarted, AgentType: "cbom", StepName: "CBOM", StepID: "step-cbom"},
			{Type: model.EventStateDelta, AgentType: "cbom", Delta: patch},
			{Type: model.EventStepFinished, AgentType: "cbom", StepID: "step-cbom", RunStatus: "completed"},
		}
	})
	if len(run.saved) != 0 {
		t.Error("a document was stored for a run whose result frame never arrived")
	}
	if final := run.terminal(t); len(final.PQCReadiness) != 0 {
		t.Errorf("pqc_readiness = %s, want none: the block was in the lost frame", final.PQCReadiness)
	}
	if len(run.findings) != 1 {
		t.Errorf("findings saved = %d, want the streamed cbom finding rescued", len(run.findings))
	}
}
