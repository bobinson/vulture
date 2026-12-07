package agui

// Feature 0110 §5.12 / §10.6 (D17): translateResult splits a cbom result once,
// at the source. For the backend-assigned agent type `cbom` only, the
// `cbom_document` value moves out of the snapshot into AgUIEvent.Document
// (json:"-"), byte for byte; `pqc_readiness` stays in the snapshot for the live
// view. Every other agent's payload passes through untouched, even one that
// carries a `cbom_document` key of its own.

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/vulture/backend/internal/model"
)

// cbom0110DocMarker appears only inside the CycloneDX document, so its presence
// anywhere else means the document leaked.
const cbom0110DocMarker = "cbom-0110-doc-marker"

// cbom0110Document is the document value exactly as the agent sends it: odd
// spacing, a newline, an escaped character and a unicode escape, so any
// re-encoding would change its bytes.
const cbom0110Document = `{ "bomFormat":"CycloneDX",  "specVersion" : "1.6",
  "serialNumber":"urn:uuid:` + cbom0110DocMarker + `", "note":"a\/b é \"q\"",
  "components":[ {"type":"cryptographic-asset","name":"RSA"} ] }`

const cbom0110Readiness = `{"status":"complete","scope":"full","in_scope_total":5,"ready":2,"not_ready":3,"document":"included"}`

func cbom0110Payload(doc string) json.RawMessage {
	return json.RawMessage(`{"findings":[{"title":"RSA-2048 key establishment","severity":"high","file_path":"app/keys.py","line_start":3,"line_end":3}],` +
		`"score":40,"summary":"cbom","pqc_readiness":` + cbom0110Readiness +
		`,"cbom_document":` + doc + `,"result_schema":1}`)
}

// snapshotEvent0110 returns the single StateSnapshot event of a translation.
func snapshotEvent0110(t *testing.T, evts []*model.AgUIEvent) *model.AgUIEvent {
	t.Helper()
	var snap *model.AgUIEvent
	for _, e := range evts {
		if e.Type != model.EventStateSnapshot {
			continue
		}
		if snap != nil {
			t.Fatal("more than one StateSnapshot event for one result")
		}
		snap = e
	}
	if snap == nil {
		t.Fatal("no StateSnapshot event for the result")
	}
	return snap
}

func decodeObject0110(t *testing.T, raw []byte) map[string]json.RawMessage {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("not a JSON object: %v: %s", err, raw)
	}
	return m
}

// jsonEqual0110 compares two JSON values semantically.
func jsonEqual0110(t *testing.T, a, b []byte) bool {
	t.Helper()
	var x, y any
	if err := json.Unmarshal(a, &x); err != nil {
		t.Fatalf("decode %s: %v", a, err)
	}
	if err := json.Unmarshal(b, &y); err != nil {
		t.Fatalf("decode %s: %v", b, err)
	}
	return reflect.DeepEqual(x, y)
}

func TestTranslateResult_CbomSnapshotHasNoDocument_0110(t *testing.T) {
	payload := cbom0110Payload(cbom0110Document)
	evts, err := translateResult("cbom", payload)
	if err != nil {
		t.Fatalf("translateResult: %v", err)
	}
	snap := snapshotEvent0110(t, evts)
	if bytes.Contains(snap.Snapshot, []byte("cbom_document")) || bytes.Contains(snap.Snapshot, []byte(cbom0110DocMarker)) {
		t.Fatalf("cbom snapshot still carries the document: %s", snap.Snapshot)
	}
	got := decodeObject0110(t, snap.Snapshot)
	want := decodeObject0110(t, payload)
	delete(want, "cbom_document")
	if len(got) != len(want) {
		t.Errorf("snapshot keys = %d, want %d (every key but cbom_document kept)", len(got), len(want))
	}
	for k, v := range want {
		if g, ok := got[k]; !ok || !jsonEqual0110(t, g, v) {
			t.Errorf("snapshot key %q = %s, want %s", k, g, v)
		}
	}
	if snap.AgentType != "cbom" {
		t.Errorf("snapshot AgentType = %q, want cbom", snap.AgentType)
	}
}

func TestTranslateResult_CbomDocumentByteForByte_0110(t *testing.T) {
	evts, err := translateResult("cbom", cbom0110Payload(cbom0110Document))
	if err != nil {
		t.Fatalf("translateResult: %v", err)
	}
	snap := snapshotEvent0110(t, evts)
	if !bytes.Equal(snap.Document, []byte(cbom0110Document)) {
		t.Fatalf("Document is not the sent value byte for byte:\n got %q\nwant %q", snap.Document, cbom0110Document)
	}
}

func TestTranslateResult_CbomKeepsPqcReadinessInSnapshot_0110(t *testing.T) {
	evts, err := translateResult("cbom", cbom0110Payload(cbom0110Document))
	if err != nil {
		t.Fatalf("translateResult: %v", err)
	}
	got := decodeObject0110(t, snapshotEvent0110(t, evts).Snapshot)
	raw, ok := got["pqc_readiness"]
	if !ok {
		t.Fatal("pqc_readiness dropped from the cbom snapshot; the live view reads it there")
	}
	if !jsonEqual0110(t, raw, []byte(cbom0110Readiness)) {
		t.Errorf("pqc_readiness = %s, want %s", raw, cbom0110Readiness)
	}
}

// [V] A dropped or never-built document is sent as `"cbom_document": null`
// (the agent's size budget models that key). The key still leaves the
// snapshot; what Document then holds is not pinned beyond "no document bytes".
func TestTranslateResult_CbomNullDocumentLeavesSnapshot_0110(t *testing.T) {
	evts, err := translateResult("cbom", cbom0110Payload("null"))
	if err != nil {
		t.Fatalf("translateResult: %v", err)
	}
	snap := snapshotEvent0110(t, evts)
	if bytes.Contains(snap.Snapshot, []byte("cbom_document")) {
		t.Errorf("a null cbom_document stayed in the snapshot: %s", snap.Snapshot)
	}
	if d := strings.TrimSpace(string(snap.Document)); d != "" && d != "null" {
		t.Errorf("Document = %q for a null cbom_document", d)
	}
	if _, ok := decodeObject0110(t, snap.Snapshot)["pqc_readiness"]; !ok {
		t.Error("pqc_readiness dropped when the document is null")
	}
}

// Any other agent's payload is byte-identical, even with a cbom_document key:
// the split is decided by the backend-assigned agent type, never the payload.
func TestTranslateResult_OtherAgentsPassThroughByteIdentical_0110(t *testing.T) {
	payload := cbom0110Payload(cbom0110Document)
	for _, agent := range []string{"cwe", "owasp", "soc2", "semgrep", "cbom-lookalike", "CBOM", ""} {
		evts, err := translateResult(agent, payload)
		if err != nil {
			t.Fatalf("%s: translateResult: %v", agent, err)
		}
		snap := snapshotEvent0110(t, evts)
		if !bytes.Equal(snap.Snapshot, payload) {
			t.Errorf("%q: snapshot changed:\n got %s\nwant %s", agent, snap.Snapshot, payload)
		}
		if len(snap.Document) != 0 {
			t.Errorf("%q: Document set for a non-cbom agent: %q", agent, snap.Document)
		}
	}
}

// The public entry point routes a cbom `result` through the same split.
func TestTranslate_CbomResultSplits_0110(t *testing.T) {
	evts, err := Translate("cbom", "result", cbom0110Payload(cbom0110Document))
	if err != nil {
		t.Fatalf("Translate: %v", err)
	}
	snap := snapshotEvent0110(t, evts)
	if bytes.Contains(snap.Snapshot, []byte(cbom0110DocMarker)) {
		t.Error("Translate(cbom, result) left the document in the snapshot")
	}
	if !bytes.Equal(snap.Document, []byte(cbom0110Document)) {
		t.Error("Translate(cbom, result) did not carry the document on the event")
	}
}

func TestAgUIEventDocumentIsNeverEncoded_0110(t *testing.T) {
	f, ok := reflect.TypeOf(model.AgUIEvent{}).FieldByName("Document")
	if !ok {
		t.Fatal("model.AgUIEvent has no Document field")
	}
	if f.Type != reflect.TypeOf(json.RawMessage(nil)) {
		t.Errorf("Document type = %v, want json.RawMessage", f.Type)
	}
	if tag := f.Tag.Get("json"); tag != "-" {
		t.Errorf(`Document json tag = %q, want "-"`, tag)
	}
}

// The encoded frame of a split cbom result never carries the document, whether
// encoded once for the broadcaster (EncodeFrame) or per writer (WriteEvent).
func TestEncodedCbomFrameCarriesNoDocument_0110(t *testing.T) {
	evts, err := translateResult("cbom", cbom0110Payload(cbom0110Document))
	if err != nil {
		t.Fatalf("translateResult: %v", err)
	}
	for _, evt := range evts {
		frame, err := EncodeFrame(evt)
		if err != nil {
			t.Fatalf("EncodeFrame: %v", err)
		}
		assertNoDocument0110(t, "EncodeFrame", frame)
		var buf bytes.Buffer
		if err := NewSSEWriter(&buf, func() {}).WriteEvent(evt); err != nil {
			t.Fatalf("WriteEvent: %v", err)
		}
		assertNoDocument0110(t, "WriteEvent", buf.Bytes())
	}
}

// Even an event that still holds a Document (as one does between the
// translator and the drain) encodes without it.
func TestEncodeFrameDropsADocumentStillOnTheEvent_0110(t *testing.T) {
	evt := &model.AgUIEvent{
		Type: model.EventStateSnapshot, AgentType: "cbom",
		Snapshot: json.RawMessage(`{"findings":[],"score":1}`),
		Document: json.RawMessage(cbom0110Document),
	}
	frame, err := EncodeFrame(evt)
	if err != nil {
		t.Fatalf("EncodeFrame: %v", err)
	}
	assertNoDocument0110(t, "EncodeFrame", frame)
	raw, err := json.Marshal(evt)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	assertNoDocument0110(t, "json.Marshal", raw)
}

func assertNoDocument0110(t *testing.T, how string, b []byte) {
	t.Helper()
	for _, s := range []string{cbom0110DocMarker, "cbom_document", `"document":{`, `"Document"`} {
		if bytes.Contains(b, []byte(s)) {
			t.Errorf("%s output contains %q: %s", how, s, b)
		}
	}
}
