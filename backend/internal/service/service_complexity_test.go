package service

// Characterization tests written before the complexity refactor of
// extractAgentConfig, cweTap.observe, memoryService.batchEmbedAndLink and
// agentProxyService.RunAgentWithContext. They pin the paths the older tests
// did not reach, so the refactor can be checked to change nothing.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/vulture/backend/internal/embedding"
	"github.com/vulture/backend/internal/model"
	"github.com/vulture/backend/internal/repository"
)

// captureLog sends the standard logger to a buffer for the rest of the test.
func captureLogBuf(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	})
	return &buf
}

// ---------- extractAgentConfig ----------

func TestComplexity_ExtractAgentConfig_Paths(t *testing.T) {
	t.Setenv("VULTURE_AUDIT_CONFIG_MERGE", "")
	cases := []struct {
		name string
		cfg  map[string]json.RawMessage
		want string
	}{
		{"nil map", nil, `{}`},
		{"empty map", map[string]json.RawMessage{}, `{}`},
		{"only another agent", map[string]json.RawMessage{"soc2": json.RawMessage(`{"a":1}`)}, `{}`},
		{"own non-object kept as is", map[string]json.RawMessage{"cwe": json.RawMessage(`[1,2]`), "flat": json.RawMessage(`1`)}, `[1,2]`},
		{"own null merges nothing", map[string]json.RawMessage{"cwe": json.RawMessage(`null`)}, `{}`},
		{"own wins over flat", map[string]json.RawMessage{"cwe": json.RawMessage(`{"x":2}`), "x": json.RawMessage(`1`), "y": json.RawMessage(`3`)}, `{"x":2,"y":3}`},
		{"bad flat value gives empty", map[string]json.RawMessage{"bad": json.RawMessage(`{`)}, `{}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := extractAgentConfig(tc.cfg, "cwe")
			if string(got) != tc.want {
				t.Fatalf("got %s want %s", got, tc.want)
			}
		})
	}
}

func TestComplexity_ExtractAgentConfig_LogsSortedFlatKeys(t *testing.T) {
	t.Setenv("VULTURE_AUDIT_CONFIG_MERGE", "")
	buf := captureLogBuf(t)
	cfg := map[string]json.RawMessage{"zeta": json.RawMessage(`1`), "alpha": json.RawMessage(`2`)}
	got := extractAgentConfig(cfg, "cwe")
	if string(got) != `{"alpha":2,"zeta":1}` {
		t.Fatalf("got %s", got)
	}
	if buf.String() != "[config] agent=cwe merged non-agent keys: [alpha zeta]\n" {
		t.Fatalf("log = %q", buf.String())
	}
}

func TestComplexity_ExtractAgentConfig_NoLogWithoutFlatKeys(t *testing.T) {
	t.Setenv("VULTURE_AUDIT_CONFIG_MERGE", "")
	buf := captureLogBuf(t)
	got := extractAgentConfig(map[string]json.RawMessage{"cwe": json.RawMessage(`{"a":1}`)}, "cwe")
	if string(got) != `{"a":1}` || buf.Len() != 0 {
		t.Fatalf("got %s log %q", got, buf.String())
	}
}

func TestComplexity_ExtractAgentConfig_MergeOff(t *testing.T) {
	t.Setenv("VULTURE_AUDIT_CONFIG_MERGE", "false")
	own := map[string]json.RawMessage{"cwe": json.RawMessage(`{"a":1}`), "flat": json.RawMessage(`2`)}
	if got := extractAgentConfig(own, "cwe"); string(got) != `{"a":1}` {
		t.Fatalf("got %s", got)
	}
	if got := extractAgentConfig(map[string]json.RawMessage{"flat": json.RawMessage(`2`)}, "cwe"); string(got) != `{}` {
		t.Fatalf("got %s", got)
	}
}

// ---------- cweTap.observe ----------

func TestComplexity_Observe_IgnoresEmptyEvents(t *testing.T) {
	tap := &cweTap{}
	tap.observe(nil)
	tap.observe(&model.AgUIEvent{Type: model.EventStateDelta, AgentType: "cwe"})
	tap.observe(&model.AgUIEvent{Type: model.EventStateSnapshot, AgentType: "cwe"})
	tap.observe(&model.AgUIEvent{Type: model.EventRunStarted, AgentType: "cwe", Delta: json.RawMessage(`[1]`)})
	if tap.deltas != nil || tap.snapshots != nil || tap.malformed != nil || tap.sawSnapshot != nil {
		t.Fatalf("tap state changed: %+v", tap)
	}
	got, done := tap.snapshot()
	if len(got) != 0 || done {
		t.Fatalf("got %v %v", got, done)
	}
}

func TestComplexity_Observe_DeltaSkipsNonCWE(t *testing.T) {
	tap := &cweTap{}
	tap.observe(deltaEvent("xss",
		model.Finding{ID: "a", Category: "CWE-79", FilePath: "a.go", LineStart: 1},
		model.Finding{ID: "b", Category: "injection", FilePath: "b.go", LineStart: 2},
	))
	if len(tap.deltas["xss"]) != 1 || tap.deltas["xss"][0].ID != "a" {
		t.Fatalf("deltas = %+v", tap.deltas)
	}
	if tap.snapshots != nil {
		t.Fatal("snapshot maps should stay nil after a delta")
	}
}

func TestComplexity_Observe_SnapshotCountsMalformedAndFilters(t *testing.T) {
	tap := &cweTap{}
	tap.observe(snapshotEvent("cwe",
		row("r1", "a.go", "CWE-20", 3, "high_confidence"),
		`{"id":"bad","line_start":"x"}`,
		row("r2", "b.go", "misc", 4, "high_confidence"),
	))
	if !tap.sawSnapshot["cwe"] || tap.malformed["cwe"] != 1 {
		t.Fatalf("saw=%v malformed=%v", tap.sawSnapshot, tap.malformed)
	}
	if len(tap.snapshots["cwe"]) != 1 || tap.snapshots["cwe"][0].ID != "r1" {
		t.Fatalf("snapshots = %+v", tap.snapshots)
	}
	if tap.deltas != nil {
		t.Fatal("delta map should stay nil after a snapshot")
	}
}

// ---------- memoryService.batchEmbedAndLink ----------

// batchEmbedServer answers a batch request (array input) with `batchStatus`
// and `batchVectors` vectors, and a single request (string input) with one
// vector.
func batchEmbedServer(t *testing.T, batchStatus, batchVectors int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Input json.RawMessage `json:"input"`
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &req)
		isBatch := len(req.Input) > 0 && req.Input[0] == '['
		n := 1
		if isBatch {
			if batchStatus != http.StatusOK {
				w.WriteHeader(batchStatus)
				_, _ = w.Write([]byte("bad batch"))
				return
			}
			n = batchVectors
		}
		data := make([]map[string]interface{}, n)
		for i := range data {
			data[i] = map[string]interface{}{"embedding": []float64{0.1, 0.2, 0.3}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": data})
	}))
}

type repoTrace struct {
	mu    sync.Mutex
	calls []string
}

func (r *repoTrace) add(s string) {
	r.mu.Lock()
	r.calls = append(r.calls, s)
	r.mu.Unlock()
}

func tracingRepo(tr *repoTrace) *repository.MockMemoryRepository {
	return &repository.MockMemoryRepository{
		StoreEmbeddingFn: func(id string, _ []float32) error {
			tr.add("embed:" + id)
			if id == "store-fail" {
				return errors.New("store boom")
			}
			return nil
		},
		FindSimilarByVectorFn: func(id string, _ []float32, limit int) ([]model.AuditMemory, error) {
			tr.add("similar:" + id)
			if id == "find-fail" || limit != 3 {
				return nil, errors.New("find boom")
			}
			return []model.AuditMemory{
				{ID: "hi", Similarity: 0.9, FindingType: "t"},
				{ID: "lo", Similarity: 0.5},
				{ID: "edge-fail", Similarity: 0.75, Category: "c"},
			}, nil
		},
		StoreEdgeFn: func(e *model.MemoryEdge) error {
			tr.add("edge:" + e.SourceID + "->" + e.TargetID + ":" + e.RelationType + ":" + e.CreatedBy)
			if e.TargetID == "edge-fail" {
				return errors.New("edge boom")
			}
			return nil
		},
	}
}

func TestComplexity_BatchEmbedAndLink_NotAvailable(t *testing.T) {
	tr := &repoTrace{}
	svc := &memoryService{repo: tracingRepo(tr), embedder: &embedding.Client{}}
	svc.batchEmbedAndLink([]*model.AuditMemory{{ID: "m1"}})
	if len(tr.calls) != 0 {
		t.Fatalf("calls = %v", tr.calls)
	}
}

func TestComplexity_BatchEmbedAndLink_Success(t *testing.T) {
	srv := batchEmbedServer(t, http.StatusOK, 3)
	defer srv.Close()
	t.Setenv("OPENAI_API_KEY", "test-key")
	t.Setenv("VULTURE_EMBEDDING_URL", srv.URL)
	buf := captureLogBuf(t)

	tr := &repoTrace{}
	svc := &memoryService{repo: tracingRepo(tr), embedder: embedding.New()}
	buf.Reset()
	svc.batchEmbedAndLink([]*model.AuditMemory{
		{ID: "store-fail"}, {ID: "find-fail"}, {ID: "ok", FindingType: "t"},
	})
	want := []string{
		"embed:store-fail",
		"embed:find-fail", "similar:find-fail",
		"embed:ok", "similar:ok",
		"edge:ok->hi:same_issue:auto-embed",
		"edge:ok->edge-fail:similar:auto-embed",
	}
	if strings.Join(tr.calls, "|") != strings.Join(want, "|") {
		t.Fatalf("calls = %v", tr.calls)
	}
	wantLog := "[memory] store embedding error id=store-fail: store boom\n" +
		"[memory] find similar error id=find-fail: find boom\n" +
		"[memory] store edge error: edge boom\n"
	if buf.String() != wantLog {
		t.Fatalf("log = %q", buf.String())
	}
}

func TestComplexity_BatchEmbedAndLink_FewerVectorsStops(t *testing.T) {
	srv := batchEmbedServer(t, http.StatusOK, 1)
	defer srv.Close()
	t.Setenv("OPENAI_API_KEY", "test-key")
	t.Setenv("VULTURE_EMBEDDING_URL", srv.URL)

	tr := &repoTrace{}
	svc := &memoryService{repo: tracingRepo(tr), embedder: embedding.New()}
	svc.batchEmbedAndLink([]*model.AuditMemory{{ID: "store-fail"}, {ID: "ok"}})
	if strings.Join(tr.calls, "|") != "embed:store-fail" {
		t.Fatalf("calls = %v", tr.calls)
	}
}

func TestComplexity_BatchEmbedAndLink_FallsBackToSingle(t *testing.T) {
	srv := batchEmbedServer(t, http.StatusBadRequest, 0)
	defer srv.Close()
	t.Setenv("OPENAI_API_KEY", "test-key")
	t.Setenv("VULTURE_EMBEDDING_URL", srv.URL)
	buf := captureLogBuf(t)

	tr := &repoTrace{}
	svc := &memoryService{repo: tracingRepo(tr), embedder: embedding.New()}
	buf.Reset()
	svc.batchEmbedAndLink([]*model.AuditMemory{{ID: "store-fail"}, {ID: "ok", Category: "c"}})
	want := []string{
		"embed:store-fail",
		"embed:ok", "similar:ok",
		"edge:ok->hi:similar:auto-embed",
		"edge:ok->edge-fail:same_issue:auto-embed",
	}
	if strings.Join(tr.calls, "|") != strings.Join(want, "|") {
		t.Fatalf("calls = %v", tr.calls)
	}
	if !strings.HasPrefix(buf.String(), "[memory] batch embed error: batch embedding API error 400: bad batch\n") {
		t.Fatalf("log = %q", buf.String())
	}
	if len(embedSem) != 0 {
		t.Fatalf("semaphore not released: %d", len(embedSem))
	}
}

// ---------- agentProxyService.RunAgentWithContext ----------

func TestComplexity_RunAgent_SendsLineageChecks(t *testing.T) {
	var got map[string]json.RawMessage
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
	}))
	defer srv.Close()
	ch := make(chan *model.AgUIEvent, 10)
	checks := &model.LineageChecksRequest{Schema: 1, Rows: []model.LineageCheckRequest{{}}}
	err := NewAgentProxyService(nil).RunAgentWithContext(context.Background(), srv.URL, "cwe", "r", "/src", json.RawMessage(`{}`), nil, checks, ch)
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if _, ok := got["lineage_checks_requested"]; !ok {
		t.Fatalf("missing lineage_checks_requested: %v", got)
	}
	if _, ok := got[acceptsMappingKey]; ok {
		t.Fatal("non-owasp agent must not get accepts_mapping")
	}
}

func TestComplexity_RunAgent_OmitsEmptyLineageChecks(t *testing.T) {
	var got map[string]json.RawMessage
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
		w.WriteHeader(200)
	}))
	defer srv.Close()
	ch := make(chan *model.AgUIEvent, 10)
	err := NewAgentProxyService(nil).RunAgentWithContext(context.Background(), srv.URL, "cwe", "r", "/src", json.RawMessage(`{}`), nil, &model.LineageChecksRequest{Schema: 1}, ch)
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if _, ok := got["lineage_checks_requested"]; ok {
		t.Fatal("empty lineage checks must be omitted")
	}
}

func TestComplexity_RunAgent_MarshalError(t *testing.T) {
	ch := make(chan *model.AgUIEvent, 1)
	err := NewAgentProxyService(nil).RunAgentWithContext(context.Background(), "http://127.0.0.1:1", "cwe", "r", "/src", json.RawMessage(`{`), nil, nil, ch)
	if err == nil || !strings.HasPrefix(err.Error(), "marshal request: ") {
		t.Fatalf("err = %v", err)
	}
}

func TestComplexity_RunAgent_BadURL(t *testing.T) {
	ch := make(chan *model.AgUIEvent, 1)
	err := NewAgentProxyService(nil).RunAgentWithContext(context.Background(), "http://\x7f", "cwe", "r", "/src", json.RawMessage(`{}`), nil, nil, ch)
	if err == nil || !strings.HasPrefix(err.Error(), "create request: ") {
		t.Fatalf("err = %v", err)
	}
}

func TestComplexity_RunAgent_Non200(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(503)
	}))
	defer srv.Close()
	ch := make(chan *model.AgUIEvent, 1)
	err := NewAgentProxyService(nil).RunAgentWithContext(context.Background(), srv.URL, "cwe", "r", "/src", json.RawMessage(`{}`), nil, nil, ch)
	if err == nil || err.Error() != "agent returned status 503" {
		t.Fatalf("err = %v", err)
	}
}
