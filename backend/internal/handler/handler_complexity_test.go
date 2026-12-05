package handler

// Characterization tests for the complexity refactor. They pin the current
// behaviour of the paths the older tests did not reach, so the split into
// smaller helpers cannot change what these functions do.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vulture/backend/internal/model"
	"github.com/vulture/backend/internal/repository"
	"github.com/vulture/backend/internal/service"
)

// --- Create ---

type recordingDispatcher struct {
	mu  sync.Mutex
	ids []string
}

func (d *recordingDispatcher) DispatchAudit(id string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ids = append(d.ids, id)
	return true
}

func cachedLLMHealth(hr LLMHealthResponse) *LLMHealthHandler {
	return &LLMHealthHandler{
		cache:    &llmHealthCacheEntry{value: hr, cachedAt: time.Now()},
		cacheTTL: time.Hour,
	}
}

func postCreate(h *AuditHandler, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/api/audits", bytes.NewBufferString(body))
	w := httptest.NewRecorder()
	h.Create(w, req)
	return w
}

func TestCreateComplexity_RejectsUnknownType(t *testing.T) {
	called := false
	h := NewAuditHandler(&mockAuditService{createFn: func(*model.AuditRequest) (*model.Audit, error) {
		called = true
		return &model.Audit{ID: "a"}, nil
	}})
	w := postCreate(h, `{"source_id":"s","types":["no-such-agent"]}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("code = %d, want 400", w.Code)
	}
	if called {
		t.Fatal("the service ran for an invalid type")
	}
}

func TestCreateComplexity_ScrubsServerOnlyFields(t *testing.T) {
	var got model.AuditRequest
	h := NewAuditHandler(&mockAuditService{createFn: func(r *model.AuditRequest) (*model.Audit, error) {
		got = *r
		return &model.Audit{ID: "a"}, nil
	}})
	w := postCreate(h, `{"source_id":"s","broker_token":"x","context_window":9,"context_window_source":"env","degraded_reason":"y"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("code = %d", w.Code)
	}
	if got.BrokerToken != "" || got.ContextWindow != 0 || got.ContextWindowSource != "" || got.DegradedReason != "" {
		t.Fatalf("server-only fields not scrubbed: %+v", got)
	}
}

func TestCreateComplexity_LLMHealthPaths(t *testing.T) {
	cases := []struct {
		name       string
		hr         *LLMHealthResponse // nil = a health handler whose Get fails
		require    string
		wantCode   int
		wantReason string
	}{
		{"get fails", nil, "true", http.StatusCreated, ""},
		{"disabled", &LLMHealthResponse{Provider: "disabled", Message: "m"}, "true", http.StatusCreated, ""},
		{"reachable", &LLMHealthResponse{Provider: "openai", Reachable: true, Message: "m"}, "true", http.StatusCreated, ""},
		{"degraded", &LLMHealthResponse{Provider: "openai", Message: "llm down"}, "", http.StatusCreated, "llm down"},
		{"degraded required", &LLMHealthResponse{Provider: "openai", Message: "llm down"}, "true", http.StatusServiceUnavailable, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("VULTURE_REQUIRE_LLM", tc.require)
			var got *model.AuditRequest
			h := NewAuditHandler(&mockAuditService{createFn: func(r *model.AuditRequest) (*model.Audit, error) {
				got = r
				return &model.Audit{ID: "a"}, nil
			}})
			if tc.hr == nil {
				h.SetLLMHealth(NewLLMHealthHandler(nil))
			} else {
				h.SetLLMHealth(cachedLLMHealth(*tc.hr))
			}
			w := postCreate(h, `{"source_id":"s"}`)
			if w.Code != tc.wantCode {
				t.Fatalf("code = %d, want %d (%s)", w.Code, tc.wantCode, w.Body.String())
			}
			if tc.wantCode == http.StatusServiceUnavailable {
				if got != nil {
					t.Fatal("the service ran after a 503")
				}
				var body map[string]string
				_ = json.Unmarshal(w.Body.Bytes(), &body)
				if body["error"] != "llm down" {
					t.Fatalf("body = %s", w.Body.String())
				}
				return
			}
			if got.DegradedReason != tc.wantReason {
				t.Fatalf("DegradedReason = %q, want %q", got.DegradedReason, tc.wantReason)
			}
		})
	}
}

func TestCreateComplexity_Dispatch(t *testing.T) {
	for _, tc := range []struct {
		env  string
		want int
	}{{"", 1}, {"true", 1}, {"false", 0}} {
		t.Run("autodispatch="+tc.env, func(t *testing.T) {
			t.Setenv("VULTURE_AUDIT_AUTODISPATCH", tc.env)
			d := &recordingDispatcher{}
			h := NewAuditHandler(&mockAuditService{})
			h.SetDispatcher(d)
			w := postCreate(h, `{"source_id":"s"}`)
			if w.Code != http.StatusCreated {
				t.Fatalf("code = %d", w.Code)
			}
			if len(d.ids) != tc.want {
				t.Fatalf("dispatched %v, want %d", d.ids, tc.want)
			}
			if tc.want == 1 && d.ids[0] != "a-1" {
				t.Fatalf("dispatched %q", d.ids[0])
			}
		})
	}
}

func TestCreateComplexity_ServiceErrorsDoNotDispatch(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code int
	}{{service.ErrNotFound, http.StatusNotFound}, {errors.New("boom"), http.StatusInternalServerError}} {
		d := &recordingDispatcher{}
		h := NewAuditHandler(&mockAuditService{createFn: func(*model.AuditRequest) (*model.Audit, error) {
			return nil, tc.err
		}})
		h.SetDispatcher(d)
		w := postCreate(h, `{"source_id":"s"}`)
		if w.Code != tc.code || len(d.ids) != 0 {
			t.Fatalf("code = %d dispatched = %v, want %d and none", w.Code, d.ids, tc.code)
		}
	}
}

// --- enrichComparisonRefs ---

func comparisonFixture() model.AuditComparison {
	return model.AuditComparison{
		NewFindings: []model.ComparisonFindingSummary{
			{Fingerprint: "n1", AgentType: "cwe"},
			{Fingerprint: "", AgentType: "cwe"},
			{Fingerprint: "n2", AgentType: "soc2"},
		},
		FixedFindings: []model.ComparisonFindingSummary{
			{Fingerprint: "x1", AgentType: "cwe"},
		},
		ChangedFindings: []model.ComparisonChangedFinding{
			{Fingerprint: "c1", AgentType: "chaos"},
			{Fingerprint: ""},
		},
	}
}

func TestEnrichComparisonRefsComplexity_NoRepoOrPath(t *testing.T) {
	called := false
	repo := &repository.MockLineageRepository{GetLineageByFingerprintsFn: func([]string, string) (map[string]*model.FindingLineage, error) {
		called = true
		return nil, nil
	}}
	comp := comparisonFixture()
	(&AuditHandler{}).enrichComparisonRefs("/src", &comp)
	h := &AuditHandler{lineageRepo: repo}
	h.enrichComparisonRefs("", &comp)
	if called {
		t.Fatal("lineage lookup ran without a source path")
	}
	empty := model.AuditComparison{NewFindings: []model.ComparisonFindingSummary{{Fingerprint: ""}}}
	h.enrichComparisonRefs("/src", &empty)
	if called {
		t.Fatal("lineage lookup ran with no fingerprints")
	}
}

func TestEnrichComparisonRefsComplexity_FillsRefs(t *testing.T) {
	var gotFPs []string
	var gotPath string
	repo := &repository.MockLineageRepository{GetLineageByFingerprintsFn: func(fps []string, p string) (map[string]*model.FindingLineage, error) {
		gotFPs, gotPath = fps, p
		return map[string]*model.FindingLineage{
			"n1|cwe":   {RefNumber: 11},
			"n2|cwe":   {RefNumber: 99}, // wrong agent: must not match n2/soc2
			"x1|cwe":   {RefNumber: 22},
			"c1|chaos": {RefNumber: 33},
			"c1|cwe":   nil,
		}, nil
	}}
	comp := comparisonFixture()
	comp.NewFindings[1].Ref, comp.NewFindings[1].RefNumber = "stale", 5
	(&AuditHandler{lineageRepo: repo}).enrichComparisonRefs("/src", &comp)

	if strings.Join(gotFPs, ",") != "n1,n2,x1,c1" || gotPath != "/src" {
		t.Fatalf("lookup args = %v %q", gotFPs, gotPath)
	}
	want := func(ref string, n int, gotRef string, gotN int) {
		t.Helper()
		if gotRef != ref || gotN != n {
			t.Errorf("ref = %q/%d, want %q/%d", gotRef, gotN, ref, n)
		}
	}
	l11, l22, l33 := (&model.FindingLineage{RefNumber: 11}).FormatRef(), (&model.FindingLineage{RefNumber: 22}).FormatRef(), (&model.FindingLineage{RefNumber: 33}).FormatRef()
	want(l11, 11, comp.NewFindings[0].Ref, comp.NewFindings[0].RefNumber)
	want("", 0, comp.NewFindings[1].Ref, comp.NewFindings[1].RefNumber) // overwritten to empty
	want("", 0, comp.NewFindings[2].Ref, comp.NewFindings[2].RefNumber)
	want(l22, 22, comp.FixedFindings[0].Ref, comp.FixedFindings[0].RefNumber)
	want(l33, 33, comp.ChangedFindings[0].Ref, comp.ChangedFindings[0].RefNumber)
	want("", 0, comp.ChangedFindings[1].Ref, comp.ChangedFindings[1].RefNumber)
}

func TestEnrichComparisonRefsComplexity_LookupErrorOrEmptyLeavesRefs(t *testing.T) {
	for _, tc := range []struct {
		lin map[string]*model.FindingLineage
		err error
	}{{nil, errors.New("db down")}, {map[string]*model.FindingLineage{}, nil}} {
		repo := &repository.MockLineageRepository{GetLineageByFingerprintsFn: func([]string, string) (map[string]*model.FindingLineage, error) {
			return tc.lin, tc.err
		}}
		comp := comparisonFixture()
		comp.NewFindings[0].Ref, comp.NewFindings[0].RefNumber = "keep", 7
		(&AuditHandler{lineageRepo: repo}).enrichComparisonRefs("/src", &comp)
		if comp.NewFindings[0].Ref != "keep" || comp.NewFindings[0].RefNumber != 7 {
			t.Fatalf("refs changed: %+v", comp.NewFindings[0])
		}
	}
}

// --- ServeHTTP ---

func TestServeHTTPComplexity_GetInternalError(t *testing.T) {
	svc := &mockAuditService{getFn: func(string) (*model.Audit, error) { return nil, errors.New("db") }}
	h := NewStreamHandler(svc, &mockSourceService{}, &mockStreamService{}, nil)
	w := &flushableRecorder{ResponseRecorder: httptest.NewRecorder()}
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/audits/a1/stream", nil))
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("code = %d", w.Code)
	}
}

func TestServeHTTPComplexity_NoFlusherWritesHeadersOnly(t *testing.T) {
	svc := &mockAuditService{getFn: func(id string) (*model.Audit, error) {
		return &model.Audit{ID: id, Status: model.AuditStatusRunning}, nil
	}}
	h := NewStreamHandler(svc, &mockSourceService{}, &mockStreamService{}, nil)
	w := &noFlushWriter{header: http.Header{}}
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/audits/a1/stream", nil))
	if w.code != http.StatusOK || w.body.Len() != 0 {
		t.Fatalf("code = %d body = %q", w.code, w.body.String())
	}
}

type noFlushWriter struct {
	header http.Header
	body   bytes.Buffer
	code   int
}

func (w *noFlushWriter) Header() http.Header         { return w.header }
func (w *noFlushWriter) Write(b []byte) (int, error) { return w.body.Write(b) }
func (w *noFlushWriter) WriteHeader(c int)           { w.code = c }

func TestServeHTTPComplexity_LazyDispatchLostRaceAttaches(t *testing.T) {
	t.Setenv("VULTURE_AUDIT_AUTODISPATCH", "false")
	failed := false
	svc := &mockAuditService{
		getFn: func(id string) (*model.Audit, error) {
			return &model.Audit{ID: id, Status: model.AuditStatusPending}, nil
		},
		updateFn: func(a *model.Audit) error {
			failed = failed || a.Status == model.AuditStatusFailed
			return nil
		},
	}
	h := NewStreamHandler(svc, &mockSourceService{}, &mockStreamService{}, nil)
	// A closed, empty broadcaster is not a live run, so ServeHTTP falls through;
	// Open then fails because the id is taken, and Get attaches to it.
	b, _ := h.runs.Open("a-race", 16)
	b.Close()
	w := &flushableRecorder{ResponseRecorder: httptest.NewRecorder()}
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/audits/a-race/stream", nil))
	if failed || strings.Contains(w.Body.String(), "no process owns it") {
		t.Fatalf("lost-race attach was treated as an orphan: %q", w.Body.String())
	}
}

func TestServeHTTPComplexity_LazyDispatchOpensRun(t *testing.T) {
	t.Setenv("VULTURE_AUDIT_AUTODISPATCH", "false")
	var mu sync.Mutex
	gets := 0
	svc := &mockAuditService{getFn: func(id string) (*model.Audit, error) {
		mu.Lock()
		defer mu.Unlock()
		gets++
		if gets > 1 {
			// The run goroutine's own read: fail it so the run ends at once.
			return nil, errors.New("stop")
		}
		return &model.Audit{ID: id, Status: model.AuditStatusPending}, nil
	}}
	h := NewStreamHandler(svc, &mockSourceService{}, &mockStreamService{}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	w := &flushableRecorder{ResponseRecorder: httptest.NewRecorder()}
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/audits/a-lazy/stream", nil).WithContext(ctx))
	if ctx.Err() != nil {
		t.Fatal("attach did not end when the lazily dispatched run ended")
	}
	mu.Lock()
	defer mu.Unlock()
	if gets != 2 {
		t.Fatalf("audit reads = %d, want 2 (handler + run)", gets)
	}
	if strings.Contains(w.Body.String(), "no process owns it") {
		t.Fatalf("lazy dispatch reported an orphan: %q", w.Body.String())
	}
}

// --- drainResultAt ---

func TestDrainResultAtComplexity_DegradedReasonLastWins(t *testing.T) {
	evts := []*model.AgUIEvent{
		{Type: model.EventStateSnapshot, AgentType: "cwe", Snapshot: json.RawMessage(`{"degraded_reason":" first "}`)},
		{Type: model.EventStateSnapshot, AgentType: "soc2", Snapshot: json.RawMessage(`{"degraded_reason":""}`)},
		{Type: model.EventStateSnapshot, AgentType: "chaos", Snapshot: json.RawMessage(`{"degraded_reason":"second"}`)},
	}
	res := drainResultAt(feed(evts), "a1", "", nopSink{})
	if string(res.OwaspCoverage) != "" {
		t.Fatalf("coverage = %s, want none", res.OwaspCoverage)
	}
	if res.DegradedReason != "second" {
		t.Fatalf("DegradedReason = %q", res.DegradedReason)
	}
	if len(res.ScanOutcomes) != 3 {
		t.Fatalf("scan outcomes = %d, want 3", len(res.ScanOutcomes))
	}
}

// --- applyMemoryPriorIfEnabled ---

func multiLabelMemoryDB(t *testing.T, rows map[string]string) *service.MemoryPriorLookup {
	t.Helper()
	db := labelledMemoryDB(t, "seed", "fp")
	for fp, label := range rows {
		if _, err := db.Exec(`INSERT INTO audit_memories (fingerprint, user_label) VALUES (?, ?)`, fp, label); err != nil {
			t.Fatal(err)
		}
	}
	return service.NewMemoryPriorLookup(db, "sqlite")
}

func withMemoryLookup(t *testing.T, lk *service.MemoryPriorLookup) {
	t.Helper()
	prev := memoryLookup
	t.Cleanup(func() { memoryLookup = prev })
	SetMemoryLookup(lk)
}

func TestMemoryPriorComplexity_NilOrEmpty(t *testing.T) {
	withMemoryLookup(t, nil)
	in := []model.Finding{{Fingerprint: "seed"}}
	if out := applyMemoryPriorIfEnabled(in); out[0].Validation != nil {
		t.Fatal("nil lookup changed a finding")
	}
	withMemoryLookup(t, multiLabelMemoryDB(t, nil))
	if out := applyMemoryPriorIfEnabled(nil); out != nil {
		t.Fatalf("empty input returned %v", out)
	}
}

func TestMemoryPriorComplexity_LookupErrorAndNoLabels(t *testing.T) {
	lk := multiLabelMemoryDB(t, nil)
	withMemoryLookup(t, lk)
	// No labelled fingerprint matches: nothing changes.
	in := []model.Finding{{Fingerprint: "other"}, {Fingerprint: ""}}
	out := applyMemoryPriorIfEnabled(in)
	if out[0].Validation != nil || out[1].Validation != nil {
		t.Fatal("unlabelled findings were changed")
	}
	// A broken table makes the lookup fail: findings come back unchanged.
	broken := labelledMemoryDB(t, "x", "fp")
	if _, err := broken.Exec(`DROP TABLE audit_memories`); err != nil {
		t.Fatal(err)
	}
	withMemoryLookup(t, service.NewMemoryPriorLookup(broken, "sqlite"))
	out = applyMemoryPriorIfEnabled([]model.Finding{{Fingerprint: "x"}})
	if out[0].Validation != nil {
		t.Fatal("a failed lookup changed a finding")
	}
}

func TestMemoryPriorComplexity_LabelsAndIdempotency(t *testing.T) {
	withMemoryLookup(t, multiLabelMemoryDB(t, map[string]string{"t": "tp", "odd": "maybe"}))
	in := []model.Finding{
		{Fingerprint: "t", Validation: map[string]interface{}{
			"checks": []interface{}{
				map[string]interface{}{"id": "memory", "weight": -0.4, "result": "inherited_fp"},
				map[string]interface{}{"id": "pattern", "weight": 0.2, "result": "match"},
				"not-a-map",
			},
		}},
		{Fingerprint: "odd"},
		{Fingerprint: "seed"},
		{Fingerprint: "unlabelled"},
	}
	out := applyMemoryPriorIfEnabled(in)

	checks := out[0].Validation["checks"].([]interface{})
	if len(checks) != 3 {
		t.Fatalf("checks = %v, want pattern, the non-map, and one new memory check", checks)
	}
	assertMemoryCheck(t, checks[2], "inherited_tp", 0.40, "tp")
	assertVote(t, out[0], []service.VoterCheck{{ID: "pattern", Weight: 0.2, Result: "match"}, {ID: "memory", Weight: 0.40, Result: "inherited_tp"}})
	if out[1].Validation != nil || out[3].Validation != nil {
		t.Fatal("an unknown label or an unlabelled finding changed a finding")
	}
	assertMemoryCheck(t, out[2].Validation["checks"].([]interface{})[0], "inherited_fp", -0.40, "fp")
}

func assertMemoryCheck(t *testing.T, c interface{}, result string, weight float64, label string) {
	t.Helper()
	want := map[string]interface{}{
		"id":     "memory",
		"result": result,
		"weight": weight,
		"reason": "exact-fingerprint match against labelled prior finding",
		"extras": map[string]interface{}{"label": label},
	}
	if !reflect.DeepEqual(c, want) {
		t.Fatalf("memory check = %v, want %v", c, want)
	}
}

// assertVote checks that f carries the voter's verdict for checks, on the
// finding and in its validation blob.
func assertVote(t *testing.T, f model.Finding, checks []service.VoterCheck) {
	t.Helper()
	want := service.Vote(checks)
	got := []interface{}{f.ValidationStatus, f.ValidationConfidence, f.Validation["status"], f.Validation["confidence"]}
	if !reflect.DeepEqual(got, []interface{}{want.Status, want.Confidence, want.Status, want.Confidence}) {
		t.Fatalf("vote = %v, want %q/%v", got, want.Status, want.Confidence)
	}
}

// --- extractDeltaFindings / applyValidationReplace ---

func TestExtractDeltaFindingsComplexity_BadJSONAndUnknownOps(t *testing.T) {
	var fs []model.Finding
	extractDeltaFindings(json.RawMessage(`{not json`), "a", "cwe", &fs)
	extractDeltaFindings(json.RawMessage(`[{"op":"remove","path":"/findings/0"},{"op":"add","path":"/other/-","value":{}},{"op":"add","path":"/findings/-","value":"bad"}]`), "a", "cwe", &fs)
	if len(fs) != 0 {
		t.Fatalf("findings = %v", fs)
	}
}

func TestExtractDeltaFindingsComplexity_IdentityAndIndex(t *testing.T) {
	fs := []model.Finding{{ID: "pre"}}
	delta := `[
		{"op":"add","path":"/findings/-","value":{"title":"T","file_path":"f.go","category":"c","agent_type":"spoof"}},
		{"op":"add","path":"/findings/-","value":{"id":"p1","title":"P","file_path":"g.go","category":"c"}},
		{"op":"add","path":"/findings/-","value":{"id":"r1","title":"R","file_path":"h.go","category":"c","is_rollup":true}},
		{"op":"replace","path":"/findings/pre/validation_status","value":"confirmed"},
		{"op":"add","path":"/findings/-","value":{"id":"late","title":"L","file_path":"i.go","category":"c"}},
		{"op":"replace","path":"/findings/` + namespaceFindingID("a", "late") + `/validation_confidence","value":0.7}
	]`
	extractDeltaFindings(json.RawMessage(delta), "a", "cwe", &fs)

	type ident struct {
		ID, Fingerprint, AgentType, AuditID string
	}
	identOf := func(f model.Finding) ident { return ident{f.ID, f.Fingerprint, f.AgentType, f.AuditID} }
	got := make([]ident, 0, len(fs))
	for _, f := range fs[1:] {
		got = append(got, identOf(f))
	}
	want := []ident{
		{generateFindingID("a", "T", "f.go", 1), generateFingerprint("T", "f.go", "c", "cwe"), "cwe", "a"},
		{namespaceFindingID("a", "p1"), generateFingerprint("P", "g.go", "c", "cwe"), "cwe", "a"},
		{"r1", generateFingerprint("R", "h.go", "c", "rollup-parent"), "cwe", "a"},
		{namespaceFindingID("a", "late"), generateFingerprint("L", "i.go", "c", "cwe"), "cwe", "a"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("identities = %+v, want %+v", got, want)
	}
	// The replace before the late add hit an existing finding; the add after
	// the index was built must be findable by the next replace.
	if fs[0].ValidationStatus != "confirmed" || fs[4].ValidationConfidence != 0.7 {
		t.Fatalf("pre status = %q, late confidence = %v", fs[0].ValidationStatus, fs[4].ValidationConfidence)
	}
}

func TestApplyValidationReplaceComplexity(t *testing.T) {
	newFs := func() []model.Finding {
		return []model.Finding{{ID: "x", ValidationStatus: "s0", ValidationConfidence: 0.1}}
	}
	idx := map[string]int{"x": 0}
	big := `{"k":"` + strings.Repeat("a", maxValidationBytes) + `"}`
	cases := []struct {
		path, value string
		check       func(f model.Finding) bool
	}{
		{"/findings/x", `"s"`, func(f model.Finding) bool { return f.ValidationStatus == "s0" }},
		{"/findings//validation_status", `"s"`, func(f model.Finding) bool { return f.ValidationStatus == "s0" }},
		{"/findings/y/validation_status", `"s"`, func(f model.Finding) bool { return f.ValidationStatus == "s0" }},
		{"/findings/x/validation_status", `"s1"`, func(f model.Finding) bool { return f.ValidationStatus == "s1" }},
		{"/findings/x/validation_status", `5`, func(f model.Finding) bool { return f.ValidationStatus == "s0" }},
		{"/findings/x/validation_confidence", `0.9`, func(f model.Finding) bool { return f.ValidationConfidence == 0.9 }},
		{"/findings/x/validation_confidence", `"no"`, func(f model.Finding) bool { return f.ValidationConfidence == 0.1 }},
		{"/findings/x/validation", `{"status":"ok"}`, func(f model.Finding) bool { return f.Validation["status"] == "ok" }},
		{"/findings/x/validation", `[1]`, func(f model.Finding) bool { return f.Validation == nil }},
		{"/findings/x/validation", big, func(f model.Finding) bool { return f.Validation == nil }},
		{"/findings/x/other", `"s"`, func(f model.Finding) bool { return f.ValidationStatus == "s0" && f.Validation == nil }},
	}
	for _, tc := range cases {
		fs := newFs()
		applyValidationReplace(tc.path, json.RawMessage(tc.value), &fs, idx)
		if !tc.check(fs[0]) {
			t.Errorf("%s %s: finding = %+v", tc.path, tc.value[:min(len(tc.value), 20)], fs[0])
		}
	}
}

func TestDrainResultAtComplexity_OwaspCoverage(t *testing.T) {
	evts := []*model.AgUIEvent{
		{Type: model.EventStateSnapshot, AgentType: "owasp", Snapshot: json.RawMessage(`{"owasp_coverage":{"A01":{"found":1}}}`)},
	}
	res := drainResultAt(feed(evts), "a1", "", nopSink{})
	if len(res.OwaspCoverage) == 0 {
		t.Fatal("owasp coverage was not kept")
	}
}

// --- applyCrossAgentValidation (shares the re-vote helper) ---

func TestCrossAgentValidationComplexity_ReplacesPriorCheck(t *testing.T) {
	f := model.Finding{
		CrossAgentOrigins: []string{"a", "b", "c", "d"},
		Validation: map[string]interface{}{"checks": []interface{}{
			map[string]interface{}{"id": "cross_agent", "weight": 0.1},
			map[string]interface{}{"id": "pattern", "weight": 0.2, "result": "match"},
			"not-a-map",
		}},
	}
	out := applyCrossAgentValidation(f)
	checks := out.Validation["checks"].([]interface{})
	if len(checks) != 3 {
		t.Fatalf("checks = %v", checks)
	}
	last := checks[2].(map[string]interface{})
	if last["id"] != "cross_agent" || last["weight"] != 0.30 || last["reason"] != "confirmed by 4 additional agent(s)" {
		t.Fatalf("cross_agent check = %v", last)
	}
	assertVote(t, out, []service.VoterCheck{{ID: "pattern", Weight: 0.2, Result: "match"}, {ID: "cross_agent", Weight: 0.30, Result: "merged"}})
}
