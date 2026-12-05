package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/vulture/backend/internal/model"
)

// Feature 0110: the paths of the cbom helpers the frozen tests do not reach.

func TestSnapshotReadiness_0110(t *testing.T) {
	for in, want := range map[string]string{
		`not json`:                         "",
		`{"score":1}`:                      "",
		`{"pqc_readiness":null}`:           "",
		`{"pqc_readiness":{"status":"x"}}`: `{"status":"x"}`,
	} {
		if got := string(snapshotReadiness(json.RawMessage(in))); got != want {
			t.Errorf("snapshotReadiness(%s) = %q, want %q", in, got, want)
		}
	}
}

// A failed save with no readiness block still records why there is no
// document, so /cbom answers not_stored rather than not_built.
func TestWithDocumentStatus_NoBlock_0110(t *testing.T) {
	for _, in := range []string{"", "null", "[1,2]"} {
		var got map[string]string
		if err := json.Unmarshal(withDocumentStatus(json.RawMessage(in), docNotStored), &got); err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if got["document"] != docNotStored {
			t.Errorf("%q: block = %v, want document not_stored", in, got)
		}
	}
}

func TestStoreCbomDocument_NoReadinessMarksNotStored_0110(t *testing.T) {
	svc := &cbomSvc0110{
		mockAuditService: &mockAuditService{},
		saveDocFn:        func(*model.AuditDocument) error { return errors.New("boom") },
	}
	h := NewStreamHandler(svc, &mockSourceService{}, &mockStreamService{}, nil)
	res := DrainResult{CbomDocument: json.RawMessage(`{"bomFormat":"CycloneDX"}`)}
	h.storeCbomDocument("a-1", &res)
	if res.CbomDocument != nil {
		t.Error("the document was kept after the save")
	}
	if res.DegradedReason != cbomNotStoredReason {
		t.Errorf("degraded reason = %q", res.DegradedReason)
	}
	audit := &model.Audit{Types: []string{"cbom"}, PQCReadiness: res.PQCReadiness}
	if r := cbomMissingReason(audit); r != cbomReasonNotStored {
		t.Errorf("reason = %q, want not_stored", r)
	}
}

// A stored document cbomcsv cannot read is a 500 through writeInternalError,
// never a half-written CSV.
func TestCBOM_CSVOfUnreadableDocumentIs500_0110(t *testing.T) {
	h, _ := cbomHandler0110(t, []string{"cbom"}, `{"document":"included"}`, []byte(`{"bomFormat":"SPDX"}`))
	w := getCBOM0110(h, "/api/audits/a-1/cbom?format=csv")
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", w.Code)
	}
	if strings.HasPrefix(w.Header().Get("Content-Type"), "text/csv") || w.Header().Get("Content-Disposition") != "" {
		t.Errorf("CSV headers set on a failed render: %v", w.Header())
	}
}

// A stored readiness value other than the two curated ones is never echoed.
func TestCbomMissingReason_UnknownValueIsNotBuilt_0110(t *testing.T) {
	audit := &model.Audit{Types: []string{"cbom"}, PQCReadiness: json.RawMessage(`{"document":"<script>"}`)}
	if r := cbomMissingReason(audit); r != cbomReasonNotBuilt {
		t.Errorf("reason = %q, want not_built", r)
	}
}
