package handler

// Feature 0110 §5.12 (D7, D17): GET /api/audits/{id}/cbom, tested with a mock
// audit service.
//
// [V] Calls made where the design names no shape:
//   - The handler is AuditHandler.GetCBOM(w, r); the server routes to it from
//     auditDetailRouter (tested in internal/server).
//   - The document is looked up as GetDocument(id, "cbom", "cbom").
//   - The 404 reason is derived from the audit when no document is stored:
//     cbom not in audit.Types -> not_requested; pqc_readiness.document
//     "dropped_for_size" or "not_stored" -> that value; anything else,
//     including no pqc_readiness at all (F12) -> not_built.
//   - An unknown audit is 404 {"error":"audit not found"}, as GET /api/audits/{id}.
//   - Unknown `format` is checked with a document stored; the 400 text is a
//     literal and does not echo the value.

import (
	"bytes"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/vulture/backend/internal/model"
	"github.com/vulture/backend/internal/requestid"
	"github.com/vulture/backend/internal/service"
	"github.com/vulture/backend/pkg/cbomcsv"
)

// mockAuditService (audit_handler_test.go) implements service.AuditService;
// these keep it compiling once the interface grows. No document is stored.
func (m *mockAuditService) SaveDocument(*model.AuditDocument) error { return nil }
func (m *mockAuditService) GetDocument(string, string, string) (*model.AuditDocument, error) {
	return nil, service.ErrNotFound
}

// cbomSvc0110 is a mockAuditService with configurable documents. It records
// the order of SaveDocument and Update calls for the stream tests.
type cbomSvc0110 struct {
	*mockAuditService
	saveDocFn func(*model.AuditDocument) error
	getDocFn  func(auditID, agentType, kind string) (*model.AuditDocument, error)
	calls     *[]string
}

func (s *cbomSvc0110) SaveDocument(d *model.AuditDocument) error {
	if s.calls != nil {
		*s.calls = append(*s.calls, "SaveDocument")
	}
	if s.saveDocFn != nil {
		return s.saveDocFn(d)
	}
	return nil
}

func (s *cbomSvc0110) GetDocument(auditID, agentType, kind string) (*model.AuditDocument, error) {
	if s.getDocFn != nil {
		return s.getDocFn(auditID, agentType, kind)
	}
	return nil, service.ErrNotFound
}

const cdxType0110 = "application/vnd.cyclonedx+json"

func sampleCBOM0110(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("../../pkg/cbomcsv/testdata/sample.cdx.json")
	if err != nil {
		t.Fatalf("read sample CBOM: %v", err)
	}
	return b
}

// cbomHandler0110 serves one audit with the given types and readiness block,
// and the given document (nil: none stored).
func cbomHandler0110(t *testing.T, types []string, readiness string, doc []byte) (*AuditHandler, *[3]string) {
	t.Helper()
	asked := &[3]string{}
	svc := &cbomSvc0110{
		mockAuditService: &mockAuditService{getFn: func(id string) (*model.Audit, error) {
			a := &model.Audit{ID: id, Types: types, Status: model.AuditStatusCompleted}
			if readiness != "" {
				a.PQCReadiness = json.RawMessage(readiness)
			}
			return a, nil
		}},
		getDocFn: func(a, ty, k string) (*model.AuditDocument, error) {
			*asked = [3]string{a, ty, k}
			if doc == nil {
				return nil, service.ErrNotFound
			}
			return &model.AuditDocument{AuditID: a, AgentType: ty, Kind: k, ContentType: cdxType0110, Body: doc}, nil
		},
	}
	return NewAuditHandler(svc), asked
}

func getCBOM0110(h *AuditHandler, target string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	w := httptest.NewRecorder()
	h.GetCBOM(w, req)
	return w
}

func mediaType0110(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	mt, _, err := mime.ParseMediaType(w.Header().Get("Content-Type"))
	if err != nil {
		t.Fatalf("Content-Type %q: %v", w.Header().Get("Content-Type"), err)
	}
	return mt
}

func TestCBOM_ServesStoredBytesAsCycloneDX_0110(t *testing.T) {
	doc := sampleCBOM0110(t)
	h, asked := cbomHandler0110(t, []string{"cwe", "cbom"}, `{"status":"complete","document":"included"}`, doc)
	w := getCBOM0110(h, "/api/audits/a-1/cbom")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", w.Code, w.Body.String())
	}
	if mt := mediaType0110(t, w); mt != cdxType0110 {
		t.Errorf("media type = %q, want %q (the CLI rejects anything else)", mt, cdxType0110)
	}
	if !bytes.Equal(w.Body.Bytes(), doc) {
		t.Errorf("body is not the stored bytes as they are (got %d bytes, want %d)", w.Body.Len(), len(doc))
	}
	if *asked != [3]string{"a-1", "cbom", "cbom"} {
		t.Errorf("document looked up as %v, want (a-1, cbom, cbom)", *asked)
	}
}

// Bytes the handler must not re-encode: whitespace and escapes survive.
func TestCBOM_DoesNotReencode_0110(t *testing.T) {
	doc := []byte("{ \"bomFormat\" : \"CycloneDX\",\n  \"specVersion\":\"1.6\", \"x\":\"\\u00e9\\/\" }")
	h, _ := cbomHandler0110(t, []string{"cbom"}, `{"document":"included"}`, doc)
	w := getCBOM0110(h, "/api/audits/a-1/cbom")
	if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), doc) {
		t.Fatalf("status %d, body %q; want 200 and %q", w.Code, w.Body.Bytes(), doc)
	}
}

func TestCBOM_CSVRenderedByCbomcsv_0110(t *testing.T) {
	doc := sampleCBOM0110(t)
	h, _ := cbomHandler0110(t, []string{"cbom"}, `{"document":"included"}`, doc)
	w := getCBOM0110(h, "/api/audits/a-42/cbom?format=csv")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); ct != "text/csv; charset=utf-8" {
		t.Errorf("Content-Type = %q, want text/csv; charset=utf-8", ct)
	}
	if cd := w.Header().Get("Content-Disposition"); cd != `attachment; filename="vulture-cbom-a-42.csv"` {
		t.Errorf("Content-Disposition = %q, want attachment; filename=\"vulture-cbom-a-42.csv\"", cd)
	}
	var want bytes.Buffer
	if err := cbomcsv.Write(&want, doc); err != nil {
		t.Fatalf("cbomcsv.Write: %v", err)
	}
	if !bytes.Equal(w.Body.Bytes(), want.Bytes()) {
		t.Errorf("CSV is not cbomcsv's rendering of the stored document (D7):\n got %q\nwant %q", w.Body.String(), want.String())
	}
	if first := strings.SplitN(w.Body.String(), "\n", 2)[0]; strings.TrimSpace(first) != strings.Join(cbomcsv.Header, ",") {
		t.Errorf("CSV header = %q, want %q", first, strings.Join(cbomcsv.Header, ","))
	}
}

func TestCBOM_UnknownFormatIs400Literal_0110(t *testing.T) {
	h, _ := cbomHandler0110(t, []string{"cbom"}, `{"document":"included"}`, sampleCBOM0110(t))
	for _, f := range []string{"xml", "sarif", "zz-echo-probe-0110"} {
		w := getCBOM0110(h, "/api/audits/a-1/cbom?format="+f)
		if w.Code != http.StatusBadRequest {
			t.Errorf("format=%s: status = %d, want 400", f, w.Code)
			continue
		}
		var body map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body["error"] == "" {
			t.Errorf("format=%s: body %q, want {\"error\": <literal>}", f, w.Body.String())
		}
		if strings.Contains(w.Body.String(), f) {
			t.Errorf("format=%s: the 400 echoes the caller's value: %s", f, w.Body.String())
		}
	}
}

type notFound0110 struct {
	Error  string `json:"error"`
	Reason string `json:"reason"`
}

func TestCBOM_404Reasons_0110(t *testing.T) {
	for _, tc := range []struct {
		name, readiness, want string
		types                 []string
	}{
		{"cbom not requested", "", "not_requested", []string{"cwe", "owasp"}},
		{"no readiness block (result frame lost, F12)", "", "not_built", []string{"cwe", "cbom"}},
		{"failed before a document existed", `{"status":"failed","document":"not_built"}`, "not_built", []string{"cbom"}},
		{"partial before a document existed", `{"status":"partial","document":"not_built"}`, "not_built", []string{"cbom"}},
		{"dropped for size (F13)", `{"status":"complete","document":"dropped_for_size"}`, "dropped_for_size", []string{"cbom"}},
		{"insert failed (F14)", `{"status":"complete","document":"not_stored"}`, "not_stored", []string{"cbom"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := cbomHandler0110(t, tc.types, tc.readiness, nil)
			for _, target := range []string{"/api/audits/a-1/cbom", "/api/audits/a-1/cbom?format=csv"} {
				w := getCBOM0110(h, target)
				if w.Code != http.StatusNotFound {
					t.Fatalf("%s: status = %d, want 404: %s", target, w.Code, w.Body.String())
				}
				if mt := mediaType0110(t, w); mt != "application/json" {
					t.Errorf("%s: 404 media type = %q, want application/json", target, mt)
				}
				var body notFound0110
				if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
					t.Fatalf("%s: 404 body %q: %v", target, w.Body.String(), err)
				}
				if body.Error != "no cbom document" || body.Reason != tc.want {
					t.Errorf("%s: 404 body = %+v, want error \"no cbom document\", reason %q", target, body, tc.want)
				}
			}
		})
	}
}

func TestCBOM_UnknownAuditIs404_0110(t *testing.T) {
	svc := &cbomSvc0110{mockAuditService: &mockAuditService{
		getFn: func(string) (*model.Audit, error) { return nil, service.ErrNotFound },
	}}
	w := getCBOM0110(NewAuditHandler(svc), "/api/audits/nope/cbom")
	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", w.Code)
	}
	var body map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if body["error"] != "audit not found" {
		t.Errorf("body = %s, want {\"error\":\"audit not found\"}", w.Body.String())
	}
}

const secret0110 = "pq://admin:hunter2@db.internal:5432/vulture"

func assertInternalError0110(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500: %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "hunter2") || strings.Contains(w.Body.String(), "db.internal") {
		t.Fatalf("500 body leaks the internal error (CWE-209): %s", w.Body.String())
	}
	var body map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("500 body %q: %v", w.Body.String(), err)
	}
	if body["error"] != "internal error" || body["request_id"] == "" {
		t.Errorf("500 body = %v, want {error: internal error, request_id: <id>} from writeInternalError", body)
	}
	if body["request_id"] != w.Header().Get(requestid.Header) {
		t.Errorf("500 request_id %q does not match the response header %q", body["request_id"], w.Header().Get(requestid.Header))
	}
}

func TestCBOM_DocumentStoreErrorIs500WithoutText_0110(t *testing.T) {
	svc := &cbomSvc0110{
		mockAuditService: &mockAuditService{getFn: func(id string) (*model.Audit, error) {
			return &model.Audit{ID: id, Types: []string{"cbom"}}, nil
		}},
		getDocFn: func(string, string, string) (*model.AuditDocument, error) {
			return nil, errors.New("query failed: " + secret0110)
		},
	}
	for _, target := range []string{"/api/audits/a-1/cbom", "/api/audits/a-1/cbom?format=csv"} {
		assertInternalError0110(t, getCBOM0110(NewAuditHandler(svc), target))
	}
}

func TestCBOM_AuditStoreErrorIs500WithoutText_0110(t *testing.T) {
	svc := &cbomSvc0110{mockAuditService: &mockAuditService{
		getFn: func(string) (*model.Audit, error) { return nil, errors.New("get audit: " + secret0110) },
	}}
	assertInternalError0110(t, getCBOM0110(NewAuditHandler(svc), "/api/audits/a-1/cbom"))
}
