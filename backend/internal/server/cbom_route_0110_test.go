package server

// Feature 0110 §5.12: GET /api/audits/{id}/cbom is dispatched inside
// auditDetailRouter by an isCbomPath check, like the cancel and comparison
// paths, so the one handler value both auth branches install (the local-mode
// fallback and registerAuthRoutes) serves it, read-only mode included.
//
// [V] The 401 / per-user status cases need a full server with auth and are
// left to the E2E suite (backend/test/e2e/cbom_document_test.go); here the
// router is wrapped exactly as both branches wrap it, minus authMW.

import (
	"bytes"
	"encoding/json"
	"mime"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"testing"

	"github.com/vulture/backend/internal/handler"
	"github.com/vulture/backend/internal/model"
	"github.com/vulture/backend/internal/repository"
	"github.com/vulture/backend/internal/service"
)

func TestIsCbomPath_0110(t *testing.T) {
	for path, want := range map[string]bool{
		"/api/audits/abc-123/cbom":       true,
		"/api/audits/abc-123":            false,
		"/api/audits/abc-123/comparison": false,
		"/api/audits/abc-123/cancel":     false,
		"/api/audits/abc-123/cbom/x":     false,
		"/api/audits/abc-123/cbomx":      false,
		"/api/memories/abc-123/cbom":     false,
	} {
		if got := isCbomPath(path); got != want {
			t.Errorf("isCbomPath(%q) = %v, want %v", path, got, want)
		}
	}
}

// cbomRouter0110 is auditDetailRouter over a real AuditHandler and service and
// a mock repository holding one cbom audit with a stored document.
func cbomRouter0110(t *testing.T, doc []byte) http.HandlerFunc {
	t.Helper()
	repo := &repository.MockAuditRepository{
		GetAuditFn: func(id string) (*model.Audit, error) {
			return &model.Audit{ID: id, Types: []string{"cwe", "cbom"}, Status: model.AuditStatusCompleted,
				PQCReadiness: json.RawMessage(`{"status":"complete","document":"included"}`)}, nil
		},
		GetAuditDocumentFn: func(auditID, agentType, kind string) (*model.AuditDocument, error) {
			if agentType != "cbom" || kind != "cbom" {
				return nil, nil
			}
			return &model.AuditDocument{AuditID: auditID, AgentType: agentType, Kind: kind,
				ContentType: "application/vnd.cyclonedx+json", Body: doc}, nil
		},
	}
	svc := service.NewAuditService(repo)
	streamH := handler.NewStreamHandler(svc, nil, nil, nil)
	return auditDetailRouter(handler.NewAuditHandler(svc), streamH)
}

func sampleDoc0110(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("../../pkg/cbomcsv/testdata/sample.cdx.json")
	if err != nil {
		t.Fatalf("read sample: %v", err)
	}
	return b
}

func serve0110(h http.HandlerFunc, target string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

func TestAuditDetailRouterServesCbom_0110(t *testing.T) {
	doc := sampleDoc0110(t)
	router := cbomRouter0110(t, doc)
	// Both branches install the router behind these two wrappers; the
	// read-only viewer (VULTURE_READONLY) must still serve the GET.
	for name, h := range map[string]http.HandlerFunc{
		"bare":      router,
		"local":     handler.MaskedValuesNoStore(ReadOnlyGuard(false, router)),
		"read-only": handler.MaskedValuesNoStore(ReadOnlyGuard(true, router)),
	} {
		rec := serve0110(h, "/api/audits/a-1/cbom")
		if rec.Code != http.StatusOK {
			t.Errorf("%s: status = %d, want 200: %s", name, rec.Code, rec.Body.String())
			continue
		}
		mt, _, _ := mime.ParseMediaType(rec.Header().Get("Content-Type"))
		if mt != "application/vnd.cyclonedx+json" {
			t.Errorf("%s: media type = %q; the route fell through to another handler", name, mt)
		}
		if !bytes.Equal(rec.Body.Bytes(), doc) {
			t.Errorf("%s: body is not the stored document", name)
		}

		csv := serve0110(h, "/api/audits/a-1/cbom?format=csv")
		if ct := csv.Header().Get("Content-Type"); csv.Code != http.StatusOK || ct != "text/csv; charset=utf-8" {
			t.Errorf("%s: ?format=csv = %d %q, want 200 text/csv; charset=utf-8", name, csv.Code, ct)
		}
	}
}

// The plain audit GET is unchanged by the new route.
func TestAuditDetailRouterGetStillServesAudit_0110(t *testing.T) {
	rec := serve0110(cbomRouter0110(t, sampleDoc0110(t)), "/api/audits/a-1")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var a map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &a); err != nil {
		t.Fatalf("GET /api/audits/a-1 is not the audit JSON: %v", err)
	}
	if string(a["id"]) != `"a-1"` {
		t.Errorf("audit id = %s, want \"a-1\"", a["id"])
	}
	if _, ok := a["pqc_readiness"]; !ok {
		t.Error("GET /api/audits/{id} does not serve pqc_readiness")
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("CycloneDX")) {
		t.Error("GET /api/audits/{id} serves the document")
	}
}

// [V] Both /api/audits/ registrations install the same auditDetailH value, so
// one isCbomPath check inside it covers both auth branches. The design names
// the router and the check, not this source text: the count pins today's
// wiring (two registrations) as the cheapest guard on the auth branch.
var auditsDetailRegRe0110 = regexp.MustCompile(`mux\.HandleFunc\("/api/audits/",[^\n]*auditDetailH\)`)

func TestBothAuthBranchesInstallTheDetailRouter_0110(t *testing.T) {
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatalf("read server.go: %v", err)
	}
	if n := len(auditsDetailRegRe0110.FindAll(src, -1)); n != 2 {
		t.Errorf("/api/audits/ is registered with auditDetailH %d time(s), want 2 (local-mode and auth branches)", n)
	}
	if !regexp.MustCompile(`isCbomPath\(r\.URL\.Path\)`).Match(src) {
		t.Error("auditDetailRouter has no isCbomPath dispatch")
	}
}
