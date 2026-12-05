package server

// Characterization tests written before the complexity refactor of
// NewWithRegistry, auditDetailRouter and registerAuthRoutes. They pin what
// the code does today (status, body, which handler ran), so the refactor
// can show it changed nothing.

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vulture/backend/internal/config"
	"github.com/vulture/backend/internal/handler"
	"github.com/vulture/backend/internal/model"
	"github.com/vulture/backend/internal/repository"
	"github.com/vulture/backend/internal/service"
	"github.com/vulture/backend/pkg/pluginregistry"
)

// --- auditDetailRouter ---

// The fakes record which service method a request reached.
type cxLineageSvc struct {
	service.LineageService
	calls *[]string
}

func (f cxLineageSvc) ListByAudit(string) ([]model.FindingLineage, error) {
	*f.calls = append(*f.calls, "lineage")
	return nil, nil
}

type cxProveSvc struct {
	service.ProveService
	calls *[]string
}

func (f cxProveSvc) GetResults(string) ([]model.ProveResult, error) {
	*f.calls = append(*f.calls, "prove-results")
	return nil, nil
}

func (f cxProveSvc) GetSummary(string) (*model.ProveSummary, error) {
	*f.calls = append(*f.calls, "prove-summary")
	return &model.ProveSummary{}, nil
}

type cxDiscoverSvc struct {
	service.DiscoverService
	calls *[]string
}

func (f cxDiscoverSvc) GetResultByAuditID(string) (*model.DiscoverResult, error) {
	*f.calls = append(*f.calls, "discover")
	return &model.DiscoverResult{}, nil
}

// cxDetailRouter builds the real router over a mock repository that knows no
// audit. With withSubHandlers the lineage, prove and discover handlers are set
// AFTER the router is built, as NewWithRegistry does.
func cxDetailRouter(withSubHandlers bool) (http.HandlerFunc, *[]string) {
	calls := &[]string{}
	repo := &repository.MockAuditRepository{
		GetAuditFn: func(string) (*model.Audit, error) {
			*calls = append(*calls, "get-audit")
			return nil, nil
		},
	}
	svc := service.NewAuditService(repo)
	streamH := handler.NewStreamHandler(svc, nil, nil, nil)
	router := auditDetailRouter(handler.NewAuditHandler(svc), streamH)
	if withSubHandlers {
		streamH.SetLineageHandler(handler.NewLineageHandler(cxLineageSvc{calls: calls}))
		streamH.SetProveHandler(handler.NewProveHandler(cxProveSvc{calls: calls}))
		streamH.SetDiscoverHandler(handler.NewDiscoverHandler(cxDiscoverSvc{calls: calls}))
	}
	return router, calls
}

type cxDetailCase struct {
	method, path string
	code         int
	body         string // substring the body must contain
	calls        string // comma list of recorded calls
}

func runDetailCases(t *testing.T, withSub bool, cases []cxDetailCase) {
	t.Helper()
	for _, c := range cases {
		router, calls := cxDetailRouter(withSub)
		rec := httptest.NewRecorder()
		router(rec, httptest.NewRequest(c.method, c.path, nil))
		got := strings.Join(*calls, ",")
		if rec.Code != c.code || got != c.calls || !strings.Contains(rec.Body.String(), c.body) {
			t.Errorf("%s %s (sub=%v): got %d %q calls=%q; want %d ~%q calls=%q",
				c.method, c.path, withSub, rec.Code, rec.Body.String(), got, c.code, c.body, c.calls)
		}
	}
}

func TestAuditDetailRouter_Complexity_NoSubHandlers(t *testing.T) {
	runDetailCases(t, false, []cxDetailCase{
		{http.MethodGet, "/api/audits/a1/lineage", 404, `"not found"`, ""},
		{http.MethodGet, "/api/audits/a1/prove-results", 404, `"not found"`, ""},
		{http.MethodGet, "/api/audits/a1/prove-summary", 404, `"not found"`, ""},
		{http.MethodGet, "/api/audits/a1/discover-result", 404, `"not found"`, ""},
		// Not GET: these fall to the last check, which 404s.
		{http.MethodPost, "/api/audits/a1/lineage", 404, `"not found"`, ""},
		{http.MethodPost, "/api/audits/a1/comparison", 404, `"not found"`, ""},
		{http.MethodPost, "/api/audits/a1/cbom", 404, `"not found"`, ""},
		{http.MethodDelete, "/api/audits/a1", 404, `"not found"`, ""},
		// Stream token answers any method; it refuses GET itself.
		{http.MethodGet, "/api/audits/a1/stream-token", 405, "method not allowed", ""},
		// Cancel answers any method; it refuses GET itself.
		{http.MethodGet, "/api/audits/a1/cancel", 405, "method not allowed", ""},
		// The stream path answers any method and looks the audit up.
		{http.MethodGet, "/api/audits/a1/stream", 404, "audit not found", "get-audit"},
		{http.MethodPost, "/api/audits/a1/stream", 404, "audit not found", "get-audit"},
		{http.MethodGet, "/api/audits/a1/comparison", 404, "audit not found", "get-audit"},
		{http.MethodGet, "/api/audits/a1/cbom", 404, "", "get-audit"},
		{http.MethodGet, "/api/audits/a1", 404, "audit not found", "get-audit"},
		// GET on the masked-values path goes to the rate-limited handler.
		{http.MethodGet, "/api/audits/a1/findings/f1/masked", 404, "", "get-audit"},
		// Any other method on it falls through to the 404.
		{http.MethodPost, "/api/audits/a1/findings/f1/masked", 404, `"not found"`, ""},
	})
}

func TestAuditDetailRouter_Complexity_WithSubHandlers(t *testing.T) {
	runDetailCases(t, true, []cxDetailCase{
		{http.MethodGet, "/api/audits/a1/lineage", 200, "[]", "lineage"},
		{http.MethodGet, "/api/audits/a1/prove-results", 200, "", "prove-results"},
		{http.MethodGet, "/api/audits/a1/prove-summary", 200, "", "prove-summary"},
		{http.MethodGet, "/api/audits/a1/discover-result", 200, "", "discover"},
		{http.MethodPost, "/api/audits/a1/prove-results", 404, `"not found"`, ""},
		{http.MethodPost, "/api/audits/a1/discover-result", 404, `"not found"`, ""},
	})
}

// --- NewWithRegistry ---

// cxConfig is a Mode B config on a throwaway SQLite file.
func cxConfig(t *testing.T) *config.Config {
	t.Helper()
	t.Setenv("VULTURE_DISABLE_SUPERVISOR", "true")
	if err := ConfigureTrustedProxies(nil); err != nil {
		t.Fatalf("ConfigureTrustedProxies: %v", err)
	}
	t.Cleanup(func() { _ = ConfigureTrustedProxies(nil) })
	return &config.Config{
		Port:       "0",
		ListenAddr: "127.0.0.1:0",
		DBPath:     filepath.Join(t.TempDir(), "cx.db"),
		JWTSecret:  strings.Repeat("k", 40),
		AgentToken: "agent-token-for-mode-b",
		Agents:     map[string]config.AgentConfig{},
	}
}

func cxWantErr(t *testing.T, cfg *config.Config, want string) {
	t.Helper()
	srv, err := NewWithRegistry(cfg, nil)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("err = %v, want it to contain %q", err, want)
	}
	if srv != nil {
		t.Fatal("server must be nil on error")
	}
}

func TestNewWithRegistry_Complexity_ShortJWTSecret(t *testing.T) {
	cfg := cxConfig(t)
	cfg.JWTSecret = "short"
	cxWantErr(t, cfg, "VULTURE_JWT_SECRET is 5 bytes")
}

func TestNewWithRegistry_Complexity_BadTrustedProxy(t *testing.T) {
	cfg := cxConfig(t)
	cfg.TrustedProxies = []string{"not-an-ip/x"}
	cxWantErr(t, cfg, "configure trusted proxies: ")
}

func TestNewWithRegistry_Complexity_BadDatabase(t *testing.T) {
	cfg := cxConfig(t)
	cfg.DBPath = filepath.Join(t.TempDir(), "missing-dir", "sub", "cx.db")
	srv, err := NewWithRegistry(cfg, nil)
	if err != nil && !strings.HasPrefix(err.Error(), "open database: ") {
		t.Fatalf("err = %v, want open database prefix", err)
	}
	if err != nil && srv != nil {
		t.Fatal("server must be nil on error")
	}
}

func TestNewWithRegistry_Complexity_LocalModeNotLoopback(t *testing.T) {
	cfg := cxConfig(t)
	t.Setenv("VULTURE_HOME", t.TempDir())
	t.Setenv("VULTURE_LOCAL_DEV_PASSWORD_FILE", filepath.Join(t.TempDir(), "pw"))
	t.Setenv("VULTURE_SUPERVISOR_AUDITS_DIR", t.TempDir())
	cfg.LocalMode = true
	cfg.ListenAddr = "0.0.0.0:0"
	cxWantErr(t, cfg, "is not loopback")
}

func TestNewWithRegistry_Complexity_StagingRootFaultIsLogged(t *testing.T) {
	cfg := cxConfig(t)
	t.Setenv("VULTURE_HOME", t.TempDir())
	t.Setenv("VULTURE_LOCAL_DEV_PASSWORD_FILE", filepath.Join(t.TempDir(), "pw"))
	// A regular file in the path, so the staging root cannot be made.
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VULTURE_SUPERVISOR_AUDITS_DIR", filepath.Join(blocker, "audits"))
	cfg.LocalMode = true
	logs := cxCaptureLog(t)
	if _, err := NewWithRegistry(cfg, nil); err != nil {
		t.Fatalf("a staging root fault must not stop start: %v", err)
	}
	if !strings.Contains(logs.String(), "[staging] plugin staging root ") {
		t.Fatalf("want the staging root log line, got %q", logs.String())
	}
	// The startup sweep runs in the background; it fails on the same path.
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logs.String(), "[staging] startup sweep error (continuing): ") {
		if time.Now().After(deadline) {
			t.Fatalf("want the sweep error log line, got %q", logs.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// cxLog is a log sink that is safe to read while a goroutine writes to it.
type cxLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *cxLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *cxLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// cxCaptureLog sends the standard logger to a cxLog until the test ends.
func cxCaptureLog(t *testing.T) *cxLog {
	t.Helper()
	logs := &cxLog{}
	log.SetOutput(logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return logs
}

func TestNewWithRegistry_Complexity_RegistryWithSupervisorDisabled(t *testing.T) {
	cfg := cxConfig(t) // sets VULTURE_DISABLE_SUPERVISOR=true
	reg, err := pluginregistry.Build(pluginregistry.LoadOptions{
		BuiltinDir:     t.TempDir(),
		IncludeVirtual: true,
		Logger:         log.New(io.Discard, "", 0),
	}, "")
	if err != nil {
		t.Fatalf("plugin registry: %v", err)
	}
	logs := cxCaptureLog(t)
	srv, err := NewWithRegistry(cfg, reg)
	if err != nil {
		t.Fatalf("NewWithRegistry: %v", err)
	}
	if srv.Supervisor() != nil {
		t.Fatal("VULTURE_DISABLE_SUPERVISOR=true must leave no supervisor")
	}
	want := fmt.Sprintf("plugin registry: %d plugins (%d enabled)", len(reg.All()), len(reg.Enabled()))
	if !strings.Contains(logs.String(), want) {
		t.Fatalf("want %q in the log, got %q", want, logs.String())
	}
}

func TestNewWithRegistry_Complexity_NoAgentToken(t *testing.T) {
	cfg := cxConfig(t)
	cfg.AgentToken = ""
	cxWantErr(t, cfg, "VULTURE_AGENT_TOKEN is required")
}

func TestNewWithRegistry_Complexity_BrokerBadMintKey(t *testing.T) {
	cfg := cxConfig(t)
	cfg.Broker.Enabled = true
	cfg.Broker.MintKey = "not a pem key"
	cxWantErr(t, cfg, "build llm broker: ")
}

func TestNewWithRegistry_Complexity_BrokerOnSQLite(t *testing.T) {
	cfg := cxConfig(t)
	cfg.Broker.Enabled = true
	srv, err := NewWithRegistry(cfg, nil)
	if err != nil {
		t.Fatalf("NewWithRegistry: %v", err)
	}
	if srv.Broker() == nil || !srv.Broker().Enabled {
		t.Fatal("broker must be enabled on SQLite")
	}
}

func TestNewWithRegistry_Complexity_BrokerOff(t *testing.T) {
	srv, err := NewWithRegistry(cxConfig(t), nil)
	if err != nil {
		t.Fatalf("NewWithRegistry: %v", err)
	}
	if srv.Broker() == nil || srv.Broker().Enabled {
		t.Fatal("broker must be the inert one when off")
	}
	if srv.Supervisor() != nil {
		t.Fatal("no supervisor without a registry")
	}
}

// --- registerAuthRoutes ---

func cxServe(t *testing.T, h http.Handler, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader("{}")))
	return rec
}

func TestRegisterAuthRoutes_Complexity_RegistrationClosed(t *testing.T) {
	cfg := cxConfig(t)
	cfg.AllowOpenRegistration = false
	srv, err := NewWithRegistry(cfg, nil)
	if err != nil {
		t.Fatalf("NewWithRegistry: %v", err)
	}
	rec := cxServe(t, srv.Handler(), http.MethodPost, "/api/auth/register")
	if rec.Code != http.StatusForbidden ||
		rec.Body.String() != `{"error":"open registration disabled; contact an administrator"}` ||
		rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("got %d %q %q", rec.Code, rec.Body.String(), rec.Header().Get("Content-Type"))
	}
}

func TestRegisterAuthRoutes_Complexity_RegistrationOpen(t *testing.T) {
	cfg := cxConfig(t)
	cfg.AllowOpenRegistration = true
	srv, err := NewWithRegistry(cfg, nil)
	if err != nil {
		t.Fatalf("NewWithRegistry: %v", err)
	}
	rec := cxServe(t, srv.Handler(), http.MethodPost, "/api/auth/register")
	if rec.Code == http.StatusForbidden {
		t.Fatalf("open registration must not 403: %d %q", rec.Code, rec.Body.String())
	}
}

func TestRegisterAuthRoutes_Complexity_APIKeyRoutes(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		cfg := cxConfig(t)
		cfg.APIKeysEnabled = enabled
		srv, err := NewWithRegistry(cfg, nil)
		if err != nil {
			t.Fatalf("NewWithRegistry: %v", err)
		}
		rec := cxServe(t, srv.Handler(), http.MethodGet, "/api/api-keys")
		// Registered: auth refuses the bare request (401). Not registered: 404.
		want := http.StatusNotFound
		if enabled {
			want = http.StatusUnauthorized
		}
		if rec.Code != want {
			t.Errorf("enabled=%v: got %d, want %d", enabled, rec.Code, want)
		}
	}
}

func TestRegisterAuthRoutes_Complexity_APIKeyRPMEnv(t *testing.T) {
	// Each value must leave the server buildable; the number only tunes a
	// rate limit, which these cases do not reach.
	for _, v := range []string{"", "120", "0", "-3", "abc"} {
		t.Setenv("VULTURE_APIKEY_RPM", v)
		srv, err := NewWithRegistry(cxConfig(t), nil)
		if err != nil {
			t.Fatalf("RPM=%q: %v", v, err)
		}
		if rec := cxServe(t, srv.Handler(), http.MethodGet, "/api/audits"); rec.Code != http.StatusUnauthorized {
			t.Errorf("RPM=%q: /api/audits got %d, want 401", v, rec.Code)
		}
	}
}

func TestRegisterAuthRoutes_Complexity_FindingLabelRoute(t *testing.T) {
	srv, err := NewWithRegistry(cxConfig(t), nil)
	if err != nil {
		t.Fatalf("NewWithRegistry: %v", err)
	}
	if rec := cxServe(t, srv.Handler(), http.MethodPost, "/api/findings/f1/label"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("/api/findings/ got %d, want 401", rec.Code)
	}
}

// --- helpers split out of NewWithRegistry and registerAuthRoutes ---

func TestBrokerStore_Complexity_NoDatabase(t *testing.T) {
	if db, _ := brokerStore(nil, nil); db != nil {
		t.Fatal("no database must give a nil store")
	}
}

func TestBuildBroker_Complexity_EnabledWithoutDatabaseIsInert(t *testing.T) {
	cfg := &config.Config{}
	cfg.Broker.Enabled = true
	b, err := buildBroker(cfg, nil, nil)
	if err != nil || b == nil || b.Enabled {
		t.Fatalf("got %+v, %v; want the inert broker", b, err)
	}
}

func TestAPIKeyRPMFromEnv_Complexity(t *testing.T) {
	for v, want := range map[string]int{
		"": 60, "120": 120, "1": 1, "0": 60, "-3": 60, "abc": 60, "12x": 60,
	} {
		t.Setenv("VULTURE_APIKEY_RPM", v)
		if got := apiKeyRPMFromEnv(); got != want {
			t.Errorf("VULTURE_APIKEY_RPM=%q: got %d, want %d", v, got, want)
		}
	}
}

func TestRegisterFindingLabelRoutes_Complexity_NoDatabase(t *testing.T) {
	mux := http.NewServeMux()
	registerFindingLabelRoutes(mux, nil, nil, nil, false)
	if rec := cxServe(t, mux, http.MethodPost, "/api/findings/f1/label"); rec.Code != http.StatusNotFound {
		t.Fatalf("no database: /api/findings/ got %d, want 404", rec.Code)
	}
}
