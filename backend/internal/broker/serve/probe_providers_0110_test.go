package serve

// 0110 (user decision, 2026-12-05): "for every model, if the configuration
// file is not having the context length setting a remote check against the
// API must be done". With VULTURE_LLM_CTX_SIZE unset, the broker now asks the
// model's own API for its window, whatever the provider: local, remote
// gateway or cloud. It replaces 0074's "cloud and remote are never probed".
//
// One request shape per provider, with the same base URL and key the LLM
// calls use, through the same egress validator:
//   - openai / openai-compatible: GET {base}/models (Bearer key). A LOCAL
//     server is first asked LM Studio's root listing; a remote one never is.
//   - anthropic: GET {base}/v1/models/{id} (x-api-key, anthropic-version).
//   - gemini: GET {base}/models/{id} (x-goog-api-key).
//
// Fields, first one present wins: loaded_context_length > max_model_len >
// the provider's published limit (context_length, max_input_tokens,
// inputTokenLimit). An answer above the registry's largest window is accepted
// up to modelmeta.MaxMeasuredWindow. A rejected key (401/403) is a permanent
// verdict, like a missing listing, and so is a listing too large to read
// whole. After an overflow, a PUBLISHED limit that does not lower the window
// in force is not trusted again; a loaded window (loaded_context_length,
// max_model_len) is re-measured as in 0074.
//
// The cloud bodies below are SYNTHETIC, shaped from each provider's published
// API reference; they were not captured live.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vulture/backend/internal/broker/egress"
)

const (
	syntheticOpenRouterListing = `{"data":[{"id":"qwen/qwen3.8-27b","context_length":131072,` +
		`"top_provider":{"context_length":65536}}]}`
	syntheticAnthropicModel = `{"type":"model","id":"claude-opus-5-5","display_name":"Claude Opus 5.5",` +
		`"max_input_tokens":1000000,"max_tokens":128000}`
	syntheticGeminiModel = `{"name":"models/gemini-3-pro","inputTokenLimit":2097152,"outputTokenLimit":65536}`
	syntheticOpenAIList  = `{"object":"list","data":[{"id":"gpt-4o","object":"model","owned_by":"system"}]}`
)

// seenRequest is what a recordingServer keeps of one request.
type seenRequest struct {
	path   string
	header http.Header
}

// recordingServer answers fixed bodies by path (404 elsewhere, or status for
// every path when set) and records every request.
type recordingServer struct {
	srv    *httptest.Server
	mu     sync.Mutex
	seen   []seenRequest
	status int
}

func newRecordingServer(t *testing.T, bodies map[string]string) *recordingServer {
	t.Helper()
	s := &recordingServer{}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.seen = append(s.seen, seenRequest{path: r.URL.Path, header: r.Header.Clone()})
		status := s.status
		s.mu.Unlock()
		if status != 0 {
			http.Error(w, "no", status)
			return
		}
		body, ok := bodies[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *recordingServer) requests() []seenRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]seenRequest(nil), s.seen...)
}

// providerTarget is a probe target for provider on a loopback test server;
// remote makes the probe treat the server as a remote host.
func providerTarget(provider, base, key, model string, remote bool) probeTarget {
	allow := egress.NewAllowlist(provider)
	return probeTarget{
		provider: provider, baseURL: base, key: key, model: model,
		newSSRF: func(r egress.Resolver) egress.SSRFValidator {
			return egress.NewSSRFValidatorAllowingLocal(allow, r)
		},
		lookup: loopback,
		local:  func(string) bool { return !remote },
	}
}

// onlyPath fails unless the server saw exactly one request, on path.
func onlyPath(t *testing.T, s *recordingServer, path string) seenRequest {
	t.Helper()
	got := s.requests()
	if len(got) != 1 || got[0].path != path {
		paths := make([]string, len(got))
		for i, r := range got {
			paths[i] = r.path
		}
		t.Fatalf("requests = %q, want exactly [%q]", paths, path)
	}
	return got[0]
}

func TestProbe_RemoteGatewayIsAskedOnlyForItsModelsListing_0110(t *testing.T) {
	s := newRecordingServer(t, map[string]string{"/api/v1/models": syntheticOpenRouterListing})
	w, err := fetchLoadedWindow(context.Background(),
		providerTarget("openai-compatible", s.srv.URL+"/api/v1", "k", "openai/qwen/qwen3.8-27b", true))
	if err != nil || w != 131_072 {
		t.Fatalf("window = %d, %v; want 131072 (context_length)", w, err)
	}
	req := onlyPath(t, s, "/api/v1/models")
	if got := req.header.Get("Authorization"); got != "Bearer k" {
		t.Fatalf("Authorization = %q, want the configured key as Bearer", got)
	}
}

func TestProbe_AnthropicReadsMaxInputTokens_0110(t *testing.T) {
	for _, model := range []string{"claude-opus-5-5", "anthropic/claude-opus-5-5"} {
		t.Run(model, func(t *testing.T) {
			s := newRecordingServer(t, map[string]string{"/v1/models/claude-opus-5-5": syntheticAnthropicModel})
			w, err := fetchLoadedWindow(context.Background(),
				providerTarget("anthropic", s.srv.URL, "ak", model, true))
			if err != nil || w != 1_000_000 {
				t.Fatalf("window = %d, %v; want 1000000 (max_input_tokens)", w, err)
			}
			req := onlyPath(t, s, "/v1/models/claude-opus-5-5")
			if req.header.Get("x-api-key") != "ak" || req.header.Get("anthropic-version") == "" {
				t.Fatalf("headers = %v, want x-api-key and anthropic-version", req.header)
			}
			if req.header.Get("Authorization") != "" {
				t.Fatal("the Anthropic key must not also be sent as a Bearer token")
			}
		})
	}
}

func TestProbe_GeminiReadsInputTokenLimitAboveTheRegistryMaximum_0110(t *testing.T) {
	for _, model := range []string{"gemini-3-pro", "gemini/gemini-3-pro", "models/gemini-3-pro"} {
		t.Run(model, func(t *testing.T) {
			s := newRecordingServer(t, map[string]string{"/v1beta/models/gemini-3-pro": syntheticGeminiModel})
			w, err := fetchLoadedWindow(context.Background(),
				providerTarget("gemini", s.srv.URL+"/v1beta", "gk", model, true))
			if err != nil || w != 2_097_152 {
				t.Fatalf("window = %d, %v; want 2097152 (inputTokenLimit, above the registry)", w, err)
			}
			req := onlyPath(t, s, "/v1beta/models/gemini-3-pro")
			if req.header.Get("x-goog-api-key") != "gk" || req.header.Get("Authorization") != "" {
				t.Fatalf("headers = %v, want x-goog-api-key only", req.header)
			}
		})
	}
}

func TestProbe_OpenAIWithoutAWindowFieldIsAPermanentNoValue_0110(t *testing.T) {
	s := newRecordingServer(t, map[string]string{"/v1/models": syntheticOpenAIList})
	_, err := fetchLoadedWindow(context.Background(), providerTarget("openai", s.srv.URL+"/v1", "ok", "gpt-4o", true))
	if !isPermanentProbeError(err) {
		t.Fatalf("err = %v, want a permanent no-value (the table stands, no re-asking)", err)
	}
	onlyPath(t, s, "/v1/models")
}

func TestProbe_CloudProviderWithNoWindowLeavesTheTable_0110(t *testing.T) {
	s := newRecordingServer(t, map[string]string{"/v1/models": syntheticOpenAIList})
	b := probeBroker(t, "openai", s.srv.URL+"/v1", "gpt-4o", true)
	deadline := time.Now().Add(probeSettle)
	for len(s.requests()) == 0 && time.Now().Before(deadline) {
		touch(b)
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	w, src := windowOf(t, b)
	assertWindow(t, w, src, 128_000, "table")
	onlyPath(t, s, "/v1/models")
}

func TestProbe_RejectedKeyIsAPermanentVerdict_0110(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		s := newRecordingServer(t, nil)
		s.status = status
		_, err := fetchLoadedWindow(context.Background(),
			providerTarget("openai-compatible", s.srv.URL+"/v1", "bad", "m", true))
		if !isPermanentProbeError(err) {
			t.Fatalf("status %d: err = %v, want a permanent verdict", status, err)
		}
	}
}

func TestProbe_ServerErrorStaysTransient_0110(t *testing.T) {
	s := newRecordingServer(t, nil)
	s.status = http.StatusBadGateway
	_, err := fetchLoadedWindow(context.Background(), providerTarget("openai-compatible", s.srv.URL+"/v1", "", "m", true))
	if err == nil || isPermanentProbeError(err) {
		t.Fatalf("err = %v, want a transient failure", err)
	}
}

func TestProbe_VLLMListingIsRead_0110(t *testing.T) {
	u := newUpstream(t, map[string]string{"/v1/models": "synthetic_vllm_v1_models.json"})
	b := probeBroker(t, "openai-compatible", u.v1(), belowGuessModel, true)
	w, src := eventuallySource(t, b, "probe")
	assertWindow(t, w, src, 8_192, "probe")
}

func TestProbe_CapturedStrataListing_0110(t *testing.T) {
	u := newUpstream(t, map[string]string{"/v1/models": "captured_strata_v1_models.json"})
	b := probeBroker(t, "openai-compatible", u.v1(), "openai/"+strataModel, true)
	w, src := eventuallySource(t, b, "probe")
	assertWindow(t, w, src, 262_144, "probe")
}

func TestProbe_PlausibleCeilingStillRejectsGarbage_0110(t *testing.T) {
	s := newRecordingServer(t, map[string]string{"/v1/models": `{"data":[{"id":"m","context_length":1099511627776}]}`})
	_, err := fetchLoadedWindow(context.Background(), providerTarget("openai-compatible", s.srv.URL+"/v1", "", "m", true))
	if err == nil {
		t.Fatal("a window of 2^40 was accepted; above modelmeta.MaxMeasuredWindow is no value")
	}
}

// An overflow says the window in force was too large. A published limit that
// does not lower it is the same wrong number: it is not stored again, the
// registry guess stands, and the API is not asked again.
func TestProbe_OverflowWithAnUnchangedPublishedLimitIsNotTrustedAgain_0110(t *testing.T) {
	shortCooldown(t)
	s := newScriptedListing(t)
	s.set(`{"data":[{"id":"` + capturedLoadedModel + `","context_length":65536}]}`) // above the 32768 guess
	b := probeBroker(t, "openai-compatible", s.srv.URL+"/v1", capturedLoadedModel, true)
	pollWindow(t, b, 65_536)
	b.probe.onOverflow()
	afterRequestsN(t, b, s, 2)
	time.Sleep(2 * probeCooldown)
	readAcrossCooldowns(b, 6)
	w, src := windowOf(t, b)
	assertWindow(t, w, src, 32_768, "family")
	if n := s.count(); n != 2 {
		t.Fatalf("%d requests, want 2: an untrusted answer ends the probing", n)
	}
}

// A loaded window is what the server runs the model at; after an overflow it
// is re-measured and kept, as in 0074 (strata stays at 262144 after one
// overflow instead of dropping to the 32K guess until restart).
func TestProbe_OverflowWithAnUnchangedLoadedWindowKeepsIt_0110(t *testing.T) {
	shortCooldown(t)
	s := newScriptedListing(t)
	s.set(listingFor(capturedLoadedModel, 65_536))
	b := probeBroker(t, "openai-compatible", s.srv.URL+"/v1", capturedLoadedModel, true)
	pollWindow(t, b, 65_536)
	b.probe.onOverflow()
	afterRequestsN(t, b, s, 2)
	time.Sleep(2 * probeCooldown)
	w, src := windowOf(t, b)
	assertWindow(t, w, src, 65_536, "probe")
}

// A gateway listing all its models is large: OpenRouter's measured 927,529
// bytes on 2026-12-05. A listing several times that size is still read whole.
func TestProbe_LargeGatewayListingIsReadWhole_0110(t *testing.T) {
	pad := `{"id":"other/model","context_length":4096,"description":"` + strings.Repeat("x", 4000) + `"},`
	body := `{"data":[` + strings.Repeat(pad, 1000) + `{"id":"m","context_length":131072}]}` // ~4 MB
	s := newRecordingServer(t, map[string]string{"/v1/models": body})
	w, err := fetchLoadedWindow(context.Background(), providerTarget("openai-compatible", s.srv.URL+"/v1", "", "m", true))
	if err != nil || w != 131_072 {
		t.Fatalf("window = %d, %v; want 131072 from the end of a ~4 MB listing", w, err)
	}
}

// A listing larger than the read cap cannot be read whole now or later: a
// permanent verdict, so the key is not sent again every cooldown.
func TestProbe_OversizedListingIsAPermanentNoValue_0110(t *testing.T) {
	body := `{"pad":"` + strings.Repeat("x", probeMaxBody) + `"}`
	s := newRecordingServer(t, map[string]string{"/v1/models": body})
	_, err := fetchLoadedWindow(context.Background(), providerTarget("openai-compatible", s.srv.URL+"/v1", "", "m", true))
	if !isPermanentProbeError(err) {
		t.Fatalf("err = %v, want a permanent verdict for a listing over the cap", err)
	}
}

func TestProbe_OverflowWithALowerAnswerIsTrusted_0110(t *testing.T) {
	shortCooldown(t)
	s := newScriptedListing(t)
	s.set(listingFor(capturedLoadedModel, 65_536))
	b := probeBroker(t, "openai-compatible", s.srv.URL+"/v1", capturedLoadedModel, true)
	pollWindow(t, b, 65_536)
	s.set(listingFor(capturedLoadedModel, 16_384))
	b.probe.onOverflow()
	w, src := pollWindow(t, b, 16_384)
	assertWindow(t, w, src, 16_384, "probe")
}
