package serve

// 0110 live LLM check: strata (a llama-swap style server on the LAN) lists
// max_model_len 262144 on /v1/models but has no LM Studio listing, so the
// broker guessed 32K and sent every request a quarter of the window it had.
//
// A local server without the LM Studio listing is now also asked for
// /v1/models, and max_model_len (vLLM's convention: the longest request the
// server accepts) is read. context_length is read too, after it: it is the
// published limit on gateways such as OpenRouter (see
// probe_providers_0110_test.go). max_context_length and n_ctx are not read: on
// LM Studio and llama.cpp they name the model's advertised maximum, and a
// window larger than the loaded one overflows (0074 W3).
//
// The model is configured with LiteLLM's route prefix (openai/<id>); a server
// lists the bare <id>. Both listings now match either spelling.
//
// Remote and cloud models are probed too (0110 user decision): see
// probe_providers_0110_test.go.

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

const strataModel = "qwen3.8-flash-next-iq3_s"

// pathServer serves fixed bodies by path (404 elsewhere) and counts requests.
type pathServer struct {
	srv  *httptest.Server
	mu   sync.Mutex
	hits int
}

func newPathServer(t *testing.T, bodies map[string]string) *pathServer {
	t.Helper()
	p := &pathServer{}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.hits++
		p.mu.Unlock()
		body, ok := bodies[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *pathServer) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.hits
}

const strataListing = `{"object":"list","data":[{"id":"` + strataModel + `","object":"model",` +
	`"max_model_len":262144,"context_length":262144,"max_context_length":262144,` +
	`"meta":{"n_ctx":262144}}]}`

func TestProbe_ReadsMaxModelLenFromV1Models_0110(t *testing.T) {
	s := newPathServer(t, map[string]string{"/v1/models": strataListing})
	b := probeBroker(t, "openai-compatible", s.srv.URL+"/v1", "openai/"+strataModel, true)
	w, src := eventuallySource(t, b, "probe")
	assertWindow(t, w, src, 262_144, "probe")
}

func TestProbe_BareModelIdMatchesToo_0110(t *testing.T) {
	s := newPathServer(t, map[string]string{"/v1/models": strataListing})
	b := probeBroker(t, "openai-compatible", s.srv.URL+"/v1", strataModel, true)
	w, src := eventuallySource(t, b, "probe")
	assertWindow(t, w, src, 262_144, "probe")
}

func TestProbe_ContextLengthIsRead_0110(t *testing.T) {
	body := `{"data":[{"id":"` + strataModel + `","context_length":262144}]}`
	s := newPathServer(t, map[string]string{"/v1/models": body})
	b := probeBroker(t, "openai-compatible", s.srv.URL+"/v1", "openai/"+strataModel, true)
	w, src := eventuallySource(t, b, "probe")
	assertWindow(t, w, src, 262_144, "probe")
}

func TestProbe_AdvertisedMaximumsAreNotRead_0110(t *testing.T) {
	body := `{"data":[{"id":"` + strataModel + `",` +
		`"max_context_length":262144,"meta":{"n_ctx":262144}}]}`
	s := newPathServer(t, map[string]string{"/v1/models": body})
	b := probeBroker(t, "openai-compatible", s.srv.URL+"/v1", "openai/"+strataModel, true)
	waitForRequests(t, s, 2)
	w, src := windowOf(t, b)
	assertWindow(t, w, src, 32_768, "family")
}

func TestProbe_LMStudioListingMatchesThePrefixedModel_0110(t *testing.T) {
	body := `{"data":[{"id":"qwen/qwen3.8-27b","loaded_context_length":131072}]}`
	s := newPathServer(t, map[string]string{lmStudioModelsPath: body})
	b := probeBroker(t, "openai-compatible", s.srv.URL+"/v1", "openai/qwen/qwen3.8-27b", true)
	w, src := eventuallySource(t, b, "probe")
	assertWindow(t, w, src, 131_072, "probe")
	if n := s.count(); n != 1 {
		t.Fatalf("%d requests, want 1: an LM Studio answer needs no /v1/models request", n)
	}
}

func TestProbe_NoWindowOnEitherListingStopsReprobing_0110(t *testing.T) {
	shortCooldown(t)
	s := newPathServer(t, nil) // 404 on both paths
	b := probeBroker(t, "openai-compatible", s.srv.URL+"/v1", "openai/"+strataModel, true)
	readAcrossCooldowns(b, 6)
	if n := s.count(); n != 2 {
		t.Fatalf("%d requests, want 2 (one per listing, then never again)", n)
	}
	w, src := windowOf(t, b)
	assertWindow(t, w, src, 32_768, "family")
}

// waitForRequests waits until the server has seen n requests (the probe runs
// in the background), or the settle window closes.
func waitForRequests(t *testing.T, s *pathServer, n int) {
	t.Helper()
	deadline := time.Now().Add(probeSettle)
	for s.count() < n && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
}
