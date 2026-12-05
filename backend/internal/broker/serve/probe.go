package serve

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vulture/backend/internal/broker/egress"
	"github.com/vulture/backend/internal/broker/modelmeta"
	"github.com/vulture/backend/internal/broker/provider"
)

// Window probe (feature 0074 §5.2; widened in 0110). The registry can only
// GUESS a model's window from its id; the model's API knows it. With no
// VULTURE_LLM_CTX_SIZE, the broker asks that API in the background, whatever
// the provider (local server, remote gateway or cloud), with the same base URL
// and key as the LLM calls and through the same egress validator. A measured
// window replaces the registry value (larger raises it, smaller lowers it with
// a log line); an API that lists no window leaves the registry in place. It never blocks dispatch and never fails
// a run: any error leaves the registry value in place.
//
// Lifecycle (review #12, re-audit R3/R5/R8): the first probe starts at Build.
// While nothing is cached a read re-probes lazily, at most once per
// probeCooldown — never "once per lifetime". After an upstream context
// overflow the cached window is suspect (a model reloaded at a smaller
// context) and is re-measured; if no value comes back, min(guess, stale)
// answers: a stale window that had lowered the guess is kept, one above it is
// dropped, and an answer that does not lower the window that overflowed is not
// trusted again. A permanent verdict (the egress validator refused an address
// it resolved, the API has no window to give, or it rejected the key) stops
// re-probing for good.
// Probes are single-flight, and Broker.Close cancels one in flight.

// probeTimeout bounds the whole probe call, DNS included. A code constant, not
// a switch (O2, rule 6): an API that cannot answer in 1.5 s is asked again
// after the cooldown, and the registry answers meanwhile.
const probeTimeout = 1500 * time.Millisecond

// probeCooldown is the minimum gap between probe attempts. A var only so
// tests can shorten it; it is not configurable.
var probeCooldown = 10 * time.Second

// probeMaxBody caps the listing read. A gateway that lists every model is
// large (OpenRouter's /api/v1/models measured 927,529 bytes on 2026-12-05), so
// the cap leaves room to grow; a listing over it is a permanent no-value.
const probeMaxBody = 16 << 20

// lmStudioListingPath is LM Studio's native listing, which carries
// loaded_context_length. It lies at the server ROOT, outside the /v1 base.
const lmStudioListingPath = "/api/v0/models"

// windowProbe holds the measurement for the broker's (upstream, model).
// window is 0 until (and unless) a loaded window was measured. A nil probe is
// valid and measures nothing.
type windowProbe struct {
	window    atomic.Int64
	stale     atomic.Bool // an overflow said the cached window may be wrong
	permanent atomic.Bool // a verdict no re-probe can change (R5)

	target probeTarget
	ctx    context.Context
	stop   context.CancelFunc

	mu       sync.Mutex
	inFlight bool
	last     time.Time
}

// probeTarget is what the probe needs from the broker's egress wiring.
// newSSRF builds the broker's own egress validator over a resolver, so the
// probe resolves under its deadline (lookup) through the same rules.
type probeTarget struct {
	provider, baseURL, key, model string
	newSSRF                       func(egress.Resolver) egress.SSRFValidator
	lookup                        func(ctx context.Context, host string) ([]net.IP, error)
	// local reports a loopback/private address; nil means isLocalTarget.
	local func(ip string) bool
}

// startWindowProbe launches the first probe in the background and returns
// its cache; nil when there is no base URL to ask. Every provider is probed
// (0110: with no VULTURE_LLM_CTX_SIZE, the model's own API is asked for its
// window, local, remote or cloud alike).
func startWindowProbe(t probeTarget) *windowProbe {
	if t.baseURL == "" {
		return nil
	}
	ctx, stop := context.WithCancel(context.Background())
	p := &windowProbe{target: t, ctx: ctx, stop: stop}
	p.trigger()
	return p
}

// loaded is the measured loaded window, 0 when nothing was (yet) measured or
// the probe is nil. A read with nothing usable cached starts a re-probe in
// the background (never waits for it).
func (p *windowProbe) loaded() int {
	if p == nil {
		return 0
	}
	if p.window.Load() == 0 || p.stale.Load() {
		p.trigger()
	}
	return int(p.window.Load())
}

// onOverflow marks the cached window suspect and re-measures it.
func (p *windowProbe) onOverflow() {
	if p == nil {
		return
	}
	p.stale.Store(true)
	p.trigger()
}

// close cancels a probe in flight; no probe starts afterwards.
func (p *windowProbe) close() {
	if p != nil {
		p.stop()
	}
}

// trigger starts one probe unless one is in flight, the cooldown since the
// last attempt has not passed, or the probe was closed.
func (p *windowProbe) trigger() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.due() {
		return
	}
	p.inFlight = true
	p.last = time.Now()
	go p.run()
}

func (p *windowProbe) due() bool {
	return p.idle() && (p.last.IsZero() || time.Since(p.last) >= probeCooldown)
}

// idle: no probe in flight, not closed, and no permanent verdict (R5).
func (p *windowProbe) idle() bool {
	return !p.inFlight && p.ctx.Err() == nil && !p.permanent.Load()
}

// run performs one probe and records its result.
func (p *windowProbe) run() {
	defer p.finish()
	m, err := fetchWindow(p.ctx, p.target)
	if p.ctx.Err() != nil {
		return // closed: nothing to record
	}
	p.record(m, err)
}

func (p *windowProbe) finish() {
	p.mu.Lock()
	p.inFlight = false
	p.mu.Unlock()
}

// record stores a measured window, logging once, or records a failure.
func (p *windowProbe) record(m measurement, err error) {
	if err = p.distrust(m, err); err != nil {
		p.recordFailure(err)
		return
	}
	logProbeEffect(modelmeta.ContextWindow(p.target.model), m.window)
	p.window.Store(int64(m.window))
	p.stale.Store(false)
}

// distrust turns an untrusted answer into a permanent failure (0110).
func (p *windowProbe) distrust(m measurement, err error) error {
	if err == nil && p.untrusted(m) {
		return errProbeUntrusted
	}
	return err
}

// untrusted: after an overflow, a PUBLISHED limit that does not lower the
// window in force is the number that just overflowed; storing it again would
// only overflow again. A loaded window is what the server runs the model at,
// so it is re-measured and kept, as in 0074.
func (p *windowProbe) untrusted(m measurement) bool {
	return m.published && p.stale.Load() && m.window >= p.inForce()
}

// inForce is the window currently used: the measured one, else the guess.
func (p *windowProbe) inForce() int {
	if w := p.window.Load(); w > 0 {
		return int(w)
	}
	return modelmeta.ContextWindow(p.target.model)
}

// recordFailure keeps a sound cached value. A suspect one (after an overflow)
// yields min(guess, stale) (R3): kept when it had lowered the guess, dropped
// so the guess answers otherwise. A permanent verdict ends probing (R5).
func (p *windowProbe) recordFailure(err error) {
	log.Printf("broker: llm_window_probe_no_value model=%s reason=%v", p.target.model, err)
	if isPermanentProbeError(err) {
		p.permanent.Store(true)
		log.Printf("broker: llm_window_probe_disabled model=%s", p.target.model)
	}
	if p.stale.Swap(false) && p.window.Load() >= int64(modelmeta.ContextWindow(p.target.model)) {
		p.window.Store(0)
	}
}

// permanentProbeErrors are verdicts no re-probe can change: the egress
// validator refused the target without a DNS failure, the server has no
// window to give, the key was rejected, or the answer was not trusted.
var permanentProbeErrors = []error{errProbeRefused, errProbeNoListing, errProbeKeyRejected, errProbeUntrusted}

// isPermanentProbeError reports a verdict no re-probe can change.
func isPermanentProbeError(err error) bool {
	for _, perm := range permanentProbeErrors {
		if errors.Is(err, perm) {
			return true
		}
	}
	return false
}

// logProbeEffect makes the one lowering exception never silent (§5.1(f)).
func logProbeEffect(guess, loaded int) {
	if loaded < guess {
		log.Printf("broker: llm_window_lowered_by_probe guess=%d loaded=%d", guess, loaded)
		return
	}
	log.Printf("broker: llm_window_probe loaded=%d guess=%d", loaded, guess)
}

// fetchLoadedWindow asks the model's API, through the SSRF validator
// (resolve-then-pin), for the model's window, one listing after another in
// the provider's plan until one answers. The deadline covers resolution and
// every request alike.
func fetchLoadedWindow(parent context.Context, t probeTarget) (int, error) {
	m, err := fetchWindow(parent, t)
	return m.window, err
}

// measurement is a measured window and whether it is a provider's published
// limit rather than the window a server runs the model at.
type measurement struct {
	window    int
	published bool
}

// fetchWindow is fetchLoadedWindow with the measurement's kind.
func fetchWindow(parent context.Context, t probeTarget) (measurement, error) {
	ctx, cancel := context.WithTimeout(parent, probeTimeout)
	defer cancel()
	target, err := t.validate(ctx)
	if err != nil {
		return measurement{}, err
	}
	for _, step := range t.plan(target) {
		var m measurement
		if m, err = step.measure(ctx, target.IP, t); !errors.Is(err, errProbeNoListing) {
			return m, err
		}
	}
	return measurement{}, err
}

// errProbeRefused: the egress validator refused the target for a reason a
// retry cannot change (scheme, provider, or a forbidden address it resolved),
// as opposed to a DNS failure, which is transient (R5).
var errProbeRefused = errors.New("egress refused the target")

// validate resolves and pins the configured base URL under ctx.
func (t probeTarget) validate(ctx context.Context) (*egress.PinnedTarget, error) {
	var dnsFailed bool
	v := t.newSSRF(func(host string) ([]net.IP, error) {
		ips, err := t.resolve(ctx, host)
		dnsFailed = err != nil || len(ips) == 0
		return ips, err
	})
	target, err := v.Validate(t.provider, t.baseURL)
	if err != nil {
		return nil, egressFailure(err, dnsFailed)
	}
	return target, nil
}

// isLocal reports whether the pinned address is loopback or private.
func (t probeTarget) isLocal(ip string) bool {
	if t.local != nil {
		return t.local(ip)
	}
	return isLocalTarget(ip)
}

// egressFailure wraps a validator error, marking it permanent unless the
// resolver itself failed.
func egressFailure(err error, dnsFailed bool) error {
	if dnsFailed {
		return fmt.Errorf("egress: %w", err)
	}
	return fmt.Errorf("%w: %w", errProbeRefused, err)
}

// resolve is the injected lookup, or the system resolver, bound to ctx.
func (t probeTarget) resolve(ctx context.Context, host string) ([]net.IP, error) {
	if t.lookup != nil {
		return t.lookup(ctx, host)
	}
	return lookupIP(ctx, host)
}

// lookupIP resolves host with the system resolver under ctx.
func lookupIP(ctx context.Context, host string) ([]net.IP, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, a.IP)
	}
	return ips, nil
}

// isLocalTarget reports a loopback or private (RFC1918 / ULA) address.
func isLocalTarget(ip string) bool {
	parsed := net.ParseIP(ip)
	return parsed != nil && (parsed.IsLoopback() || parsed.IsPrivate())
}

// serverRoot strips the OpenAI-style trailing /v1 so the native listing is
// addressed at the server root, never appended under /v1.
func serverRoot(baseURL string) string {
	return strings.TrimSuffix(strings.TrimRight(baseURL, "/"), "/v1")
}

// getModels performs the listing request on a client pinned to the validated
// IP that never follows a redirect (review #14: a 3xx would carry the key to
// another path or port) and asks the connection to close (review #37: a
// one-shot call keeps no idle keep-alive).
func getModels(ctx context.Context, url, ip, key string, auth authFunc) ([]byte, error) {
	req, err := newListingRequest(ctx, url, key, auth)
	if err != nil {
		return nil, err
	}
	client := provider.PinnedClient(&http.Client{Timeout: probeTimeout, CheckRedirect: noRedirect}, ip)
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, listingStatusError(resp.StatusCode)
	}
	return readCapped(resp.Body)
}

// readCapped reads a listing whole, or fails permanently when it is larger
// than probeMaxBody: a cut body can never decode, now or later.
func readCapped(r io.Reader) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, probeMaxBody+1))
	if err == nil && len(body) > probeMaxBody {
		return nil, fmt.Errorf("%w: listing larger than %d bytes", errProbeNoListing, probeMaxBody)
	}
	return body, err
}

// errProbeNoListing: the server has no listing to ask, or its answer holds no
// window for the model (a 404/405/501, or a body without a window field).
// Asking again cannot change that, so the verdict is permanent (verification
// item 9); a 5xx stays transient.
var errProbeNoListing = errors.New("no window listing on this server")

// errProbeKeyRejected: the API refused the key (401/403). Asking again with the
// same key cannot change that, so the verdict is permanent (0110).
var errProbeKeyRejected = errors.New("the API rejected the key")

// errProbeUntrusted: after an overflow, the API answered a window no lower than
// the one that overflowed (0110).
var errProbeUntrusted = errors.New("the answer did not lower a window that overflowed")

// statusVerdicts maps the statuses that are a permanent verdict.
var statusVerdicts = map[int]error{
	http.StatusNotFound:         errProbeNoListing,
	http.StatusMethodNotAllowed: errProbeNoListing,
	http.StatusNotImplemented:   errProbeNoListing,
	http.StatusUnauthorized:     errProbeKeyRejected,
	http.StatusForbidden:        errProbeKeyRejected,
}

func listingStatusError(status int) error {
	if verdict, ok := statusVerdicts[status]; ok {
		return fmt.Errorf("%w: status %d", verdict, status)
	}
	return fmt.Errorf("status %d", status)
}

// noRedirect returns the 3xx itself, which the status check then rejects.
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// authFunc puts the key on a listing request the way the provider expects it.
type authFunc func(r *http.Request, key string)

// bearerAuth is the OpenAI-style Authorization header.
func bearerAuth(r *http.Request, key string) { r.Header.Set("Authorization", "Bearer "+key) }

// anthropicAuth is the Anthropic header pair the adapter sends.
func anthropicAuth(r *http.Request, key string) {
	r.Header.Set("x-api-key", key)
	r.Header.Set("anthropic-version", provider.AnthropicAPIVersion)
}

// geminiAuth is the Gemini API key header the adapter sends.
func geminiAuth(r *http.Request, key string) { r.Header.Set("x-goog-api-key", key) }

// newListingRequest builds the one-shot GET, carrying the broker-held key
// when one is configured (a local server ignores it when auth is off).
func newListingRequest(ctx context.Context, url, key string, auth authFunc) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Close = true
	if key != "" {
		auth(req, key)
	}
	return req, nil
}

// listingStep is one request of a provider's plan: where to ask, how to send
// the key, whether the answer is the model itself (single) or a list, and the
// error when the answer holds no window.
type listingStep struct {
	url    string
	auth   authFunc
	single bool
	none   error
}

// plan is the provider's request shape (one per provider, under the
// configured base URL). A LOCAL OpenAI-compatible server is first asked LM
// Studio's listing at its root, whose "no window" is transient (the model may
// be loaded later); a remote or cloud host never is.
func (t probeTarget) plan(target *egress.PinnedTarget) []listingStep {
	base := strings.TrimRight(target.URL, "/")
	id := url.PathEscape(bareModelID(t.model))
	switch t.provider {
	case "anthropic":
		return []listingStep{{url: base + "/v1/models/" + id, auth: anthropicAuth, single: true, none: errNoWindow}}
	case "gemini":
		return []listingStep{{url: base + "/models/" + id, auth: geminiAuth, single: true, none: errNoWindow}}
	}
	return t.openAIPlan(target, base)
}

// openAIPlan asks {base}/models, after LM Studio's root listing on a local
// OpenAI-compatible server.
func (t probeTarget) openAIPlan(target *egress.PinnedTarget, base string) []listingStep {
	models := listingStep{url: base + "/models", auth: bearerAuth, none: errNoWindow}
	if t.provider != "openai-compatible" || !t.isLocal(target.IP) {
		return []listingStep{models}
	}
	lmStudio := listingStep{url: serverRoot(base) + lmStudioListingPath, auth: bearerAuth, none: errNoLoadedWindow}
	return []listingStep{lmStudio, models}
}

// errNoWindow: the answer has no usable window for the model: permanent.
var errNoWindow = fmt.Errorf("%w: no usable window for the model", errProbeNoListing)

// errNoLoadedWindow: LM Studio lists no usable loaded window for the model
// (absent, not loaded, max-only, or implausibly large): the registry stands,
// and a later probe may find the model loaded.
var errNoLoadedWindow = errors.New("no usable loaded_context_length for the model")

// measure performs the step and reads the model's window from the answer.
func (s listingStep) measure(ctx context.Context, ip string, t probeTarget) (measurement, error) {
	body, err := getModels(ctx, s.url, ip, t.key, s.auth)
	if err != nil {
		return measurement{}, err
	}
	return s.decode(body, t.model)
}

// read is decode's window alone.
func (s listingStep) read(body []byte, model string) (int, error) {
	m, err := s.decode(body, model)
	return m.window, err
}

// decode reads the model's window from body when it is positive and no
// larger than modelmeta.MaxMeasuredWindow, else s.none.
func (s listingStep) decode(body []byte, model string) (measurement, error) {
	var b modelsBody
	if err := json.Unmarshal(body, &b); err != nil {
		return measurement{}, fmt.Errorf("decode listing: %w", err)
	}
	if m := b.entry(model, s.single).window(); m.window > 0 && m.window <= modelmeta.MaxMeasuredWindow {
		return m, nil
	}
	return measurement{}, s.none
}

// modelEntry holds the window fields the probe reads, in order of trust:
// loaded_context_length (LM Studio: the window the model is loaded at),
// max_model_len (vLLM, llama-swap style servers: the longest request
// accepted), then the provider's published limit: context_length
// (OpenRouter-style gateways), max_input_tokens (Anthropic), inputTokenLimit
// (Gemini). LM Studio's max_context_length and llama.cpp's n_ctx are
// deliberately not decoded: they name an advertised maximum, not the window
// the model is loaded at (0074 W3).
type modelEntry struct {
	ID                  string `json:"id"`
	LoadedContextLength int    `json:"loaded_context_length"`
	MaxModelLen         int    `json:"max_model_len"`
	ContextLength       int    `json:"context_length"`
	MaxInputTokens      int    `json:"max_input_tokens"`
	InputTokenLimit     int    `json:"inputTokenLimit"`
}

// window is the first positive field, in order of trust (window 0 when none
// is); a value from a provider's published limit is marked so.
func (e modelEntry) window() measurement {
	if w := firstPositive(e.LoadedContextLength, e.MaxModelLen); w > 0 {
		return measurement{window: w}
	}
	return measurement{window: firstPositive(e.ContextLength, e.MaxInputTokens, e.InputTokenLimit), published: true}
}

// firstPositive returns the first positive value, 0 when none is.
func firstPositive(values ...int) int {
	for _, v := range values {
		if v > 0 {
			return v
		}
	}
	return 0
}

// modelsBody is either a list (data[]) or a single model object.
type modelsBody struct {
	modelEntry
	Data []modelEntry `json:"data"`
}

// entry is the model's record: the body itself for a per-id answer, else
// the listed entry that names the model (zero when none does).
func (b *modelsBody) entry(model string, single bool) modelEntry {
	if single {
		return b.modelEntry
	}
	for _, m := range b.Data {
		if listedAs(m.ID, model) {
			return m
		}
	}
	return modelEntry{}
}

// listedAs reports whether a server's model id names the configured model,
// which may carry LiteLLM's route prefix (openai/<id>); the server lists the
// bare id, since LiteLLM strips the prefix before the request is sent.
func listedAs(id, model string) bool {
	return id == model || id == strings.TrimPrefix(model, "openai/")
}

// routePrefixes are the provider route spellings a configured model may carry
// (LiteLLM's <provider>/, Gemini's resource name models/).
var routePrefixes = []string{"openai/", "anthropic/", "gemini/", "models/"}

// bareModelID is the model id a provider's per-model endpoint names.
func bareModelID(model string) string {
	for _, p := range routePrefixes {
		model = strings.TrimPrefix(model, p)
	}
	return model
}
