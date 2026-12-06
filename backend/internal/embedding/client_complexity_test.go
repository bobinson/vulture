package embedding

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// These tests pin the current behaviour of doWithRetry so it can be
// split into smaller helpers without any change in what it does.

// stubRoundTripper answers each call from a list of canned replies.
// A reply with a non-nil err stands for a network failure.
type stubReply struct {
	status int
	body   string
	err    error
}

type stubRoundTripper struct {
	replies []stubReply
	calls   int32
	auth    []string
}

func (rt *stubRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	i := atomic.AddInt32(&rt.calls, 1) - 1
	rt.auth = append(rt.auth, req.Header.Get("Authorization"))
	if got := req.Header.Get("Content-Type"); got != "application/json" {
		return nil, errors.New("missing content type: " + got)
	}
	r := rt.replies[len(rt.replies)-1]
	if int(i) < len(rt.replies) {
		r = rt.replies[i]
	}
	if r.err != nil {
		return nil, r.err
	}
	return &http.Response{
		StatusCode: r.status,
		Body:       io.NopCloser(strings.NewReader(r.body)),
		Header:     make(http.Header),
	}, nil
}

func newStubClient(rt *stubRoundTripper) *Client {
	return &Client{
		apiKey:            "sk-test",
		baseURL:           "https://example.invalid/v1",
		model:             "m",
		http:              &http.Client{Transport: rt},
		retryMaxAttempts:  3,
		retryBaseDelay:    time.Millisecond,
		allowKeyTransport: true,
	}
}

func TestDoWithRetry_BadURLReturnsCreateRequestError(t *testing.T) {
	rt := &stubRoundTripper{replies: []stubReply{{status: 200}}}
	c := newStubClient(rt)

	resp, err := c.doWithRetry("http://bad host\x7f/x", []byte("{}"))
	if resp != nil {
		t.Fatalf("expected nil response, got %v", resp)
	}
	if err == nil || !strings.HasPrefix(err.Error(), "create request: ") {
		t.Fatalf("expected create request error, got %v", err)
	}
	if atomic.LoadInt32(&rt.calls) != 0 {
		t.Fatalf("transport must not be called, got %d calls", rt.calls)
	}
}

func TestDoWithRetry_NetworkErrorsGiveUpWithLastError(t *testing.T) {
	rt := &stubRoundTripper{replies: []stubReply{
		{err: errors.New("first")},
		{err: errors.New("second")},
		{err: errors.New("third")},
	}}
	c := newStubClient(rt)

	resp, err := c.doWithRetry(c.baseURL+"/embeddings", []byte("{}"))
	if resp != nil {
		t.Fatalf("expected nil response, got %v", resp)
	}
	if err == nil || !strings.HasPrefix(err.Error(), "after 3 attempts: ") ||
		!strings.Contains(err.Error(), "third") {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := atomic.LoadInt32(&rt.calls); got != 3 {
		t.Fatalf("expected 3 calls, got %d", got)
	}
}

func TestDoWithRetry_NetworkErrorThenSuccess(t *testing.T) {
	rt := &stubRoundTripper{replies: []stubReply{
		{err: errors.New("blip")},
		{status: http.StatusOK, body: "ok"},
	}}
	c := newStubClient(rt)

	resp, err := c.doWithRetry(c.baseURL+"/embeddings", []byte("{}"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if got := atomic.LoadInt32(&rt.calls); got != 2 {
		t.Fatalf("expected 2 calls, got %d", got)
	}
}

func TestDoWithRetry_StatusErrorTextHasLastBody(t *testing.T) {
	rt := &stubRoundTripper{replies: []stubReply{
		{status: http.StatusServiceUnavailable, body: "busy"},
		{status: http.StatusTooManyRequests, body: "slow down"},
	}}
	c := newStubClient(rt)

	_, err := c.doWithRetry(c.baseURL+"/embeddings", []byte("{}"))
	want := "after 3 attempts: status 429: slow down"
	if err == nil || err.Error() != want {
		t.Fatalf("got %v, want %q", err, want)
	}
}

func TestDoWithRetry_ZeroSettingsUseDefaults(t *testing.T) {
	rt := &stubRoundTripper{replies: []stubReply{{err: errors.New("down")}}}
	c := newStubClient(rt)
	c.retryMaxAttempts = 0
	c.retryBaseDelay = 0

	start := time.Now()
	_, err := c.doWithRetry(c.baseURL+"/embeddings", []byte("{}"))
	if err == nil || !strings.HasPrefix(err.Error(), "after 3 attempts: ") {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := atomic.LoadInt32(&rt.calls); got != defaultRetryMaxAttempts {
		t.Fatalf("expected %d calls, got %d", defaultRetryMaxAttempts, got)
	}
	// Default delays are 100ms then 200ms.
	if d := time.Since(start); d < 300*time.Millisecond {
		t.Fatalf("expected default backoff of at least 300ms, took %v", d)
	}
}

func TestDoWithRetry_AuthHeaderRules(t *testing.T) {
	cases := []struct {
		name     string
		key      string
		local    bool
		allowKey bool
		want     string
	}{
		{"sent", "sk-test", false, true, "Bearer sk-test"},
		{"no key", "", false, true, ""},
		{"local", "sk-test", true, true, ""},
		{"not allowed", "sk-test", false, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt := &stubRoundTripper{replies: []stubReply{{status: http.StatusOK}}}
			c := newStubClient(rt)
			c.apiKey, c.local, c.allowKeyTransport = tc.key, tc.local, tc.allowKey

			resp, err := c.doWithRetry(c.baseURL+"/embeddings", []byte("{}"))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			_ = resp.Body.Close()
			if rt.auth[0] != tc.want {
				t.Fatalf("Authorization = %q, want %q", rt.auth[0], tc.want)
			}
		})
	}
}
