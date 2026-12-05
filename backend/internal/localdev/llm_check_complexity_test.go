package localdev

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// These tests pin the current behaviour of reportLLMHealthOrAbort: which
// line it logs, when it gives up and when it ends the process.

// llmServer answers /health with the given status and body.
func llmServer(t *testing.T, status int, body string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestCharReportLLMNoAgents(t *testing.T) {
	buf := captureLog(t)
	reportLLMHealthOrAbort(context.Background(), nil)
	if buf.String() != "  ⚠ no agents configured — cannot probe LLM health\n" {
		t.Errorf("log = %q", buf.String())
	}
}

func TestCharReportLLMMarkers(t *testing.T) {
	cases := []struct {
		name, body, want string
		requireLLM       string
	}{
		{"reachable", `{"llm":{"provider":"openai","reachable":true},"llm_message":"ok msg"}`, "  ✓ ok msg\n", ""},
		{"unreachable", `{"llm":{"provider":"openai","reachable":false},"llm_message":"bad msg"}`, "  ⚠ bad msg\n", ""},
		{"disabled", `{"llm":{"provider":"disabled","reachable":false},"llm_message":"off msg"}`, "  ✓ off msg\n", "true"},
		{"require but reachable", `{"llm":{"provider":"openai","reachable":true},"llm_message":"ok msg"}`, "  ✓ ok msg\n", "true"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("VULTURE_REQUIRE_LLM", tc.requireLLM)
			url := llmServer(t, http.StatusOK, tc.body)
			buf := captureLog(t)
			reportLLMHealthOrAbort(context.Background(), []string{url})
			if buf.String() != tc.want {
				t.Errorf("log = %q, want %q", buf.String(), tc.want)
			}
		})
	}
}

// Agents that cannot answer, answer badly, or use the old shape are passed
// over in order until one gives a usable answer.
func TestCharReportLLMSkipsUnusableAgents(t *testing.T) {
	t.Setenv("VULTURE_REQUIRE_LLM", "")
	urls := []string{
		"http://127.0.0.1:" + freePort(t),
		"://bad-url",
		llmServer(t, http.StatusInternalServerError, `{}`),
		llmServer(t, http.StatusOK, `not json`),
		llmServer(t, http.StatusOK, `{"llm":{"provider":"openai","reachable":true}}`),
		llmServer(t, http.StatusOK, `{"llm":{"provider":"openai","reachable":true},"llm_message":"good"}`),
	}
	buf := captureLog(t)
	reportLLMHealthOrAbort(context.Background(), urls)
	if buf.String() != "  ✓ good\n" {
		t.Errorf("log = %q", buf.String())
	}
}

// With no usable agent it keeps trying for 15 seconds, then warns and goes on.
func TestCharReportLLMGivesUpAfterDeadline(t *testing.T) {
	if testing.Short() {
		t.Skip("waits 15s")
	}
	t.Setenv("VULTURE_REQUIRE_LLM", "")
	url := llmServer(t, http.StatusServiceUnavailable, ``)
	buf := captureLog(t)
	start := time.Now()
	reportLLMHealthOrAbort(context.Background(), []string{url})
	if took := time.Since(start); took < 14*time.Second {
		t.Errorf("gave up after %v, want about 15s", took)
	}
	if buf.String() != "  ⚠ could not query any agent for LLM health within 15s; continuing\n" {
		t.Errorf("log = %q", buf.String())
	}
}

// VULTURE_REQUIRE_LLM=true with an unreachable LLM ends the process. It runs
// in a child copy of the test binary because log.Fatalf exits.
func TestCharReportLLMRequireAborts(t *testing.T) {
	if url := os.Getenv("CHAR_LLM_ABORT_URL"); url != "" {
		log.SetFlags(0)
		reportLLMHealthOrAbort(context.Background(), []string{url})
		return
	}
	url := llmServer(t, http.StatusOK, `{"llm":{"provider":"openai","reachable":false},"llm_message":"bad msg"}`)
	cmd := exec.Command(os.Args[0], "-test.run=^TestCharReportLLMRequireAborts$")
	cmd.Env = append(os.Environ(), "CHAR_LLM_ABORT_URL="+url, "VULTURE_REQUIRE_LLM=true")
	out, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("child err = %v, output %q", err, out)
	}
	want := "  ⚠ bad msg\nVULTURE_REQUIRE_LLM=true and LLM unreachable; aborting startup\n"
	if !strings.HasPrefix(string(out), want) {
		t.Errorf("output = %q, want prefix %q", out, want)
	}
}
