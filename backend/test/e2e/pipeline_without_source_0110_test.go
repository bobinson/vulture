//go:build e2e

package e2e

import (
	"strings"
	"testing"
)

// Feature 0110: a pipeline with a target URL and no source. Asking for prove
// runs discover then prove (no scan stage: there is no source to scan). Asking
// for a scan stage without a source is refused before anything is stored.

func TestPipelineWithoutSourceRunsDiscoverThenProve(t *testing.T) {
	cfg := testConfig(t)
	addr, cleanup := startTestServer(t, cfg)
	defer cleanup()

	resp, err := httpPost(addr, "/api/pipelines", map[string]interface{}{
		"target_url": "https://staging.example.com",
		"stages":     []string{"prove"},
	})
	if err != nil {
		t.Fatalf("POST /api/pipelines: %v", err)
	}
	if resp.StatusCode != 201 {
		t.Fatalf("expected 201, got %d", resp.StatusCode)
	}
	var p map[string]interface{}
	readJSON(t, resp, &p)
	stages, _ := p["stages"].([]interface{})
	if len(stages) != 2 || stages[0] != "discover" || stages[1] != "prove" {
		t.Errorf("stages: want [discover prove], got %v", p["stages"])
	}
	if p["discover_audit_id"] == "" || p["scan_audit_id"] != nil && p["scan_audit_id"] != "" {
		t.Errorf("the first audit must be discover, with no scan audit; got %v", p)
	}
}

func TestPipelineScanWithoutSourceIsRefused(t *testing.T) {
	cfg := testConfig(t)
	addr, cleanup := startTestServer(t, cfg)
	defer cleanup()

	resp, err := httpPost(addr, "/api/pipelines", map[string]interface{}{
		"target_url": "https://staging.example.com",
		"stages":     []string{"scan"},
	})
	if err != nil {
		t.Fatalf("POST /api/pipelines: %v", err)
	}
	var body map[string]interface{}
	code := resp.StatusCode
	readJSON(t, resp, &body)
	if code != 400 {
		t.Fatalf("expected 400, got %d (%v)", code, body)
	}
	if msg, _ := body["error"].(string); !strings.Contains(msg, "source_id") {
		t.Errorf("the error must say a source_id is needed; got %q", msg)
	}
}
