//go:build e2e

package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Feature 0110, found by a live CBOM scan of a large repository. An audit with
// no source used to be created and dispatched with an empty path: each agent
// then scanned its own working directory and the run was stored as
// `completed` with a full score. Only the agents that work from a URL
// (discover, prove) may run without a source; any other audit is refused.

func postAudit(t *testing.T, addr string, body map[string]interface{}) (int, string) {
	t.Helper()
	resp, err := httpPost(addr, "/api/audits", body)
	if err != nil {
		t.Fatalf("POST /api/audits: %v", err)
	}
	var out map[string]interface{}
	readJSON(t, resp, &out)
	msg, _ := out["error"].(string)
	return resp.StatusCode, msg
}

func TestAuditWithoutSourceIsRefusedForScanAgents(t *testing.T) {
	cfg := testConfig(t)
	addr, cleanup := startTestServer(t, cfg)
	defer cleanup()

	cases := map[string]map[string]interface{}{
		"empty source_id, cbom":     {"source_id": "", "types": []string{"cbom"}},
		"no source_id, cwe":         {"types": []string{"cwe"}},
		"no source_id, default set": {"types": []string{}},
		"discover with a scanner":   {"types": []string{"discover", "chaos"}},
	}
	for name, body := range cases {
		code, msg := postAudit(t, addr, body)
		if code != 400 {
			t.Errorf("%s: expected 400, got %d", name, code)
			continue
		}
		if !strings.Contains(msg, "source_id") {
			t.Errorf("%s: the error must say a source_id is needed; got %q", name, msg)
		}
	}
}

func TestAuditWithoutSourceIsAcceptedForURLAgents(t *testing.T) {
	cfg := testConfig(t)
	addr, cleanup := startTestServer(t, cfg)
	defer cleanup()

	for _, types := range [][]string{{"discover"}, {"prove"}, {"discover", "prove"}} {
		code, msg := postAudit(t, addr, map[string]interface{}{
			"types":  types,
			"config": map[string]interface{}{"target_url": "https://staging.example.com"},
		})
		if code != 201 {
			t.Errorf("types %v: expected 201, got %d (%q)", types, code, msg)
		}
	}
}

// A folder the server cannot read, below the source root, must not fail the
// whole source: the scanner skips what it cannot read, and the file count
// does the same. The root itself must still be readable.
func TestSourceWithAnUnreadableFolderIsIngested(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every folder")
	}
	cfg := testConfig(t)
	addr, cleanup := startTestServer(t, cfg)
	defer cleanup()

	dir := createTestSourceDir(t)
	locked := filepath.Join(dir, "backup")
	if err := os.MkdirAll(locked, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(locked, "archive"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })

	resp, err := httpPost(addr, "/api/sources", map[string]string{"type": "local", "path": dir})
	if err != nil {
		t.Fatalf("POST /api/sources: %v", err)
	}
	if resp.StatusCode != 201 {
		t.Fatalf("expected 201, got %d", resp.StatusCode)
	}
	var src map[string]interface{}
	readJSON(t, resp, &src)
	if n, _ := src["file_count"].(float64); n != 1 {
		t.Errorf("file_count: want 1 (main.go; the locked folder is skipped), got %v", src["file_count"])
	}
}
