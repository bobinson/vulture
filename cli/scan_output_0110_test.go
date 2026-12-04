package main

// Feature 0110 RED tests: `vulture scan --output` after 0110.
//
// Design §5.13: an unknown --output value, which used to fall back to the text
// summary in silence, still falls back but warns on stderr (user decision,
// 2026-12-04: tools and people are told, old CI jobs keep passing); sarif, html, md are new
// scan formats; cyclonedx and csv need cbom in the run (F22) and come from
// GET /api/audits/{id}/cbom, accepted only with Content-Type
// application/vnd.cyclonedx+json and a body with bomFormat == "CycloneDX" and
// a specVersion, else exit 2 with "the server did not return a CBOM document"
// (F15); a 404 prints its reason.
//
// scan has no injectable seam, so the test re-executes this test binary as the
// CLI (main() with os.Args set) against an httptest server on loopback. The
// target is a git URL and --api-key is given, so neither docker nor the
// login/token path is touched; HOME points at an empty temp directory.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const scan0110CBOMMessage = "the server did not return a CBOM document"

// TestScan0110Probe is the child: it runs main() with the probe's arguments.
func TestScan0110Probe(t *testing.T) {
	raw := os.Getenv("SCAN0110_PROBE_ARGS")
	if raw == "" {
		t.Skip("not the subprocess")
	}
	os.Args = append([]string{"vulture"}, strings.Split(raw, "\x1f")...)
	main()
	os.Exit(0)
}

type scan0110Result struct {
	stdout, stderr string
	code           int
}

func scan0110Run(t *testing.T, args ...string) scan0110Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	home := t.TempDir()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestScan0110Probe$")
	cmd.Env = append(os.Environ(),
		"SCAN0110_PROBE_ARGS="+strings.Join(args, "\x1f"),
		"HOME="+home,
		"VULTURE_HOME="+home,
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("scan probe timed out; stderr: %s", stderr.String())
	}
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("probe did not run: %v", err)
	}
	return scan0110Result{stdout: stdout.String(), stderr: stderr.String(), code: code}
}

// scan0110Server serves one completed audit and a /cbom answer chosen per test.
func scan0110Server(t *testing.T, types []string, cbom http.HandlerFunc) *httptest.Server {
	t.Helper()
	completed := map[string]any{
		"id": "aud-0110", "source_id": "src-0110", "status": "completed",
		"types": types, "findings_count": 1, "scores": map[string]int{types[0]: 40},
		"findings": []any{map[string]any{
			"id": "f1", "agent_type": types[0], "severity": "medium", "category": "pqc.signature",
			"title": "Ed25519 signature", "description": "quantum-vulnerable",
			"file_path": "src/sign.py", "line_start": 4, "recommendation": "Move to ML-DSA-87.",
			"fingerprint": "fp1",
		}},
		"created_at": "2026-12-04T00:00:00Z", "completed_at": "2026-12-04T00:00:01Z",
	}
	mux := http.NewServeMux()
	writeJSON := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("POST /api/sources", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"id": "src-0110", "file_count": 3})
	})
	mux.HandleFunc("POST /api/audits", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"id": "aud-0110", "status": "running"})
	})
	mux.HandleFunc("GET /api/audits/cache", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"cached": false})
	})
	mux.HandleFunc("GET /api/audits/aud-0110", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, completed)
	})
	mux.HandleFunc("GET /api/audits/aud-0110/cbom", func(w http.ResponseWriter, r *http.Request) {
		if cbom == nil {
			t.Errorf("unexpected /cbom request: %s", r.URL)
			http.NotFound(w, r)
			return
		}
		cbom(w, r)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request %s %s", r.Method, r.URL)
		http.Error(w, "unexpected", http.StatusInternalServerError)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func scan0110Args(srv *httptest.Server, types string, output ...string) []string {
	args := []string{"scan", "https://git.example.invalid/org/repo.git",
		"--types", types, "--api-key", "vk_test", "--server", srv.URL, "--wait", "--no-cache"}
	return append(args, output...)
}

func scan0110CBOMBody(t *testing.T) []byte {
	t.Helper()
	b, err := json.Marshal(chk0110Doc())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// An unknown --output value keeps the text summary and exit code, and names
// itself in a warning on stderr.
func TestScan0110UnknownOutputWarnsAndFallsBack(t *testing.T) {
	srv := scan0110Server(t, []string{"cwe"}, nil)
	for _, v := range []string{"yaml", "JSONL", "txt"} {
		t.Run(v, func(t *testing.T) {
			res := scan0110Run(t, scan0110Args(srv, "cwe", "--output", v)...)
			if res.code != 0 {
				t.Fatalf("exit = %d, want 0 (stderr %s)", res.code, res.stderr)
			}
			if !strings.Contains(res.stderr, "Warning: unknown --output \""+v+"\"") {
				t.Fatalf("stderr has no warning naming %q: %s", v, res.stderr)
			}
			if !strings.Contains(res.stdout, "Audit: aud-0110") {
				t.Fatalf("stdout is not the text summary: %s", res.stdout)
			}
		})
	}
}

// scan0110Looks checks the stable marker of each format (§5.13): json and
// sarif parse, html is a document with the fixed CSP, md is not the html or
// json rendering.
func scan0110Looks(format, out string) bool {
	trimmed := strings.TrimSpace(out)
	var v map[string]any
	switch format {
	case "json":
		return json.Unmarshal([]byte(trimmed), &v) == nil && v["id"] == "aud-0110"
	case "sarif":
		return json.Unmarshal([]byte(trimmed), &v) == nil && v["version"] == "2.1.0"
	case "html":
		low := strings.ToLower(trimmed)
		return strings.Contains(low, "<html") && strings.Contains(out, "default-src 'none'") &&
			!strings.Contains(low, "<script")
	case "md":
		return !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(strings.ToLower(trimmed), "<!doctype") &&
			!strings.Contains(out, "\x1b[")
	}
	return true
}

// text and json behave as today; sarif, html, md are new and accepted.
func TestScan0110FormatsAccepted(t *testing.T) {
	srv := scan0110Server(t, []string{"cwe"}, nil)
	for _, v := range []string{"text", "json", "sarif", "html", "md"} {
		t.Run(v, func(t *testing.T) {
			res := scan0110Run(t, scan0110Args(srv, "cwe", "--output", v)...)
			if res.code != 0 {
				t.Fatalf("exit = %d, want 0 (stderr %s)", res.code, res.stderr)
			}
			if strings.TrimSpace(res.stdout) == "" {
				t.Fatalf("--output %s printed nothing", v)
			}
			if !scan0110Looks(v, res.stdout) {
				t.Fatalf("--output %s printed something else: %.300s", v, res.stdout)
			}
		})
	}
}

func TestScan0110SARIFIsSARIF(t *testing.T) {
	srv := scan0110Server(t, []string{"cwe"}, nil)
	res := scan0110Run(t, scan0110Args(srv, "cwe", "--output", "sarif")...)
	if res.code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %s)", res.code, res.stderr)
	}
	var sarif map[string]any
	if err := json.Unmarshal([]byte(res.stdout), &sarif); err != nil || sarif["version"] != "2.1.0" {
		t.Fatalf("stdout is not SARIF 2.1.0: %.300s", res.stdout)
	}
}

// F22: cyclonedx and csv need cbom in the run.
func TestScan0110CBOMOutputsNeedCBOM(t *testing.T) {
	srv := scan0110Server(t, []string{"cwe"}, nil)
	for _, v := range []string{"cyclonedx", "csv"} {
		t.Run(v, func(t *testing.T) {
			res := scan0110Run(t, scan0110Args(srv, "cwe", "--output", v)...)
			if res.code != 2 {
				t.Fatalf("exit = %d, want 2 (stderr %s)", res.code, res.stderr)
			}
		})
	}
}

// F15: the /cbom download is checked by content type and body.
func TestScan0110CycloneDXDownload(t *testing.T) {
	good := scan0110CBOMBody(t)
	auditJSON := []byte(`{"id":"aud-0110","status":"completed","findings":[]}`)
	serve := func(ct string, body []byte, status int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", ct)
			w.WriteHeader(status)
			_, _ = w.Write(body)
		}
	}
	const cdx = "application/vnd.cyclonedx+json"
	cases := []struct {
		name    string
		handler http.HandlerFunc
		code    int
		message string
	}{
		{"older backend answers the audit JSON", serve("application/json", auditJSON, 200), 2, scan0110CBOMMessage},
		{"right body, wrong content type", serve("application/json", good, 200), 2, scan0110CBOMMessage},
		{"right type, not CycloneDX", serve(cdx, []byte(`{"bomFormat":"SPDX","specVersion":"1.6"}`), 200), 2, scan0110CBOMMessage},
		{"right type, no specVersion", serve(cdx, []byte(`{"bomFormat":"CycloneDX"}`), 200), 2, scan0110CBOMMessage},
		{"right type, not JSON", serve(cdx, []byte(`<html>`), 200), 2, scan0110CBOMMessage},
	}
	for _, tc := range cases {
		// csv is built from the same download (§5.13, D7), so it is refused
		// on the same answers.
		for _, format := range []string{"cyclonedx", "csv"} {
			t.Run(tc.name+"/"+format, func(t *testing.T) {
				srv := scan0110Server(t, []string{"cbom"}, tc.handler)
				res := scan0110Run(t, scan0110Args(srv, "cbom", "--output", format)...)
				if res.code != tc.code {
					t.Fatalf("exit = %d, want %d (stderr %s)", res.code, tc.code, res.stderr)
				}
				if !strings.Contains(res.stderr+res.stdout, tc.message) {
					t.Errorf("output must say %q; stderr %s", tc.message, res.stderr)
				}
			})
		}
	}
}

func TestScan0110CycloneDXAccepted(t *testing.T) {
	good := scan0110CBOMBody(t)
	srv := scan0110Server(t, []string{"cbom"}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.cyclonedx+json")
		_, _ = w.Write(good)
	})
	res := scan0110Run(t, scan0110Args(srv, "cbom", "--output", "cyclonedx")...)
	if res.code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %s)", res.code, res.stderr)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(res.stdout), &doc); err != nil || doc["bomFormat"] != "CycloneDX" || doc["specVersion"] != "1.6" {
		t.Fatalf("stdout must be the downloaded document: %.300s", res.stdout)
	}
}

// csv for scan is derived from the downloaded document (§5.13, D7).
func TestScan0110CSVFromDownloadedDocument(t *testing.T) {
	good := scan0110CBOMBody(t)
	srv := scan0110Server(t, []string{"cbom"}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.cyclonedx+json")
		_, _ = w.Write(good)
	})
	res := scan0110Run(t, scan0110Args(srv, "cbom", "--output", "csv")...)
	if res.code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %s)", res.code, res.stderr)
	}
	first, _, _ := strings.Cut(strings.TrimLeft(res.stdout, "\ufeff"), "\n")
	if strings.TrimRight(first, "\r") != chk0110CSVHeader {
		t.Fatalf("csv header = %q, want %q", first, chk0110CSVHeader)
	}
}

// A 404 from /cbom prints the server's reason and is not a success.
func TestScan0110CBOM404PrintsReason(t *testing.T) {
	for _, reason := range []string{"not_built", "dropped_for_size", "not_stored"} {
		t.Run(reason, func(t *testing.T) {
			srv := scan0110Server(t, []string{"cbom"}, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "no cbom document", "reason": reason})
			})
			res := scan0110Run(t, scan0110Args(srv, "cbom", "--output", "cyclonedx")...)
			if res.code == 0 {
				t.Fatalf("a missing document must not exit 0")
			}
			if !strings.Contains(res.stderr+res.stdout, reason) {
				t.Errorf("output must print the reason %q; stderr %s", reason, res.stderr)
			}
		})
	}
}
