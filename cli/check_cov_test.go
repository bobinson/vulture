package main

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vulture/backend/pkg/report"
)

func TestCheckArgsCov(t *testing.T) {
	o, err := parseCheckArgs([]string{"--types", "cbom", "--", "-weird.py", "b.py"})
	if err != nil || strings.Join(o.files, ",") != "-weird.py,b.py" {
		t.Fatalf("files after -- = %q, %v", o.files, err)
	}
	if got := o.childArgs(); strings.Join(got[len(got)-3:], " ") != "-- -weird.py b.py" {
		t.Fatalf("child args = %q", got)
	}
	for _, args := range [][]string{
		{"--types", "cbom", "-x"},
		{"--types", "cbom", "--server=https://x"},
		{"--types", "cbom", "--output", "json="},
		{"--types"},
	} {
		if _, err := parseCheckArgs(args); !errors.Is(err, errUsage) {
			t.Errorf("%q: err = %v, want a usage error", args, err)
		}
	}
}

func TestRunChildCov(t *testing.T) {
	out, code, err := runChild([]string{"/bin/sh", "-c", "echo hi; exit 3"})
	if err != nil || code != 3 || string(out) != "hi\n" {
		t.Fatalf("runChild = %q %d %v", out, code, err)
	}
	if _, _, err := runChild([]string{"/bin/sh", "-c", "kill -9 $$"}); err == nil {
		t.Fatal("a killed child must be an error")
	}
	if _, _, err := runChild([]string{filepath.Join(t.TempDir(), "absent")}); err == nil {
		t.Fatal("a child that cannot start must be an error")
	}
	env := realCheckEnv()
	if env.Stdout == nil || env.Stderr == nil || env.Resolve == nil || env.Run == nil {
		t.Fatal("realCheckEnv left a field empty")
	}
}

// A cyclonedx output when the engine returned no document is a failed write.
func TestCheckMissingDocumentCov(t *testing.T) {
	h := &chk0110Harness{child: chk0110PassChild(t, false)}
	if got := h.run("--types", "cbom", "--output", "cyclonedx"); got != 2 {
		t.Fatalf("exit = %d, want 2", got)
	}
	if !strings.Contains(h.stderr.String(), "no CycloneDX document") {
		t.Fatalf("stderr = %q", h.stderr.String())
	}
}

type covFailWriter struct{}

func (covFailWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestWriteOutputCov(t *testing.T) {
	if err := writeOutput(covFailWriter{}, outputSpec{format: "json"}, []byte("{}"), report.Report{}); err == nil {
		t.Fatal("a failed stdout write must be an error")
	}
	if err := renderOutput(covFailWriter{}, "json", []byte("{}"), report.Report{}); err == nil {
		t.Fatal("a failed json write must be an error")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "busy")
	if err := os.MkdirAll(filepath.Join(target, "child"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeOutput(covFailWriter{}, outputSpec{format: "json", path: target}, []byte("{}"), report.Report{}); err == nil {
		t.Fatal("rename over a non-empty directory must fail")
	}
	if names := chk0110DirNames(t, dir); len(names) != 1 {
		t.Fatalf("temp file left behind: %v", names)
	}
}

func TestScanFetchCov(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bad":
			w.WriteHeader(http.StatusInternalServerError)
		case "/notjson":
			_, _ = w.Write([]byte("[]"))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("<html>"))
		}
	}))
	defer srv.Close()
	var buf bytes.Buffer
	if err := renderAudit(&buf, srv.URL+"/bad", "tok", "md"); err == nil {
		t.Error("HTTP 500 must be an error")
	}
	if err := renderAudit(&buf, srv.URL+"/notjson", "", "md"); err == nil {
		t.Error("a non-object audit must be an error")
	}
	if err := downloadCBOM(&buf, srv.URL+"/gone", "", "csv"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("404 without a reason: %v", err)
	}
	if _, _, err := fetch("http://bad host/\x7f", ""); err == nil {
		t.Error("a malformed URL must be an error")
	}
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	if err := renderAudit(&buf, closed.URL, "", "md"); err == nil {
		t.Error("a refused connection must be an error")
	}
	if err := downloadCBOM(&buf, closed.URL, "", "csv"); err == nil {
		t.Error("a refused connection must be an error")
	}
}
