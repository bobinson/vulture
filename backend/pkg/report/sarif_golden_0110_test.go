package report_test

// Feature 0110 §10.5: the SARIF `vulture check` writes is pinned as golden
// files, and agents/cbom/tests/e2e/test_schemas.py validates every golden
// against the vendored SARIF 2.1.0 schema (no Go JSON-Schema dependency).
// Regenerate after an intended renderer change with:
//   go test ./pkg/report/ -run SARIFGolden -update

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vulture/backend/pkg/report"
)

var updateGolden = flag.Bool("update", false, "rewrite the SARIF golden files")

// goldenInputs: every check report in testdata/ has a golden SARIF.
func goldenInputs(t *testing.T) []string {
	t.Helper()
	in, err := filepath.Glob(filepath.Join("testdata", "check_*.json"))
	if err != nil || len(in) < 3 {
		t.Fatalf("want at least 3 check reports in testdata, got %v (%v)", in, err)
	}
	return in
}

func goldenSARIF(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	r, err := report.FromCheckJSON(b)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	var out bytes.Buffer
	if err := report.Render(&out, "sarif", r); err != nil {
		t.Fatalf("%s: render sarif: %v", path, err)
	}
	return out.Bytes()
}

func goldenPath(input string) string {
	name := strings.TrimSuffix(filepath.Base(input), ".json") + ".sarif"
	return filepath.Join("testdata", "golden", name)
}

func TestSARIFGolden_0110(t *testing.T) {
	for _, in := range goldenInputs(t) {
		got := goldenSARIF(t, in)
		golden := goldenPath(in)
		if *updateGolden {
			if err := os.MkdirAll(filepath.Dir(golden), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(golden, got, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(golden)
		if err != nil {
			t.Fatalf("%s: no golden (run with -update once): %v", in, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s: SARIF differs from %s; if the change is intended, rerun with -update", in, golden)
		}
	}
}
