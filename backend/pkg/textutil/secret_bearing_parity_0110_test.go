package textutil

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"
)

// The Go set must equal the agent's _SECRET_BEARING_CWES, or a finding the
// agent redacts in full would reach a report with the prose pass alone.
func TestSecretBearingCWEsMatchPython_0110(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "agents", "shared", "shared", "audit_runner.py"))
	if err != nil {
		t.Fatalf("read audit_runner.py: %v", err)
	}
	block := regexp.MustCompile(`(?s)_SECRET_BEARING_CWES: frozenset\[str\] = frozenset\(\{(.*?)\}\)`).FindSubmatch(src)
	if block == nil {
		t.Fatal("_SECRET_BEARING_CWES not found in audit_runner.py")
	}
	var py []string
	for _, m := range regexp.MustCompile(`"(CWE-\d+)"`).FindAllSubmatch(block[1], -1) {
		py = append(py, string(m[1]))
	}
	var goSet []string
	for k := range secretBearingCWEs {
		goSet = append(goSet, k)
	}
	slices.Sort(py)
	slices.Sort(goSet)
	if !slices.Equal(py, goSet) {
		t.Fatalf("Go secretBearingCWEs = %v, Python _SECRET_BEARING_CWES = %v", goSet, py)
	}
}
