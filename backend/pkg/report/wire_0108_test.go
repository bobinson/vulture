package report

// Feature 0108 S8 (design §5.2, §5.1 report.go:264 row; audits #32, #40):
// the new top-level keys FromCheckJSON reads, the fields FromAuditJSON
// leaves empty, and the unknown-format message of Render, built from the
// renderers keys each time it is printed.

import (
	"bytes"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func wireFixture0108(t *testing.T, name string) Report {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	r, err := FromCheckJSON(b)
	if err != nil {
		t.Fatalf("FromCheckJSON(%s): %v", name, err)
	}
	return r
}

func TestFromCheckJSONKindModeToolVersion_0108(t *testing.T) {
	full := wireFixture0108(t, "check_full.json")
	if full.Kind != "check" || full.Mode != "full" || full.ToolVersion != "0.0.0-test" {
		t.Errorf("check_full.json: Kind %q Mode %q ToolVersion %q, want check, full, 0.0.0-test", full.Kind, full.Mode, full.ToolVersion)
	}
	if full.Tool != "vulture 0.0.0-test" {
		t.Errorf("Tool = %q, want it unchanged: vulture 0.0.0-test", full.Tool)
	}
	if changed := wireFixture0108(t, "check_changed.json"); changed.Mode != "base" || changed.Kind != "check" {
		t.Errorf("check_changed.json: Kind %q Mode %q, want check, base", changed.Kind, changed.Mode)
	}
}

func TestFromAuditJSONKindAudit_0108(t *testing.T) {
	r, err := FromAuditJSON([]byte(`{"status":"completed","types":["cbom"],"findings":[{"check_id":"cbom.x","file_path":"a.go","line_start":1}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if r.Kind != "audit" || r.Mode != "" || r.ToolVersion != "" || len(r.Notes) != 0 || r.FilesSkipped != 0 || r.Baseline != nil {
		t.Errorf("audit report: Kind %q Mode %q ToolVersion %q Notes %q FilesSkipped %d Baseline %v; want audit and the rest empty",
			r.Kind, r.Mode, r.ToolVersion, r.Notes, r.FilesSkipped, r.Baseline)
	}
}

// The top-level exit_on, files_skipped and baseline block (design §6).
func TestFromCheckJSONReadsTheNewTopLevelKeys_0108(t *testing.T) {
	doc := `{"schema":"vulture-check/1","tool_version":"2.0.1","verdict":"pass","exit_on":"high",` +
		`"selection":{"mode":"files"},"files_skipped":4,` +
		`"baseline":{"path":"ci/baseline.json","matched":2,"new":1,"stale":3},` +
		`"findings":[{"check_id":"cwe.a","baseline":true},{"check_id":"cwe.b","baseline":false},{"check_id":"cwe.c"}]}`
	r, err := FromCheckJSON([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if r.ExitOn != "high" || r.Mode != "files" || r.FilesSkipped != 4 || r.ToolVersion != "2.0.1" {
		t.Errorf("ExitOn %q Mode %q FilesSkipped %d ToolVersion %q", r.ExitOn, r.Mode, r.FilesSkipped, r.ToolVersion)
	}
	b := r.Baseline
	if b == nil || b.Path != "ci/baseline.json" || b.Matched != 2 || b.New != 1 || b.Stale == nil || *b.Stale != 3 {
		t.Fatalf("Baseline = %+v, want ci/baseline.json 2 1 stale 3", b)
	}
	want := []string{"true", "false", "nil"}
	for i, f := range r.Findings {
		got := "nil"
		if f.Baseline != nil {
			got = map[bool]string{true: "true", false: "false"}[*f.Baseline]
		}
		if got != want[i] {
			t.Errorf("findings[%d].Baseline = %s, want %s", i, got, want[i])
		}
	}
	nullStale, err := FromCheckJSON([]byte(`{"schema":"vulture-check/1","exit_on":null,"baseline":{"path":"b.json","matched":0,"new":0,"stale":null}}`))
	if err != nil {
		t.Fatal(err)
	}
	if nullStale.ExitOn != "" || nullStale.Baseline == nil || nullStale.Baseline.Stale != nil {
		t.Errorf("exit_on null and stale null: ExitOn %q Baseline %+v, want \"\" and a block with Stale nil", nullStale.ExitOn, nullStale.Baseline)
	}
}

// renderersList0108 is the renderers keys, sorted, joined with ", ".
func renderersList0108() string {
	return strings.Join(slices.Sorted(maps.Keys(renderers)), ", ")
}

func TestRenderersHoldTheThreeNewFormats_0108(t *testing.T) {
	for _, f := range []string{"text", "sarif", "html", "md", "github", "gitlab", "junit"} {
		if _, ok := renderers[f]; !ok {
			t.Errorf("renderers has no %q", f)
		}
	}
}

func TestUnknownFormatNamesTheRenderers_0108(t *testing.T) {
	r := wireFixture0108(t, "check_full.json")
	err := Render(&bytes.Buffer{}, "pdf", r)
	if err == nil {
		t.Fatal("Render accepted pdf")
	}
	if want := renderersList0108(); !strings.Contains(err.Error(), want) {
		t.Errorf("unknown-format error %q does not name the renderers %q", err, want)
	}
	old, had := renderers["zz0108"]
	renderers["zz0108"] = renderers["md"]
	t.Cleanup(func() {
		delete(renderers, "zz0108")
		if had {
			renderers["zz0108"] = old
		}
	})
	err = Render(&bytes.Buffer{}, "pdf", r)
	if err == nil || !strings.Contains(err.Error(), renderersList0108()) || !strings.Contains(err.Error(), "zz0108") {
		t.Errorf("after adding a renderer the error %v does not name the new list %q", err, renderersList0108())
	}
}
