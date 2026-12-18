package report_test

// Feature 0108 S8 (design §5.2, audit #32, G7): Prepare sanitizes and sorts
// once; Render(w, f, r) is RenderPrepared(w, f, Prepare(r)) for every format
// and RenderText(w, r, o) is RenderPreparedText(w, Prepare(r), o). Prepare
// never changes its argument. The engine and the blocking mark of a finding
// are set by FromCheckJSON before any sort, so Prepare's sort cannot mix
// two engines' rows up.

import (
	"bytes"
	"errors"
	"io"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/vulture/backend/pkg/report"
)

// interleaved0108 has two engines with counts 2 and 1 whose rows sort into
// the order cwe, cbom, cwe (severity first): only the critical cwe row
// blocks. Every row has its own check_id, so each SARIF rule is one row.
func interleaved0108() map[string]any {
	cwe := eng0108{typ: "cwe", status: "complete", exitOn: "high", rows: []map[string]any{
		blocking0108(row0108("cwe.sql", "critical", "svc/b.py", 12, "SQL query built from input")),
		row0108("cwe.log", "low", "svc/d.py", 3, "Log line holds input"),
	}}
	cbom := eng0108{typ: "cbom", status: "complete", rows: []map[string]any{
		row0108("cbom.rsa", "medium", "svc/c.py", 40, "RSA-2048 key generation"),
	}}
	return doc0108("full", "blocked", cwe, cbom)
}

// rich0108 is interleaved0108 with a baseline match, a partly scanned file,
// owners, a snippet and hostile text, so every renderer has work to do.
func rich0108() map[string]any {
	doc := interleaved0108()
	rows := doc["findings"].([]any)
	first := rows[0].(map[string]any)
	first["references"] = []string{"owner:@app-team"}
	first["code_snippet"] = "q = \"SELECT\" + name\nrun(q)"
	rows[1].(map[string]any)["title"] = hostileTitle("Log line ")
	doc["not_scanned"] = []any{
		map[string]any{"path": "app/wide.py", "reason": "long_lines_skipped", "partial": true, "lines_skipped": 3},
		map[string]any{"path": "vendor/big.js", "reason": "too_large"},
	}
	doc["files_skipped"] = 2
	return withBaseline(doc, 2)
}

func TestRenderEqualsRenderPreparedForEveryFormat_0108(t *testing.T) {
	r := report0108(t, rich0108())
	for _, format := range formats0108 {
		t.Run(format, func(t *testing.T) {
			var a, b bytes.Buffer
			errA := report.Render(&a, format, r)
			errB := report.RenderPrepared(&b, format, report.Prepare(r))
			if errA != nil || errB != nil {
				t.Fatalf("Render: %v, RenderPrepared: %v", errA, errB)
			}
			if a.Len() == 0 || a.String() != b.String() {
				t.Fatalf("Render and RenderPrepared differ (or wrote nothing):\n%s\n---\n%s", a.String(), b.String())
			}
		})
	}
}

func TestRenderPreparedRefusesAnUnknownFormat_0108(t *testing.T) {
	p := report.Prepare(report0108(t, rich0108()))
	for _, format := range []string{"", "pdf", "json", "cyclonedx", "text "} {
		if err := report.RenderPrepared(&bytes.Buffer{}, format, p); err == nil {
			t.Errorf("RenderPrepared accepted format %q", format)
		}
	}
}

func TestRenderTextEqualsRenderPreparedText_0108(t *testing.T) {
	r := report0108(t, rich0108())
	plain := render(t, "text", r)
	for _, color := range []bool{false, true} {
		o := report.TextOptions{Color: color}
		var a, b bytes.Buffer
		if err := report.RenderText(&a, r, o); err != nil {
			t.Fatalf("RenderText(Color %v): %v", color, err)
		}
		if err := report.RenderPreparedText(&b, report.Prepare(r), o); err != nil {
			t.Fatalf("RenderPreparedText(Color %v): %v", color, err)
		}
		if a.Len() == 0 || a.String() != b.String() {
			t.Errorf("Color %v: RenderText and RenderPreparedText differ (or wrote nothing):\n%s\n---\n%s", color, a.String(), b.String())
		}
		if !color && a.String() != plain {
			t.Errorf("RenderText without colour differs from Render(text):\n%s\n---\n%s", a.String(), plain)
		}
	}
}

// Prepare works on a copy: the caller's Report, its Baseline block
// included, is the same after it, and the prepared copy renders.
func TestPrepareLeavesItsArgumentAlone_0108(t *testing.T) {
	b := encodeDoc(t, rich0108())
	r := mustCheck(t, b)
	want := mustCheck(t, b)
	if r.Baseline == nil || want.Baseline == nil {
		t.Fatal("FromCheckJSON read no baseline block")
	}
	stale := 5
	r.Baseline.Stale, want.Baseline.Stale = &stale, &stale
	r.Baseline.Path, want.Baseline.Path = hostileTitle("base/"), hostileTitle("base/")
	p := report.Prepare(r)
	if !reflect.DeepEqual(r, want) {
		t.Errorf("Prepare changed its argument")
	}
	if r.Baseline.Path != hostileTitle("base/") || *r.Baseline.Stale != 5 {
		t.Errorf("Prepare wrote through the caller's Baseline: %+v", *r.Baseline)
	}
	var buf bytes.Buffer
	if err := report.RenderPrepared(&buf, "text", p); err != nil || buf.Len() == 0 {
		t.Errorf("the prepared copy does not render: %v %q", err, buf.String())
	}
}

func TestEngineAndBlocksSetAtParseTime_0108(t *testing.T) {
	r := report0108(t, interleaved0108())
	var engines []string
	var blocks []bool
	for _, f := range r.Findings {
		engines = append(engines, f.Engine())
		blocks = append(blocks, f.Blocks())
	}
	if !slices.Equal(engines, []string{"cwe", "cwe", "cbom"}) || !slices.Equal(blocks, []bool{true, false, false}) {
		t.Errorf("Engine() %q Blocks() %v, want [cwe cwe cbom] [true false false]", engines, blocks)
	}
}

// After Prepare's sort (cwe, cbom, cwe), each row keeps its own engine in
// the SARIF tags and the JUnit suites, and its own Blocks() in JUnit.
func TestPrepareSortKeepsEachRowsEngine_0108(t *testing.T) {
	r := report0108(t, interleaved0108())
	run := sarif0108(t, r)
	for id, engine := range map[string]string{"cwe.sql": "cwe", "cbom.rsa": "cbom", "cwe.log": "cwe"} {
		if tags := tags0108(run.rule(t, id)); !slices.Contains(tags, engine) || slices.Contains(tags, otherEngine0108(engine)) {
			t.Errorf("rule %s tags = %q, want the engine %s only", id, tags, engine)
		}
	}
	suites, _ := junit0108(t, r)
	cwe := suites.suite(t, "vulture.cwe")
	cbom := suites.suite(t, "vulture.cbom")
	if c := cwe.testcase(t, "cwe.sql:12"); c.Failure == nil || c.Skipped != nil {
		t.Errorf("cwe.sql blocks: want <failure>, got %+v", c)
	}
	if c := cwe.testcase(t, "cwe.log:3"); c.Failure != nil || c.Skipped == nil || !strings.HasPrefix(c.Skipped.Message, "does not block: ") {
		t.Errorf("cwe.log does not block: want <skipped message=\"does not block: …\">, got %+v", c)
	}
	if c := cbom.testcase(t, "cbom.rsa:40"); c.Failure != nil || c.Skipped == nil {
		t.Errorf("cbom.rsa does not block: want <skipped>, got %+v", c)
	}
	if len(cwe.Cases) != 2 || len(cbom.Cases) != 1 {
		t.Errorf("suite sizes cwe %d cbom %d, want 2 and 1", len(cwe.Cases), len(cbom.Cases))
	}
}

func otherEngine0108(engine string) string {
	if engine == "cwe" {
		return "cbom"
	}
	return "cwe"
}

// failAfter0108 accepts n bytes, then fails every write.
type failAfter0108 struct{ n int }

func (w *failAfter0108) Write(p []byte) (int, error) {
	if len(p) <= w.n {
		w.n -= len(p)
		return len(p), nil
	}
	k := w.n
	w.n = 0
	return k, errors.New("closed")
}

// Every renderer returns the writer's error, wherever the write fails.
func TestEveryRendererReturnsTheWriteError_0108(t *testing.T) {
	r := report0108(t, rich0108())
	p := report.Prepare(r)
	outputs := map[string]func(io.Writer) error{
		"coloured text": func(w io.Writer) error { return report.RenderPreparedText(w, p, report.TextOptions{Color: true}) },
	}
	for _, format := range formats0108 {
		outputs[format] = func(w io.Writer) error { return report.RenderPrepared(w, format, p) }
	}
	for name, fn := range outputs {
		var full bytes.Buffer
		if err := fn(&full); err != nil || full.Len() == 0 {
			t.Errorf("%s: %v, %d bytes", name, err, full.Len())
			continue
		}
		for n := 0; n < full.Len(); n++ {
			if err := fn(&failAfter0108{n}); err == nil {
				t.Errorf("%s: a write that fails after %d of %d bytes gave no error", name, n, full.Len())
				break
			}
		}
	}
}
