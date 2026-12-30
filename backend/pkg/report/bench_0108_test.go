package report

// Feature 0108 S8, G7 (design §9): masking is most of a render, so N outputs
// of one run must prepare (mask and sort) once. The committed seed holds 50
// findings with secret-shaped text; the benchmarks expand it to 10,000 rows
// over two engines. BenchmarkPrepare10k is one Prepare; BenchmarkRender10k
// one Prepare and one RenderPrepared per format of the renderers map. They
// assert nothing: scripts/perf/check_0108.sh checks the ratio of their
// median ns/op (G7: Render10k <= 1.6 x Prepare10k).

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// benchRows0108 is the number of rows the seed is expanded to.
const benchRows0108 = 10000

// benchSink0108 keeps the benchmark results alive.
var benchSink0108 Prepared

// benchReport0108 is the seed expanded to benchRows0108 rows: the first half
// cwe, the second cbom, each engine's summary counting its rows, and the
// high and critical cwe rows blocking.
func benchReport0108(b *testing.B) Report {
	b.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "bench_0108", "seed.json"))
	if err != nil {
		b.Fatal(err)
	}
	var seed struct {
		Findings []map[string]any `json:"findings"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil || len(seed.Findings) == 0 {
		b.Fatalf("seed: %v (%d rows)", err, len(seed.Findings))
	}
	rows := make([]any, 0, benchRows0108)
	blocking := []any{}
	for i := range benchRows0108 {
		row := maps.Clone(seed.Findings[i%len(seed.Findings)])
		engine := []string{"cwe", "cbom"}[i*2/benchRows0108]
		row["agent_type"] = engine
		row["check_id"] = engine + strings.TrimPrefix(row["check_id"].(string), "cwe")
		row["file_path"] = fmt.Sprintf("src/m%03d/%s", i/len(seed.Findings), filepath.Base(row["file_path"].(string)))
		row["line_start"], row["line_end"] = i%997+1, i%997+3
		if engine == "cwe" && (row["severity"] == "high" || row["severity"] == "critical") {
			blocking = append(blocking, i)
		}
		rows = append(rows, row)
	}
	half := benchRows0108 / 2
	engine := func(typ string, exitOn any) map[string]any {
		return map[string]any{"type": typ, "status": "complete", "errors": []any{}, "exit_on": exitOn,
			"summary": map[string]any{"findings": half, "blocking": 0, "scanned": 500, "outside_file_set": 0, "by_severity": map[string]any{}}}
	}
	doc := map[string]any{
		"schema": CheckSchema, "tool_version": "1.4.0", "verdict": "blocked", "exit_on": nil,
		"selection": map[string]any{"mode": "full"}, "files_selected": 500, "files_skipped": 0,
		"engines":  []any{engine("cwe", "high"), engine("cbom", nil)},
		"findings": rows, "blocking_rows": blocking,
	}
	b2, err := json.Marshal(doc)
	if err != nil {
		b.Fatal(err)
	}
	r, err := FromCheckJSON(b2)
	if err != nil {
		b.Fatal(err)
	}
	return r
}

func BenchmarkPrepare10k(b *testing.B) {
	r := benchReport0108(b)
	b.ReportAllocs()
	for b.Loop() {
		benchSink0108 = Prepare(r)
	}
}

func BenchmarkRender10k(b *testing.B) {
	r := benchReport0108(b)
	formats := slices.Sorted(maps.Keys(renderers))
	b.ReportAllocs()
	for b.Loop() {
		p := Prepare(r)
		for _, f := range formats {
			if err := RenderPrepared(io.Discard, f, p); err != nil {
				b.Fatalf("RenderPrepared(%s): %v", f, err)
			}
		}
		benchSink0108 = p
	}
}
