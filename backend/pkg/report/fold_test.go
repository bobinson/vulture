package report_test

// Feature 0108 S13 (design §5.6, Q1): report.Fold shows once the rows that
// engines of one findingkey.OfflineFoldGroups group report at one site
// (findingkey.Site). Two rows fold only when their engines are different
// members of one group and their site keys are equal; a row whose engine is
// "" never folds. The shown row is the row of an engine whose gate applies
// (gated), then the more severe, then the earlier engine in registry order
// (cwe before cbom). It carries Engines, one EngineHit per folded row, the
// shown one first, and it blocks when any row folded into it blocks. Fold
// never changes the rows it is given.

import (
	"slices"
	"testing"

	"github.com/vulture/backend/pkg/findingkey"
	"github.com/vulture/backend/pkg/report"
)

// foldRow0108 is a row of engine agent at path:line with category cat.
func foldRow0108(checkID, severity, path string, line int, title, cat string) map[string]any {
	row := row0108(checkID, severity, path, line, title)
	row["category"] = cat
	return row
}

// The weak-key site both engines report (cwe crypto_check and cbom both tag
// an RSA-1024 key CWE-326), and its two rows.
const (
	foldPath0108   = "app/keys.py"
	foldLine0108   = 12
	foldCWEID0108  = "cwe.crypto.weak_key"
	foldCBOMID0108 = "cbom.key_establishment.rsa"
)

func foldCWE0108(severity string) map[string]any {
	return foldRow0108(foldCWEID0108, severity, foldPath0108, foldLine0108, "Inadequate encryption key strength", "CWE-326")
}

func foldCBOM0108(severity string) map[string]any {
	return foldRow0108(foldCBOMID0108, severity, foldPath0108, foldLine0108, "RSA-1024 key", "CWE-326")
}

// pairDoc0108 is a two-engine check document: cwe with its gate (exitOn, or
// nil for alert-only) and cwe rows, then cbom (alert-only) with cbom rows.
func pairDoc0108(cweExitOn any, cweRows, cbomRows []map[string]any) map[string]any {
	return doc0108("full", "blocked",
		eng0108{typ: "cwe", status: "complete", exitOn: cweExitOn, rows: cweRows},
		eng0108{typ: "cbom", status: "complete", exitOn: nil, rows: cbomRows})
}

// gatedOnly0108 is a gated func that says yes for the named engines only.
func gatedOnly0108(engines ...string) func(string) bool {
	return func(e string) bool { return slices.Contains(engines, e) }
}

// hit0108 is the EngineHit a row gives: its engine, check_id, severity,
// title and v2 fingerprint as given.
func hit0108(engine string, row map[string]any) report.EngineHit {
	return report.EngineHit{
		Engine: engine, CheckID: str(row, "check_id"), Severity: str(row, "severity"),
		Title: str(row, "title"), FingerprintV2: v2Of0108(row),
	}
}

// foldGroups0108 sets findingkey.OfflineFoldGroups to groups for the test
// and restores it after.
func foldGroups0108(t *testing.T, groups ...[]string) {
	t.Helper()
	old := findingkey.OfflineFoldGroups
	findingkey.OfflineFoldGroups = groups
	t.Cleanup(func() { findingkey.OfflineFoldGroups = old })
}

// folded0108 is the rows of out that carry Engines.
func folded0108(out []report.Finding) []report.Finding {
	var got []report.Finding
	for _, f := range out {
		if len(f.Engines) > 0 {
			got = append(got, f)
		}
	}
	return got
}

// oneFolded0108 is the one row of out that carries Engines; the test fails
// when there is not exactly one.
func oneFolded0108(t *testing.T, out []report.Finding) report.Finding {
	t.Helper()
	got := folded0108(out)
	if len(got) != 1 {
		t.Fatalf("Fold gave %d folded rows (of %d rows), want 1: %+v", len(got), len(out), out)
	}
	return got[0]
}

func TestFoldCWEAndCBOMAtOneSite_0108(t *testing.T) {
	cwe, cbom := foldCWE0108("high"), foldCBOM0108("high")
	other := foldRow0108("cwe.crypto.weak_hash", "medium", "app/hash.py", 3, "Weak hash", "CWE-328")
	r := report0108(t, pairDoc0108("high", []map[string]any{blocking0108(cwe), other}, []map[string]any{cbom}))
	out := report.Fold(r.Findings, gatedOnly0108("cwe"))
	if len(out) != 2 {
		t.Fatalf("Fold gave %d rows, want 2 (the shown row of the site and the other cwe row): %+v", len(out), out)
	}
	shown := oneFolded0108(t, out)
	if shown.CheckID != foldCWEID0108 || shown.Engine() != "cwe" {
		t.Errorf("shown row = %s (engine %q), want the cwe row %s: its gate applies", shown.CheckID, shown.Engine(), foldCWEID0108)
	}
	want := []report.EngineHit{hit0108("cwe", cwe), hit0108("cbom", cbom)}
	if !slices.Equal(shown.Engines, want) {
		t.Errorf("Engines = %+v, want %+v", shown.Engines, want)
	}
	if !shown.Blocks() {
		t.Errorf("the shown row does not block; its cwe row is in blocking_rows")
	}
	for _, f := range out {
		if f.CheckID == "cwe.crypto.weak_hash" && len(f.Engines) != 0 {
			t.Errorf("the row alone at its site carries Engines %+v", f.Engines)
		}
	}
}

// A gated engine's row wins over a more severe alert-only row, so a gate
// failure is always shown on the gated engine's row.
func TestFoldGatedRowWinsOverSeverity_0108(t *testing.T) {
	cwe, cbom := foldCWE0108("medium"), foldCBOM0108("critical")
	r := report0108(t, pairDoc0108("medium", []map[string]any{cwe}, []map[string]any{cbom}))
	shown := oneFolded0108(t, report.Fold(r.Findings, gatedOnly0108("cwe")))
	if shown.CheckID != foldCWEID0108 || shown.Severity != "medium" {
		t.Errorf("shown = %s %s, want the gated cwe row (medium)", shown.CheckID, shown.Severity)
	}
	if want := []report.EngineHit{hit0108("cwe", cwe), hit0108("cbom", cbom)}; !slices.Equal(shown.Engines, want) {
		t.Errorf("Engines = %+v, want %+v", shown.Engines, want)
	}
}

// With --exit-on none no gate applies: the more severe row is shown.
func TestFoldNoGateShowsTheMoreSevere_0108(t *testing.T) {
	cwe, cbom := foldCWE0108("medium"), foldCBOM0108("high")
	r := report0108(t, pairDoc0108(nil, []map[string]any{cwe}, []map[string]any{cbom}))
	shown := oneFolded0108(t, report.Fold(r.Findings, gatedOnly0108()))
	if shown.CheckID != foldCBOMID0108 || shown.Engine() != "cbom" {
		t.Errorf("shown = %s (engine %q), want the more severe cbom row", shown.CheckID, shown.Engine())
	}
	if want := []report.EngineHit{hit0108("cbom", cbom), hit0108("cwe", cwe)}; !slices.Equal(shown.Engines, want) {
		t.Errorf("Engines = %+v, want the shown cbom hit first: %+v", shown.Engines, want)
	}
}

// No gate and one severity: registry order decides (cwe before cbom),
// whatever order the engines and rows arrive in.
func TestFoldTieGoesToRegistryOrder_0108(t *testing.T) {
	cwe, cbom := foldCWE0108("high"), foldCBOM0108("high")
	doc := doc0108("full", "pass",
		eng0108{typ: "cbom", status: "complete", rows: []map[string]any{cbom}},
		eng0108{typ: "cwe", status: "complete", rows: []map[string]any{cwe}})
	r := report0108(t, doc)
	shown := oneFolded0108(t, report.Fold(r.Findings, gatedOnly0108()))
	if shown.CheckID != foldCWEID0108 {
		t.Errorf("shown = %s, want the cwe row (registry order)", shown.CheckID)
	}
	if want := []report.EngineHit{hit0108("cwe", cwe), hit0108("cbom", cbom)}; !slices.Equal(shown.Engines, want) {
		t.Errorf("Engines = %+v, want %+v", shown.Engines, want)
	}
}

// Two engines gated: the more severe wins again.
func TestFoldBothGatedShowsTheMoreSevere_0108(t *testing.T) {
	cwe, cbom := foldCWE0108("low"), foldCBOM0108("high")
	r := report0108(t, pairDoc0108("low", []map[string]any{cwe}, []map[string]any{cbom}))
	shown := oneFolded0108(t, report.Fold(r.Findings, gatedOnly0108("cwe", "cbom")))
	if shown.CheckID != foldCBOMID0108 {
		t.Errorf("shown = %s, want the more severe cbom row when both gates apply", shown.CheckID)
	}
}

// The shown row blocks when any row folded into it blocks, also when the
// shown row itself does not.
func TestFoldShownRowBlocksWhenAnyFoldedRowBlocks_0108(t *testing.T) {
	cwe, cbom := foldCWE0108("high"), blocking0108(foldCBOM0108("high"))
	r := report0108(t, pairDoc0108("critical", []map[string]any{cwe}, []map[string]any{cbom}))
	shown := oneFolded0108(t, report.Fold(r.Findings, gatedOnly0108("cwe")))
	if shown.CheckID != foldCWEID0108 {
		t.Fatalf("shown = %s, want the gated cwe row", shown.CheckID)
	}
	if !shown.Blocks() {
		t.Errorf("the shown cwe row does not block; the cbom row folded into it does")
	}
}

// Nothing to fold: rows of one engine at one site, rows of the pair at
// different sites, rows whose engine is unknown. Fold returns every row,
// none with Engines.
func TestFoldLeavesUnfoldableRows_0108(t *testing.T) {
	cases := map[string]map[string]any{
		"cwe + cwe at one site": pairDoc0108("high",
			[]map[string]any{foldCWE0108("high"), foldRow0108("cwe.crypto.rsa_size", "medium", foldPath0108, foldLine0108, "Small RSA key", "CWE-326")}, nil),
		"cwe + cbom on two lines": pairDoc0108("high",
			[]map[string]any{foldCWE0108("high")}, []map[string]any{foldRow0108(foldCBOMID0108, "high", foldPath0108, foldLine0108+1, "RSA-1024 key", "CWE-326")}),
		"cwe + cbom, two categories": pairDoc0108("high",
			[]map[string]any{foldCWE0108("high")}, []map[string]any{foldRow0108(foldCBOMID0108, "high", foldPath0108, foldLine0108, "RSA-1024 key", "CWE-327")}),
		"engine unknown": doc0108("full", "blocked",
			eng0108{typ: "cwe", status: "complete", exitOn: "high", rows: []map[string]any{foldCWE0108("high")}, noSummary: true},
			eng0108{typ: "cbom", status: "complete", rows: []map[string]any{foldCBOM0108("high")}, noSummary: true}),
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			r := report0108(t, doc)
			if len(r.Findings) != 2 {
				t.Fatalf("fixture has %d rows, want 2", len(r.Findings))
			}
			out := report.Fold(r.Findings, gatedOnly0108("cwe"))
			if len(out) != 2 {
				t.Fatalf("Fold gave %d rows, want both rows back", len(out))
			}
			if got := folded0108(out); len(got) != 0 {
				t.Errorf("rows that must not fold carry Engines: %+v", got)
			}
			ids := []string{out[0].CheckID, out[1].CheckID}
			want := []string{r.Findings[0].CheckID, r.Findings[1].CheckID}
			slices.Sort(ids)
			slices.Sort(want)
			if !slices.Equal(ids, want) {
				t.Errorf("Fold gave rows %q, want %q", ids, want)
			}
		})
	}
}

// The groups are data: a test-local group {cwe, x} folds cwe + x, and cbom,
// no longer in a group, folds with nothing.
func TestFoldGroupsAreData_0108(t *testing.T) {
	foldGroups0108(t, []string{"cwe", "x"})

	cwe := foldCWE0108("high")
	x := foldRow0108("x.weak_key", "high", foldPath0108, foldLine0108, "Weak key (x)", "CWE-326")
	doc := doc0108("full", "blocked",
		eng0108{typ: "cwe", status: "complete", exitOn: "high", rows: []map[string]any{cwe}},
		eng0108{typ: "x", status: "complete", rows: []map[string]any{x}})
	r := report0108(t, doc)
	shown := oneFolded0108(t, report.Fold(r.Findings, gatedOnly0108("cwe")))
	if want := []report.EngineHit{hit0108("cwe", cwe), hit0108("x", x)}; !slices.Equal(shown.Engines, want) {
		t.Errorf("group {cwe, x}: Engines = %+v, want %+v", shown.Engines, want)
	}

	pair := report0108(t, pairDoc0108("high", []map[string]any{foldCWE0108("high")}, []map[string]any{foldCBOM0108("high")}))
	if got := folded0108(report.Fold(pair.Findings, gatedOnly0108("cwe"))); len(got) != 0 {
		t.Errorf("cwe + cbom folded under the groups {cwe, x}: %+v", got)
	}
}

// A group may hold three engines: three rows at one site, one per engine,
// fold into one row that names all three, the shown one first.
func TestFoldGroupOfThree_0108(t *testing.T) {
	foldGroups0108(t, []string{"cwe", "cbom", "x"})

	cwe, cbom := foldCWE0108("high"), foldCBOM0108("medium")
	x := foldRow0108("x.weak_key", "low", foldPath0108, foldLine0108, "Weak key (x)", "CWE-326")
	doc := doc0108("full", "blocked",
		eng0108{typ: "cwe", status: "complete", exitOn: "high", rows: []map[string]any{cwe}},
		eng0108{typ: "cbom", status: "complete", rows: []map[string]any{cbom}},
		eng0108{typ: "x", status: "complete", rows: []map[string]any{x}})
	r := report0108(t, doc)
	out := report.Fold(r.Findings, gatedOnly0108("cwe"))
	if len(out) != 1 {
		t.Fatalf("Fold gave %d rows, want the one shown row: %+v", len(out), out)
	}
	shown := oneFolded0108(t, out)
	if shown.CheckID != foldCWEID0108 || len(shown.Engines) != 3 || shown.Engines[0] != hit0108("cwe", cwe) {
		t.Fatalf("shown = %s with Engines %+v, want the gated cwe row first of three", shown.CheckID, shown.Engines)
	}
	rest := shown.Engines[1:]
	for _, want := range []report.EngineHit{hit0108("cbom", cbom), hit0108("x", x)} {
		if !slices.Contains(rest, want) {
			t.Errorf("Engines %+v lack %+v", shown.Engines, want)
		}
	}
}

// Fold never changes the rows it is given.
func TestFoldDoesNotChangeItsInput_0108(t *testing.T) {
	r := report0108(t, pairDoc0108("high", []map[string]any{foldCWE0108("high")}, []map[string]any{foldCBOM0108("high")}))
	in := slices.Clone(r.Findings)
	out := report.Fold(r.Findings, gatedOnly0108("cwe"))
	if len(folded0108(out)) != 1 {
		t.Fatalf("no folded row to compare: %+v", out)
	}
	for i := range in {
		if len(r.Findings[i].Engines) != 0 || r.Findings[i].CheckID != in[i].CheckID || r.Findings[i].Blocks() != in[i].Blocks() {
			t.Errorf("input row %d changed: %+v, was %+v", i, r.Findings[i], in[i])
		}
	}
}
