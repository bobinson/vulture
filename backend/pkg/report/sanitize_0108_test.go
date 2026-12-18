package report

// Feature 0108 S8 (design §5.2 last bullet, audit #20): sanitize copies and
// cleans; it never rebuilds a struct from a list of fields. By reflection,
// every string and []string field of Report, Engine, Baseline, NotScanned
// and Finding (not the finding's kept raw identity), plus the finding's
// engine, is set to text holding ESC, U+202E and a line break. After
// Prepare none holds a control or bidi rune (the snippet keeps its line
// breaks), and every other field equals its input. The caller's
// Baseline.Path is unchanged. A string field added later fails this test
// until sanitize cleans it.
//
// Prepare's result is opaque; preparedReport0108 reads the Report it holds
// by reflection (a Report or *Report field), so the test pins only that a
// Prepared holds the prepared Report.

import (
	"reflect"
	"strings"
	"testing"
	"unicode"
	"unsafe"
)

const hostile0108 = "a\x1b[31m\u202eb\nc"

// settable0108 is v, made writable even when it is an unexported field.
func settable0108(v reflect.Value) reflect.Value {
	return reflect.NewAt(v.Type(), unsafe.Pointer(v.UnsafeAddr())).Elem()
}

// fillStrings0108 sets every string and []string reachable from the struct
// v (through fields, nested structs, slices of structs and pointers to
// structs) to hostile0108, except the finding's raw identity.
func fillStrings0108(v reflect.Value) {
	for i := range v.NumField() {
		if v.Type().Field(i).Name == "raw" {
			continue
		}
		fillValue0108(settable0108(v.Field(i)))
	}
}

func fillValue0108(f reflect.Value) {
	switch {
	case f.Kind() == reflect.String:
		f.SetString(hostile0108)
	case f.Kind() == reflect.Slice && f.Type().Elem().Kind() == reflect.String:
		f.Set(reflect.ValueOf([]string{hostile0108, hostile0108}).Convert(f.Type()))
	case f.Kind() == reflect.Slice && f.Type().Elem().Kind() == reflect.Struct:
		for j := range f.Len() {
			fillStrings0108(f.Index(j))
		}
	case f.Kind() == reflect.Pointer && !f.IsNil() && f.Elem().Kind() == reflect.Struct:
		fillStrings0108(f.Elem())
	case f.Kind() == reflect.Struct:
		fillStrings0108(f)
	}
}

// checkClean0108 walks got and want (the input) side by side: a string
// must hold no control or bidi rune (CodeSnippet may keep '\n'); every
// other field must equal its input.
func checkClean0108(t *testing.T, path string, got, want reflect.Value) {
	t.Helper()
	switch {
	case got.Kind() == reflect.String:
		cleanString0108(t, path, got.String())
	case got.Kind() == reflect.Slice && got.Type().Elem().Kind() == reflect.String:
		if got.Len() != want.Len() {
			t.Errorf("%s: %d items, want %d", path, got.Len(), want.Len())
		}
		for j := range got.Len() {
			cleanString0108(t, path, got.Index(j).String())
		}
	case got.Kind() == reflect.Slice && got.Type().Elem().Kind() == reflect.Struct:
		if got.Len() != want.Len() {
			t.Errorf("%s: %d items, want %d", path, got.Len(), want.Len())
			return
		}
		for j := range got.Len() {
			checkStruct0108(t, path, got.Index(j), want.Index(j))
		}
	case got.Kind() == reflect.Pointer && got.Type().Elem().Kind() == reflect.Struct:
		if got.IsNil() != want.IsNil() {
			t.Errorf("%s: nil %v, want nil %v", path, got.IsNil(), want.IsNil())
			return
		}
		if !got.IsNil() {
			checkStruct0108(t, path, got.Elem(), want.Elem())
		}
	case got.Kind() == reflect.Struct:
		checkStruct0108(t, path, got, want)
	default:
		if !reflect.DeepEqual(settable0108Copy(got), settable0108Copy(want)) {
			t.Errorf("%s changed: %#v, want %#v", path, settable0108Copy(got), settable0108Copy(want))
		}
	}
}

// settable0108Copy is the value of the addressable v as an interface, also
// for an unexported field.
func settable0108Copy(v reflect.Value) any {
	return settable0108(v).Interface()
}

func checkStruct0108(t *testing.T, path string, got, want reflect.Value) {
	t.Helper()
	for i := range got.NumField() {
		name := got.Type().Field(i).Name
		if name == "raw" {
			continue
		}
		checkClean0108(t, path+"."+name, got.Field(i), want.Field(i))
	}
}

func cleanString0108(t *testing.T, path, s string) {
	t.Helper()
	keepLines := strings.HasSuffix(path, ".CodeSnippet")
	for _, r := range s {
		if r == '\n' && keepLines {
			continue
		}
		if unicode.IsControl(r) || bidiRunes[r] {
			t.Errorf("%s holds U+%04X after Prepare: %q", path, r, s)
			return
		}
	}
	if s == "" {
		t.Errorf("%s is empty after Prepare; want the cleaned text", path)
	}
}

// hostileReport0108 is a Report with one engine, one finding, one not
// scanned entry and a baseline, every non-string field set to a non-zero
// value and every string field to hostile0108.
func hostileReport0108() Report {
	stale := 4
	yes := true
	r := Report{
		Readiness: map[string]any{"status": "complete"}, Truncated: 1, FilesSelected: 2, Score: 43, HasScore: true,
		CycloneDX: []byte(`{"bomFormat":"CycloneDX"}`), FilesSkipped: 3,
		Baseline: &Baseline{Matched: 2, New: 5, Stale: &stale},
		Engines: []Engine{{Summary: EngineSummary{Findings: 1, BySeverity: map[string]int{"high": 1}, Blocking: 1, Scanned: 6, OutsideFileSet: 7},
			HasSummary: true}},
		NotScanned: []NotScanned{{Partial: true, LinesSkipped: 8}},
		Findings:   []Finding{{LineStart: 9, LineEnd: 10, Baseline: &yes, blocks: true}},
	}
	fillStrings0108(reflect.ValueOf(&r).Elem())
	return r
}

// preparedReport0108 is the Report held by p; the test fails when p holds
// none.
func preparedReport0108(t *testing.T, p Prepared) Report {
	t.Helper()
	v := reflect.ValueOf(&p).Elem()
	for i := range v.NumField() {
		f := settable0108(v.Field(i))
		switch f.Type() {
		case reflect.TypeOf(Report{}):
			return f.Interface().(Report)
		case reflect.TypeOf(&Report{}):
			if !f.IsNil() {
				return *f.Interface().(*Report)
			}
		}
	}
	t.Fatalf("Prepared holds no Report field (%d fields)", v.NumField())
	return Report{}
}

// mustReachNamedFields0108 fails the test when the fill missed a field the
// design names, which would let the check pass without checking it.
func mustReachNamedFields0108(t *testing.T, r Report) {
	t.Helper()
	for name, v := range map[string]string{
		"Kind": r.Kind, "Mode": r.Mode, "ToolVersion": r.ToolVersion, "ExitOn": r.ExitOn, "Notes": r.Notes[0],
		"Baseline.Path": r.Baseline.Path, "Engine.ExitOn": r.Engines[0].ExitOn, "Engine.Type": r.Engines[0].Type,
		"Finding.engine": r.Findings[0].engine, "Finding.CodeSnippet": r.Findings[0].CodeSnippet, "NotScanned.Path": r.NotScanned[0].Path,
	} {
		if v != hostile0108 {
			t.Fatalf("test input: %s = %q, want the hostile text", name, v)
		}
	}
}

func TestPrepareCleansEveryStringField_0108(t *testing.T) {
	in := hostileReport0108()
	want := hostileReport0108()
	mustReachNamedFields0108(t, in)
	got := preparedReport0108(t, Prepare(in))
	checkStruct0108(t, "Report", reflect.ValueOf(&got).Elem(), reflect.ValueOf(&want).Elem())
	if in.Baseline.Path != hostile0108 || in.Findings[0].engine != hostile0108 || in.Engines[0].ExitOn != hostile0108 {
		t.Errorf("Prepare wrote through its argument: Baseline.Path %q engine %q", in.Baseline.Path, in.Findings[0].engine)
	}
	if got.Baseline == in.Baseline {
		t.Errorf("the prepared Report shares the caller's Baseline pointer")
	}
}
