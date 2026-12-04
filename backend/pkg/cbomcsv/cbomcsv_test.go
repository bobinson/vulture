package cbomcsv_test

// RED tests for feature 0110, area cbomcsv (design §5.13 csv row, D7, §10.5).
//
// Contract under test: Write(w io.Writer, doc []byte) error turns a CycloneDX
// JSON document into CSV with one row per crypto-asset occurrence, columns
// algorithm, primitive, class, quantum, key_size, file, line, library,
// library_version, owner (in that order), RFC 4180 quoting, and a leading `'`
// on any cell that starts with =, +, -, @, TAB or CR.

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/vulture/backend/pkg/cbomcsv"
)

var wantHeader = []string{
	"algorithm", "primitive", "class", "quantum", "key_size",
	"file", "line", "library", "library_version", "owner",
}

const (
	colAlgorithm = iota
	colPrimitive
	colClass
	colQuantum
	colKeySize
	colFile
	colLine
	colLibrary
	colLibraryVersion
	colOwner
)

// render runs Write and parses the result with a strict RFC 4180 reader.
func render(t *testing.T, doc []byte) (string, [][]string) {
	t.Helper()
	var buf bytes.Buffer
	if err := cbomcsv.Write(&buf, doc); err != nil {
		t.Fatalf("Write: %v", err)
	}
	r := csv.NewReader(bytes.NewReader(buf.Bytes()))
	r.FieldsPerRecord = len(wantHeader)
	recs, err := r.ReadAll()
	if err != nil {
		t.Fatalf("output is not valid RFC 4180 CSV with %d columns: %v\n%s", len(wantHeader), err, buf.String())
	}
	if len(recs) == 0 {
		t.Fatalf("no header row")
	}
	return buf.String(), recs
}

func loadSample(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "sample.cdx.json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// rowsByLocation keys data rows by "file:line" so the test does not pin the
// order of assets (the design fixes occurrence order inside the document, not
// a CSV-wide order).
func rowsByLocation(t *testing.T, recs [][]string) map[string][]string {
	t.Helper()
	out := make(map[string][]string, len(recs))
	for _, rec := range recs[1:] {
		k := rec[colFile] + ":" + rec[colLine]
		if _, dup := out[k]; dup {
			t.Fatalf("duplicate row for %s", k)
		}
		out[k] = rec
	}
	return out
}

func TestHeaderIsTheTenColumnsInOrder(t *testing.T) {
	_, recs := render(t, loadSample(t))
	for i, want := range wantHeader {
		if recs[0][i] != want {
			t.Fatalf("header = %q, want %q", recs[0], wantHeader)
		}
	}
}

func TestOneRowPerCryptoAssetOccurrence(t *testing.T) {
	// Sample: AES with 1 occurrence, RSA with 2, and two library
	// components (no rows of their own; see also
	// TestLibraryOccurrencesGiveNoRow).
	_, recs := render(t, loadSample(t))
	if got := len(recs) - 1; got != 3 {
		t.Fatalf("data rows = %d, want 3 (one per crypto-asset occurrence)\n%q", got, recs)
	}
	rows := rowsByLocation(t, recs)
	for _, k := range []string{"svc/main.go:7", "app/keys.py:12", "app/other.py:40"} {
		if _, ok := rows[k]; !ok {
			t.Errorf("missing row for occurrence %s; rows: %q", k, recs[1:])
		}
	}
}

func TestColumnValues(t *testing.T) {
	_, recs := render(t, loadSample(t))
	rows := rowsByLocation(t, recs)

	type check struct {
		col   int
		exact bool
		want  string
	}
	cases := []struct {
		loc    string
		checks []check
	}{
		{"app/keys.py:12", []check{
			{colAlgorithm, false, "RSA"},
			{colPrimitive, true, "pke"},
			{colClass, true, "not_approved"},
			{colQuantum, true, "shor_vulnerable"},
			{colKeySize, false, "2048"},
			{colFile, true, "app/keys.py"},
			{colLine, true, "12"},
			{colLibrary, false, "cryptography"},
			{colLibraryVersion, true, "42.0.5"},
			{colOwner, false, "@team-a"},
			{colOwner, false, "@team-b"},
		}},
		{"app/other.py:40", []check{
			{colAlgorithm, false, "RSA"},
			{colClass, true, "not_approved"},
			{colQuantum, true, "shor_vulnerable"},
			{colLibrary, false, "cryptography"},
			{colLibraryVersion, true, "42.0.5"},
			{colOwner, true, ""}, // no additionalContext -> no owner
		}},
		{"svc/main.go:7", []check{
			{colAlgorithm, false, "AES"},
			{colPrimitive, true, "ae"},
			{colClass, true, "cnsa2"},
			{colQuantum, true, "symmetric"},
			{colKeySize, false, "256"},
			{colLine, true, "7"},
			{colLibrary, true, ""}, // no dependencies[].provides link
			{colLibraryVersion, true, ""},
			{colOwner, false, "dev@example.com"},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.loc, func(t *testing.T) {
			row, ok := rows[tc.loc]
			if !ok {
				t.Fatalf("no row for %s", tc.loc)
			}
			for _, c := range tc.checks {
				got := row[c.col]
				if c.exact && got != c.want {
					t.Errorf("%s = %q, want %q", wantHeader[c.col], got, c.want)
				}
				if !c.exact && !strings.Contains(got, c.want) {
					t.Errorf("%s = %q, want it to contain %q", wantHeader[c.col], got, c.want)
				}
			}
		})
	}
}

func TestGitHubTeamOwnerCellIsFormulaGuarded(t *testing.T) {
	// "owners=@team-a @team-b" gives an owner cell starting with '@', which
	// the §5.13 guard must prefix with a single quote.
	_, recs := render(t, loadSample(t))
	owner := rowsByLocation(t, recs)["app/keys.py:12"][colOwner]
	if !strings.HasPrefix(owner, "'@") {
		t.Fatalf("owner cell %q: want leading ' before @", owner)
	}
}

// asset describes one crypto asset with one occurrence, for hostile inputs.
// Empty assetType, class and quantum take the defaults below.
type asset struct {
	name, assetType, location, context, class, quantum string
	line                                               int
}

// library is a library component; provides lists indexes into the assets
// passed to docWith. occurrence, when set, gives the library its own
// evidence.occurrences entry (which must not become a row).
type library struct {
	name, version, occurrence string
	provides                  []int
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func assetRef(i int) string { return "crypto/x/" + strconv.Itoa(i) + "/signature" }

func cryptoComponent(i int, a asset) map[string]any {
	occ := map[string]any{"location": a.location, "line": a.line}
	if a.context != "" {
		occ["additionalContext"] = a.context
	}
	return map[string]any{
		"type":    "cryptographic-asset",
		"bom-ref": assetRef(i),
		"name":    a.name,
		"cryptoProperties": map[string]any{
			"assetType":           orDefault(a.assetType, "algorithm"),
			"algorithmProperties": map[string]any{"primitive": "signature", "parameterSetIdentifier": "2048"},
		},
		"evidence": map[string]any{"occurrences": []any{occ}},
		"properties": []any{
			map[string]any{"name": "vulture:pqc_class", "value": orDefault(a.class, "not_approved")},
			map[string]any{"name": "vulture:quantum", "value": orDefault(a.quantum, "shor_vulnerable")},
		},
	}
}

func libraryComponent(l library) (map[string]any, map[string]any) {
	ref := "pkg:pypi/" + l.name + "@" + l.version
	comp := map[string]any{"type": "library", "bom-ref": ref, "name": l.name, "version": l.version, "purl": ref}
	if l.occurrence != "" {
		comp["evidence"] = map[string]any{"occurrences": []any{map[string]any{"location": l.occurrence, "line": 1}}}
	}
	refs := make([]any, 0, len(l.provides))
	for _, i := range l.provides {
		refs = append(refs, assetRef(i))
	}
	return comp, map[string]any{"ref": ref, "provides": refs}
}

func docWithLibraries(t *testing.T, libs []library, assets ...asset) []byte {
	t.Helper()
	comps := make([]any, 0, len(assets)+len(libs))
	deps := make([]any, 0, len(libs))
	for i, a := range assets {
		comps = append(comps, cryptoComponent(i, a))
	}
	for _, l := range libs {
		comp, dep := libraryComponent(l)
		comps = append(comps, comp)
		deps = append(deps, dep)
	}
	b, err := json.Marshal(map[string]any{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.6",
		"version":      1,
		"components":   comps,
		"dependencies": deps,
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func docWith(t *testing.T, assets ...asset) []byte {
	t.Helper()
	return docWithLibraries(t, nil, assets...)
}

// TestFormulaGuard: §5.13 "a cell starting with =, +, -, @, TAB or CR gets a
// leading '". Columns whose exact form the design fixes (file, class,
// quantum, library_version) are compared whole; algorithm and owner, whose
// exact form is open, only by prefix. A CR is removed from both sides before
// comparing, because encoding/csv drops a lone CR inside a field when it
// writes CRLF line endings, and the design does not pin line endings.
func TestFormulaGuard(t *testing.T) {
	cases := []struct {
		name  string
		libs  []library
		a     asset
		col   int
		input string // the value that reaches the cell unguarded
		guard bool
		exact bool
	}{
		{"equals in file", nil, asset{name: "RSA", location: `=HYPERLINK("http://x","y")`, line: 1}, colFile, `=HYPERLINK("http://x","y")`, true, true},
		{"plus in file", nil, asset{name: "RSA", location: "+1+1", line: 1}, colFile, "+1+1", true, true},
		{"minus in file", nil, asset{name: "RSA", location: "-2+3", line: 1}, colFile, "-2+3", true, true},
		{"at in file", nil, asset{name: "RSA", location: "@SUM(1,2)", line: 1}, colFile, "@SUM(1,2)", true, true},
		{"tab in file", nil, asset{name: "RSA", location: "\tcmd.py", line: 1}, colFile, "\tcmd.py", true, true},
		{"cr in file", nil, asset{name: "RSA", location: "\rcmd.py", line: 1}, colFile, "\rcmd.py", true, true},
		{"equals in algorithm", nil, asset{name: "=cmd|' /C calc'!A0", location: "a.py", line: 1}, colAlgorithm, "=cmd|' /C calc'!A0", true, false},
		{"at in owner", nil, asset{name: "RSA", location: "a.py", line: 1, context: "owners=@evil"}, colOwner, "@evil", true, false},
		{"equals in class", nil, asset{name: "RSA", location: "a.py", line: 1, class: "=1+1"}, colClass, "=1+1", true, true},
		{"plus in quantum", nil, asset{name: "RSA", location: "a.py", line: 1, quantum: "+1"}, colQuantum, "+1", true, true},
		{"minus in library version", []library{{name: "lib", version: "-1.0", provides: []int{0}}},
			asset{name: "RSA", location: "a.py", line: 1}, colLibraryVersion, "-1.0", true, true},
		{"equals inside is not guarded", nil, asset{name: "RSA", location: "a=b.py", line: 1}, colFile, "a=b.py", false, true},
		{"plain path untouched", nil, asset{name: "RSA", location: "src/app.py", line: 1}, colFile, "src/app.py", false, true},
		{"plain class untouched", nil, asset{name: "RSA", location: "a.py", line: 1}, colClass, "not_approved", false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, recs := render(t, docWithLibraries(t, tc.libs, tc.a))
			if len(recs) != 2 {
				t.Fatalf("records = %d, want header + 1 row: %q", len(recs), recs)
			}
			got := strings.ReplaceAll(recs[1][tc.col], "\r", "")
			want := strings.ReplaceAll(tc.input, "\r", "")
			if tc.guard {
				want = "'" + want
			}
			if tc.exact && got != want {
				t.Fatalf("%s cell = %q, want %q", wantHeader[tc.col], got, want)
			}
			if !tc.exact && !strings.HasPrefix(got, want) {
				t.Fatalf("%s cell = %q, want it to start with %q", wantHeader[tc.col], got, want)
			}
		})
	}
}

func TestRFC4180Quoting(t *testing.T) {
	hostile := "dir,with \"quote\"\nand newline.py"
	raw, recs := render(t, docWith(t, asset{name: "RSA", location: hostile, line: 3}))
	if got := recs[1][colFile]; got != hostile {
		t.Fatalf("file cell round-trip = %q, want %q", got, hostile)
	}
	if !strings.Contains(raw, `"dir,with ""quote""`) {
		t.Fatalf("raw output does not quote the field and double the inner quotes:\n%s", raw)
	}
}

func TestNoCryptoAssetsGivesHeaderOnly(t *testing.T) {
	cases := []struct {
		name string
		doc  string
	}{
		{"library only", `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[` +
			`{"type":"library","bom-ref":"pkg:pypi/requests@2.31.0","name":"requests","version":"2.31.0"}]}`},
		{"no components key", `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1}`},
		{"empty components", `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, recs := render(t, []byte(tc.doc))
			if len(recs) != 1 {
				t.Fatalf("records = %d, want header only: %q", len(recs), recs)
			}
		})
	}
}

// TestLibraryOccurrencesGiveNoRow: a library component may carry its own
// evidence.occurrences in CycloneDX; only crypto-asset occurrences are rows.
func TestLibraryOccurrencesGiveNoRow(t *testing.T) {
	libs := []library{{name: "cryptography", version: "42.0.5", occurrence: "poetry.lock", provides: []int{0}}}
	_, recs := render(t, docWithLibraries(t, libs, asset{name: "RSA", location: "a.py", line: 3}))
	if len(recs) != 2 {
		t.Fatalf("records = %d, want header + 1 crypto-asset row: %q", len(recs), recs)
	}
	if got := recs[1][colFile]; got != "a.py" {
		t.Fatalf("file = %q, want a.py (the crypto-asset occurrence)", got)
	}
}

// TestEveryAssetTypeGivesRows: §5.11 asset types algorithm, certificate,
// protocol and related-crypto-material all have occurrences; each one is a
// row. Only file and line are checked, because the design does not say what
// fills algorithm or key_size for the non-algorithm types.
func TestEveryAssetTypeGivesRows(t *testing.T) {
	doc := docWith(t,
		asset{name: "RSA", assetType: "algorithm", location: "alg.py", line: 1},
		asset{name: "leaf.pem", assetType: "certificate", location: "certs/leaf.pem", line: 2},
		asset{name: "TLS", assetType: "protocol", location: "nginx.conf", line: 3},
		asset{name: "key.pem", assetType: "related-crypto-material", location: "keys/key.pem", line: 4},
	)
	_, recs := render(t, doc)
	if got := len(recs) - 1; got != 4 {
		t.Fatalf("data rows = %d, want 4 (one per occurrence of every asset type)\n%q", got, recs)
	}
	rows := rowsByLocation(t, recs)
	for _, k := range []string{"alg.py:1", "certs/leaf.pem:2", "nginx.conf:3", "keys/key.pem:4"} {
		if _, ok := rows[k]; !ok {
			t.Errorf("missing row for %s; rows: %q", k, recs[1:])
		}
	}
}

func TestDeterministic(t *testing.T) {
	doc := loadSample(t)
	var a, b bytes.Buffer
	if err := cbomcsv.Write(&a, doc); err != nil {
		t.Fatal(err)
	}
	if err := cbomcsv.Write(&b, doc); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatalf("two renders of the same document differ")
	}
}

func TestInvalidDocumentIsAnError(t *testing.T) {
	cases := []struct {
		name string
		doc  []byte
	}{
		{"empty", nil},
		{"not json", []byte("not json")},
		{"truncated", []byte(`{"bomFormat":"CycloneDX","components":[`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := cbomcsv.Write(&bytes.Buffer{}, tc.doc); err == nil {
				t.Fatal("want error, got nil")
			}
		})
	}
}

type failingWriter struct{}

var errSink = errors.New("sink closed")

func (failingWriter) Write([]byte) (int, error) { return 0, errSink }

func TestWriterErrorIsReturned(t *testing.T) {
	if err := cbomcsv.Write(failingWriter{}, loadSample(t)); err == nil {
		t.Fatal("want the writer's error, got nil")
	}
}
