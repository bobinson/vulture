package findingid_test

// Feature 0108 S7 (design §4.9): the shared v2 vector file. A baseline
// written by Python (shared/offline/fingerprint.py) must hold the same v2 that
// Go puts in SARIF (vultureFingerprint/v2), so Go and Python both reproduce
// every row of testdata/v2_vectors.json; the Python twin is
// agents/shared/tests/unit/offline/test_0108_fingerprint.py.
//
// The inputs were written by hand: Go's JSON encoder cannot write a lone
// surrogate, so Go never re-encodes the file. Go computed the "v2" values
// once, over the strings its decoder gives: a JSON null leaves a string
// empty, and a lone surrogate escape (\udcff) decodes to U+FFFD.
//
// Green at RED (guard): findingid.V2 exists since 0110; this test pins the
// file to it.

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/vulture/backend/pkg/findingid"
)

type v2Vector struct {
	Name      string `json:"name"`
	CheckID   string `json:"check_id"`
	Title     string `json:"title"`
	FilePath  string `json:"file_path"`
	Category  string `json:"category"`
	AgentType string `json:"agent_type"`
	IsRollup  bool   `json:"is_rollup"`
	V2        string `json:"v2"`
}

const v2VectorFile = "testdata/v2_vectors.json"

func readV2Vectors(t *testing.T) []v2Vector {
	t.Helper()
	b, err := os.ReadFile(v2VectorFile)
	if err != nil {
		t.Fatal(err)
	}
	var rows []v2Vector
	if err := json.Unmarshal(b, &rows); err != nil {
		t.Fatalf("%s: %v", v2VectorFile, err)
	}
	return rows
}

// vectorNamed is the one row called name.
func vectorNamed(t *testing.T, rows []v2Vector, name string) v2Vector {
	t.Helper()
	for _, r := range rows {
		if r.Name == name {
			return r
		}
	}
	t.Fatalf("no vector named %q", name)
	return v2Vector{}
}

func TestV2VectorsReproduce_0108(t *testing.T) {
	rows := readV2Vectors(t)
	if len(rows) != 26 {
		t.Fatalf("%d vectors, want 26", len(rows))
	}
	hex32 := regexp.MustCompile(`^[0-9a-f]{32}$`)
	seen := map[string]bool{}
	for _, r := range rows {
		t.Run(r.Name, func(t *testing.T) {
			if seen[r.Name] {
				t.Fatalf("two vectors named %q", r.Name)
			}
			seen[r.Name] = true
			if !hex32.MatchString(r.V2) {
				t.Fatalf("v2 %q is not 32 lowercase hex characters", r.V2)
			}
			got := findingid.V2(r.CheckID, r.Title, r.FilePath, "", r.Category, r.AgentType, r.IsRollup)
			if got != r.V2 {
				t.Fatalf("V2 = %s, want %s", got, r.V2)
			}
		})
	}
}

// The rows the design names are in the file, and each tests what its name
// says (so an edit to an input cannot quietly drop a case).
func TestV2VectorsCoverTheNamedCases_0108(t *testing.T) {
	rows := readV2Vectors(t)
	plain := vectorNamed(t, rows, "blank check_id: the title decides").V2

	surrogate := vectorNamed(t, rows, "lone low surrogate in file_path")
	if surrogate.FilePath != "a\uFFFD.py" {
		t.Fatalf("Go decodes the lone surrogate as %q, want U+FFFD", surrogate.FilePath)
	}
	high := vectorNamed(t, rows, "lone high surrogate in a title")
	if high.Title != "bad\uFFFDname" {
		t.Fatalf("Go decodes the lone high surrogate as %q, want U+FFFD", high.Title)
	}

	nulls := vectorNamed(t, rows, "null check_id, title and category")
	if nulls.CheckID != "" || nulls.Title != "" || nulls.Category != "" {
		t.Fatalf("a JSON null must leave the strings empty: %+v", nulls)
	}
	if vectorNamed(t, rows, "null check_id reads as blank").V2 != plain {
		t.Fatal("a null check_id must give the value of a blank one")
	}

	for _, name := range []string{"U+0085 is trimmed", "U+00A0 is trimmed", "ASCII spaces are trimmed",
		"U+3000 and U+2028 are trimmed", "check_id of spaces only is blank"} {
		if vectorNamed(t, rows, name).V2 != plain {
			t.Fatalf("%s: want the value of the untrimmed title", name)
		}
	}
	for _, name := range []string{"U+001C is not trimmed (not a Go space)", "U+001E and U+001F are not trimmed"} {
		if vectorNamed(t, rows, name).V2 == plain {
			t.Fatalf("%s: Go keeps these runes, so the value must differ", name)
		}
	}

	if !strings.Contains(vectorNamed(t, rows, "dotted capital I lowercases to a plain i").Title, "\u0130") {
		t.Fatal("the dotted capital I row lost its U+0130")
	}
	if !strings.Contains(vectorNamed(t, rows, "capital sigma lowercases to σ, never ς").Title, "\u03a3") {
		t.Fatal("the sigma row lost its U+03A3")
	}
	if !strings.Contains(vectorNamed(t, rows, "Windows absolute path kept as is").FilePath, `\`) {
		t.Fatal("the Windows path row has no backslash")
	}
	rollup := vectorNamed(t, rows, "rollup parent")
	if !rollup.IsRollup || vectorNamed(t, rows, "rollup parent ignores the agent type").V2 != rollup.V2 {
		t.Fatal("a rollup parent's value must not depend on its agent type")
	}
	emoji := vectorNamed(t, rows, "emoji in a title").Title
	if !utf8.ValidString(emoji) || !strings.ContainsRune(emoji, '\U0001F512') {
		t.Fatalf("the emoji row holds %q", emoji)
	}
}
