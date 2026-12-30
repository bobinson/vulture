package handler

import (
	"encoding/json"
	"testing"
)

// 0108 S12 (R11, design §4.12): the agent and the backend agree on a finding's
// id when its file name is not UTF-8. Python writes such a name with a lone
// surrogate escape ("a\udcff.py"); Go decodes that escape to U+FFFD, and
// generateFindingID hashes the decoded string. The agent's _assign_finding_id
// hashes go_decoded of the same string, so both give the literal below, which
// agents/shared/tests/unit/test_0108_finding_id_surrogate.py shares.
//
// Green at RED (guard): S12 changes no Go code; these vectors pin the Go side
// the Python fix must meet.

const s12Audit = "run-0108-s12"

type s12Row struct {
	Title    string `json:"title"`
	FilePath string `json:"file_path"`
}

// decodeRow reads a row as the backend reads the JSON json.dumps writes.
func decodeRow(t *testing.T, raw string) s12Row {
	t.Helper()
	var row s12Row
	if err := json.Unmarshal([]byte(raw), &row); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return row
}

func TestFindingIDOfALoneSurrogateNameMatchesPython(t *testing.T) {
	cases := []struct {
		name  string
		json  string
		index int
		want  string
	}{
		{"lone low surrogate", `{"title": "Certificate validation disabled", "file_path": "a\udcff.py"}`, 7, "e8aea351538e3f0115831607737989f1"},
		{"lone high surrogate", `{"title": "Certificate validation disabled", "file_path": "a\ud800.py"}`, 7, "e8aea351538e3f0115831607737989f1"},
		{"lone surrogate in the title", `{"title": "x\udcff y", "file_path": "b.py"}`, 3, "faa4b0334df0b951d221bab584c88966"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			row := decodeRow(t, c.json)
			if got := generateFindingID(s12Audit, row.Title, row.FilePath, c.index); got != c.want {
				t.Fatalf("generateFindingID(%q, %q, %q, %d) = %s, want %s (the Python id)",
					s12Audit, row.Title, row.FilePath, c.index, got, c.want)
			}
		})
	}
}

// Each go_decoded vector of the Python test, as json.dumps writes it (escapes)
// and as Go reads it: proof that the Python expected values are Go's.
func TestFindingIDGoReadsTheGoDecodedVectors(t *testing.T) {
	cases := []struct{ escaped, want string }{
		{`\ud800`, "\ufffd"},
		{`a\ud83db.py`, "a\ufffdb.py"},
		{`\udcff`, "\ufffd"},
		{`bad\udcff.py`, "bad\ufffd.py"},
		{`\ud83d\ude00`, "\U0001f600"},
		{`x\ud83d\ude00y`, "x\U0001f600y"},
		{`\ud800\ud800`, "\ufffd\ufffd"},
		{`\ude00\ud83d`, "\ufffd\ufffd"},
		{`a\udcffb\ud83d\ude00`, "a\ufffdb\U0001f600"},
	}
	for _, c := range cases {
		var got string
		if err := json.Unmarshal([]byte(`"`+c.escaped+`"`), &got); err != nil {
			t.Fatalf("decode %s: %v", c.escaped, err)
		}
		if got != c.want {
			t.Errorf("Go reads %s as %q, want %q", c.escaped, got, c.want)
		}
	}
}

// The ids of valid names, pinned in the Python test at HEAD before the change.
func TestFindingIDOfValidNamesMatchesPython(t *testing.T) {
	cases := []struct {
		title, path string
		index       int
		want        string
	}{
		{"Weak hash", "src/app.py", 0, "90f538645d6a2f676608b0b23d712a89"},
		{"Weak hash", "src/caf\u00e9.py", 1, "c1aadedaa69d1c97c9a8dfa24554e219"},
		{"Weak hash", "src/\U0001f600.py", 2, "a35011f3acd67c8d05a9aaf682697cd7"},
		{"Weak hash", "src/\u65e5\u672c\u8a9e.py", 3, "38c41271237f2df1965e1bf804fdf2d7"},
		{"Caf\u00e9 \U0001f600 \u65e5\u672c", "", 4, "1a076a65d465c4ec46854b7f9727adcb"},
	}
	for _, c := range cases {
		if got := generateFindingID(s12Audit, c.title, c.path, c.index); got != c.want {
			t.Errorf("generateFindingID(%q, %q, %q, %d) = %s, want %s", s12Audit, c.title, c.path, c.index, got, c.want)
		}
	}
}
