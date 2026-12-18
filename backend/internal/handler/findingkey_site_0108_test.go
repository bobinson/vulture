package handler

// Feature 0108 S13 (design §5.6, Q1): the server and `vulture check` fold the
// same sites, because both build the key with findingkey.Site. For every row
// of the findingkey vectors (taken from this package's dedup tests) the
// handler's crossAgentKeyWithRoot, findingkey.Site and the recorded key are
// one string; with an empty root crossAgentKey is that string too. The
// handler's own dedup tests stay as they are and keep passing.

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/vulture/backend/internal/model"
	"github.com/vulture/backend/pkg/findingkey"
)

type siteVector0108 struct {
	From   string `json:"from"`
	Fields struct {
		Title     string `json:"title"`
		Category  string `json:"category"`
		FilePath  string `json:"file_path"`
		LineStart int    `json:"line_start"`
	} `json:"fields"`
	Root string `json:"root"`
	Key  string `json:"key"`
}

func TestHandlerKeyIsFindingkeySite_0108(t *testing.T) {
	b, err := os.ReadFile("../../pkg/findingkey/testdata/site_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vs []siteVector0108
	if err := json.Unmarshal(b, &vs); err != nil {
		t.Fatalf("site_vectors.json: %v", err)
	}
	if len(vs) != 12 {
		t.Fatalf("site_vectors.json holds %d rows, want 12", len(vs))
	}
	for i, v := range vs {
		f := model.Finding{Title: v.Fields.Title, Category: v.Fields.Category, FilePath: v.Fields.FilePath, LineStart: v.Fields.LineStart}
		site := findingkey.Site(findingkey.Fields{Title: f.Title, Category: f.Category, FilePath: f.FilePath, LineStart: f.LineStart}, v.Root)
		handler := crossAgentKeyWithRoot(f, v.Root)
		if handler != v.Key || site != v.Key {
			t.Errorf("row %d (%s): crossAgentKeyWithRoot = %q, findingkey.Site = %q, recorded key %q; want all three equal", i, v.From, handler, site, v.Key)
		}
		if v.Root == "" && crossAgentKey(f) != site {
			t.Errorf("row %d (%s): crossAgentKey = %q, findingkey.Site(root \"\") = %q", i, v.From, crossAgentKey(f), site)
		}
	}
}
