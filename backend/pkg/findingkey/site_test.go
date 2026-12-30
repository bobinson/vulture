package findingkey_test

// Feature 0108 S13 (design §5.6, Q1): the site key moves from the handler to
// findingkey unchanged. testdata/site_vectors.json holds 12 rows taken from
// the handler's dedup tests (title-only key, category key, the CWE-22 /
// CWE-73 family fold, root canonicalisation of an absolute and a relative
// path, the coarse-category veto, a negative and a zero line), each with the
// key crossAgentKeyWithRoot returned for it at the commit before the move.
// Site must return the same key for every row. OfflineFoldGroups holds
// exactly {cwe, cbom}: a later pair is one entry and its tests.

import (
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/vulture/backend/pkg/findingkey"
)

// siteVector0108 is one row of testdata/site_vectors.json.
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

func (v siteVector0108) fields() findingkey.Fields {
	return findingkey.Fields{Title: v.Fields.Title, Category: v.Fields.Category, FilePath: v.Fields.FilePath, LineStart: v.Fields.LineStart}
}

// siteVectors0108 reads the 12 vectors; the test fails when the file is
// missing or holds another count.
func siteVectors0108(t *testing.T) []siteVector0108 {
	t.Helper()
	b, err := os.ReadFile("testdata/site_vectors.json")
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
	return vs
}

func TestSiteEqualsTheHandlerKey_0108(t *testing.T) {
	for i, v := range siteVectors0108(t) {
		if got := findingkey.Site(v.fields(), v.Root); got != v.Key {
			t.Errorf("row %d (%s): Site(%+v, %q) = %q, want %q", i, v.From, v.Fields, v.Root, got, v.Key)
		}
	}
}

// The two rows of the CWE-22 / CWE-73 family fold share one key, and the
// absolute and the relative spelling of one file under the root share one.
func TestSiteFoldsFamilyAndRootSpellings_0108(t *testing.T) {
	vs := siteVectors0108(t)
	pairs := [][2]int{{0, 1}, {8, 9}}
	for _, p := range pairs {
		a, b := vs[p[0]], vs[p[1]]
		ka, kb := findingkey.Site(a.fields(), a.Root), findingkey.Site(b.fields(), b.Root)
		if ka == "" || ka != kb {
			t.Errorf("rows %d and %d: keys %q and %q, want one non-empty key", p[0], p[1], ka, kb)
		}
	}
	// The coarse-category veto keeps two weaknesses at one line apart.
	redirect := findingkey.Fields{Title: "Open redirect vulnerability", Category: "A01-broken-access-control", FilePath: "routes/profileImageUrlUpload.ts", LineStart: 19}
	ssrf := vs[11].fields()
	if k := findingkey.Site(redirect, vs[11].Root); k == "" || k == findingkey.Site(ssrf, vs[11].Root) {
		t.Errorf("open redirect and SSRF at one line share the key %q; the coarse-category veto must split them", k)
	}
}

func TestOfflineFoldGroupsHoldCWEAndCBOM_0108(t *testing.T) {
	want := [][]string{{"cwe", "cbom"}}
	if !slices.EqualFunc(findingkey.OfflineFoldGroups, want, slices.Equal[[]string]) {
		t.Errorf("OfflineFoldGroups = %q, want %q", findingkey.OfflineFoldGroups, want)
	}
}
