// Package findingkey holds the site key two agents' findings share when they
// report one weakness at one place (feature 0108 §5.6). The server's
// cross-agent dedup and the CI client's render-time fold of `vulture check`
// use the same key, so both fold the same sites. It is public because
// `internal/` cannot be imported by the CI client.
//
// The code moved here from the handler unchanged (feature 0079 A1 + A4 and
// feature 0058 R5b); testdata/site_vectors.json pins the key it gave there.
package findingkey

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/vulture/backend/internal/cwe"
	"github.com/vulture/backend/internal/pathutil"
)

// Fields is the part of a finding its site key is built from.
type Fields struct {
	Title     string
	Category  string
	FilePath  string
	LineStart int
}

// OfflineFoldGroups lists the engines of `vulture check` whose rows at one
// site are shown once (feature 0108 §5.6). Two rows fold only when their
// engines are different members of one group. Adding a pair is one entry;
// a group may hold more than two engines. Each group lists its engines in
// registry order, which breaks a tie between two rows.
var OfflineFoldGroups = [][]string{{"cwe", "cbom"}}

// fineGrainedCategory matches a category specific enough to identify ONE
// weakness on its own: a CWE id, or an ASVS requirement id.
var fineGrainedCategory = regexp.MustCompile(`^(?i)(CWE-\d{1,5}|(ASVS-)?V\d+(\.\d+){1,3})$`)

// FineGrained reports whether a category names a single weakness.
//
// Decided by SHAPE, never by an agent list: a hardcoded list needs an edit
// for every new agent, and the hazard is not agent-specific. Coarse
// vocabularies that reach here: ssdf PO/PS/PW/RV, soc2 CC6/CC7/CC8, chaos
// pattern names, owasp A0x-* ids, asvs "asvs_requirements".
func FineGrained(category string) bool {
	return fineGrainedCategory.MatchString(strings.TrimSpace(category))
}

// Site returns the site key of f, independent of the agent that reported it.
//
// Two keys: (lowercased title, file, line) when f has no category, and
// (category, file, line) when it has one, so near-duplicate titles from two
// detectors at one site still meet. Related CWE ids are folded to their
// taxonomy family (CWE-22 and CWE-73 give one key).
//
// root "" keeps the path as given and adds nothing else: the replay path and
// the pre-0079 key. With a root the path is made relative to it (an absolute
// and a relative spelling of one file meet), and a category too blunt to
// name one weakness also keys on the title, so two weaknesses at one line
// under one coarse category stay apart (the coarse-category veto).
func Site(f Fields, root string) string {
	if root == "" {
		return key(f, f.FilePath, false)
	}
	return key(f, pathutil.RelToRoot(f.FilePath, root), true)
}

// key builds the site key of f at path; veto adds the coarse-category title.
func key(f Fields, path string, veto bool) string {
	cat := strings.TrimSpace(f.Category)
	at := "|" + path + "|" + strconv.Itoa(f.LineStart)
	if cat == "" {
		return strings.ToLower(strings.TrimSpace(f.Title)) + at
	}
	return "cat:" + cwe.CanonicalGroup(cat) + at + coarseSuffix(veto, cat, f.Title)
}

// coarseSuffix is the discriminant a coarse category needs under the veto:
// A01-broken-access-control at one line can hold both an open redirect and
// an SSRF. Splitting a key only adds rows, never loses one, and a
// fine-grained key is unchanged because the suffix is empty for it.
func coarseSuffix(veto bool, category, title string) string {
	if !veto || FineGrained(category) {
		return ""
	}
	return "|" + strings.ToLower(strings.TrimSpace(title))
}
