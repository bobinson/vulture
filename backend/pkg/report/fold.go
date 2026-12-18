package report

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/vulture/backend/pkg/findingkey"
)

// The render-time fold of `vulture check` (feature 0108 §5.6, Q1): a site
// that engines of one findingkey.OfflineFoldGroups group both report is
// shown once, on one row that names every engine. Only the human and
// annotation views fold; json, cyclonedx and csv are the engines' own bytes,
// and the verdict, the gates, blocking_rows, the counts and the baseline
// were computed in Python from the unfolded rows.

// EngineHit is one row folded into a shown row: the engine that reported it
// and the row's own identity (feature 0108 §5.6).
type EngineHit struct {
	Engine        string
	CheckID       string
	Severity      string
	Title         string
	FingerprintV2 string
}

// checkSiteRoot is the root a check row's site key is built with. Check rows
// carry root-relative paths, which any root leaves as they are (cleaned
// only); a root picks the key the server folds a live audit with, its
// coarse-category veto included.
const checkSiteRoot = "/"

// Fold shows once the rows that engines of one findingkey.OfflineFoldGroups
// group report at one site (feature 0108 §5.6). Rows fold when their site
// keys are equal and their engines are different members of one group; a
// row whose engine is "" never folds. The shown row is the row of an engine
// whose gate applies (gated), then the more severe, then the engine listed
// first in the group (registry order). It carries Engines, one per folded
// row, the shown one first; it blocks when any folded row blocks, and it is
// a baseline row only when every folded row is, so a fold never hides a new
// row. rows itself is never changed.
func Fold(rows []Finding, gated func(engine string) bool) []Finding {
	out := slices.Clone(rows)
	drop := make([]bool, len(out))
	for _, at := range foldSites(out) {
		foldAt(out, drop, at, gated)
	}
	return keepRows(out, drop)
}

// foldSites maps each site key to the positions of the rows at it whose
// engine is in a fold group.
func foldSites(rows []Finding) map[string][]int {
	sites := map[string][]int{}
	for i, f := range rows {
		if foldable(f.Engine()) {
			k := siteOf(f)
			sites[k] = append(sites[k], i)
		}
	}
	return sites
}

// foldable reports whether engine is in a fold group ("" never is).
func foldable(engine string) bool {
	return slices.ContainsFunc(findingkey.OfflineFoldGroups, func(g []string) bool { return slices.Contains(g, engine) })
}

// siteOf is the site key of f's identity as given.
func siteOf(f Finding) string {
	id := rawOf(f)
	return findingkey.Site(findingkey.Fields{Title: id.title, Category: id.category, FilePath: id.path, LineStart: f.LineStart}, checkSiteRoot)
}

// rawOf is f's identity as given: the one sanitize kept, or f's own fields
// when f was not sanitized.
func rawOf(f Finding) findingIdentity {
	if f.raw == (findingIdentity{}) {
		return identityOf(f)
	}
	return f.raw
}

// foldAt folds the rows at the positions at, all at one site, into the
// first position and marks the others dropped, when one group holds every
// engine of them, each once.
func foldAt(rows []Finding, drop []bool, at []int, gated func(string) bool) {
	if len(at) < 2 {
		return
	}
	members := pick(rows, at)
	group := commonGroup(members)
	if group == nil {
		return
	}
	slices.SortStableFunc(members, shownFirst(group, gated))
	rows[at[0]] = shownOf(members)
	for _, pos := range at[1:] {
		drop[pos] = true
	}
}

// pick is a copy of the rows at the positions at.
func pick(rows []Finding, at []int) []Finding {
	out := make([]Finding, len(at))
	for i, pos := range at {
		out[i] = rows[pos]
	}
	return out
}

// commonGroup is the first fold group that holds the engine of every row,
// each engine once; nil when there is none.
func commonGroup(members []Finding) []string {
	for _, g := range findingkey.OfflineFoldGroups {
		if distinctIn(g, members) {
			return g
		}
	}
	return nil
}

// distinctIn reports whether every row's engine is in g and no two rows
// share one.
func distinctIn(g []string, members []Finding) bool {
	seen := make(map[string]bool, len(members))
	for _, m := range members {
		if seen[m.Engine()] || !slices.Contains(g, m.Engine()) {
			return false
		}
		seen[m.Engine()] = true
	}
	return true
}

// shownFirst orders the rows of one site: a gated engine's row first, then
// the more severe, then the engine listed first in group.
func shownFirst(group []string, gated func(string) bool) func(a, b Finding) int {
	return func(a, b Finding) int {
		return cmp.Or(
			boolRank(gated(b.Engine()))-boolRank(gated(a.Engine())),
			rank(a.Severity)-rank(b.Severity),
			slices.Index(group, a.Engine())-slices.Index(group, b.Engine()),
		)
	}
}

// shownOf is the first of members, carrying every member's hit, blocking
// when any member blocks and new when any member is new.
func shownOf(members []Finding) Finding {
	shown := members[0]
	shown.Engines = make([]EngineHit, 0, len(members))
	for _, m := range members {
		shown.Engines = append(shown.Engines, hitOf(m))
		shown.blocks = shown.blocks || m.blocks
		if !isMatched(m) {
			shown.Baseline = m.Baseline
		}
	}
	return shown
}

// isMatched reports whether f is marked as a row the baseline file matched.
func isMatched(f Finding) bool {
	return f.Baseline != nil && *f.Baseline
}

// hitOf is f's EngineHit.
func hitOf(f Finding) EngineHit {
	return EngineHit{Engine: f.Engine(), CheckID: f.CheckID, Severity: f.Severity, Title: f.Title, FingerprintV2: f.fingerprintV2()}
}

// keepRows is rows without the dropped ones, in place.
func keepRows(rows []Finding, drop []bool) []Finding {
	kept := rows[:0]
	for i, f := range rows {
		if !drop[i] {
			kept = append(kept, f)
		}
	}
	return kept
}

// gatedOf reports whether an engine's gate applies in the run (its exit_on
// is set; feature 0108 P7).
func gatedOf(es []Engine) func(string) bool {
	gated := make(map[string]bool, len(es))
	for _, e := range es {
		gated[e.Type] = e.ExitOn != ""
	}
	return func(engine string) bool { return gated[engine] }
}

// foundBy is the list text, md and html show for a shown row:
// `found by: cwe (<check_id>, HIGH), cbom (<check_id>, MEDIUM)`; "" for a
// row that folded nothing.
func foundBy(f Finding) string {
	if len(f.Engines) == 0 {
		return ""
	}
	parts := make([]string, len(f.Engines))
	for i, h := range f.Engines {
		parts[i] = h.Engine + " (" + h.CheckID + ", " + strings.ToUpper(h.Severity) + ")"
	}
	return "found by: " + strings.Join(parts, ", ")
}

// alsoReported ends the github and gitlab message of a shown row:
// ` (also reported by cbom: <check_id>)`; "" for a row that folded nothing.
func alsoReported(f Finding) string {
	if len(f.Engines) < 2 {
		return ""
	}
	parts := make([]string, len(f.Engines)-1)
	for i, h := range f.Engines[1:] {
		parts[i] = h.Engine + ": " + h.CheckID
	}
	return " (also reported by " + strings.Join(parts, ", ") + ")"
}

// sitesNote follows the findings count of text and md when a shown row
// folded several: `; N sites reported by more than one engine`.
func sitesNote(fs []Finding) string {
	n := 0
	for _, f := range fs {
		n += boolRank(len(f.Engines) > 0)
	}
	if n == 0 {
		return ""
	}
	return "; " + strconv.Itoa(n) + sitesWord[n == 1] + " reported by more than one engine"
}

var sitesWord = map[bool]string{true: " site", false: " sites"}
