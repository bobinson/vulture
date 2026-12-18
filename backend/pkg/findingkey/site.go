// Package findingkey holds the site key two agents' findings share when they
// report one weakness at one place (feature 0108 §5.6). The server's
// cross-agent dedup and the CI client's render-time fold of `vulture check`
// use the same key, so both fold the same sites. It is public because
// `internal/` cannot be imported by the CI client.
package findingkey

// Fields is the part of a finding its site key is built from.
type Fields struct {
	Title     string
	Category  string
	FilePath  string
	LineStart int
}

// OfflineFoldGroups lists the engines of `vulture check` whose rows at one
// site are shown once (feature 0108 §5.6). Two rows fold only when their
// engines are different members of one group. Adding a pair is one entry.
var OfflineFoldGroups [][]string

// Site returns the site key of f, its path made relative to root; root ""
// keeps the path as given.
func Site(f Fields, root string) string {
	return ""
}
