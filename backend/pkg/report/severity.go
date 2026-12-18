package report

import "strings"

// severityInfo is what each format writes for one severity (feature 0108
// §5.4): its sort rank, SARIF level and security-severity ("" for none),
// GitHub workflow command, GitLab severity and the SGR colour of the text
// renderer ("" for none).
type severityInfo struct {
	rank                                     int
	level, securitySeverity, command, gitlab string
	colour                                   string
}

// severityTable is the one source of every per-format severity value; no
// renderer keeps a map of its own. Lookups ignore case.
var severityTable = map[string]severityInfo{
	"critical": {0, "error", "9.5", "error", "blocker", sgrRed},
	"high":     {1, "error", "8.0", "error", "critical", sgrRed},
	"medium":   {2, "warning", "5.5", "warning", "major", sgrYellow},
	"low":      {3, "note", "2.0", "notice", "minor", sgrDim},
	"info":     {4, "note", "", "notice", "info", sgrDim},
}

// unknownSeverity is any other severity: it sorts last and has no
// security-severity and no colour.
var unknownSeverity = severityInfo{5, "note", "", "notice", "info", ""}

// severityNames are the known severities in rank order, the only keys a
// renderer reads from a by-severity count.
var severityNames = []string{"critical", "high", "medium", "low", "info"}

// severityRank orders the known severities, most severe first (read from
// severityTable).
var severityRank = rankOf(severityTable)

// The SGR sequences of the coloured text.
const (
	sgrRed    = "\x1b[31m"
	sgrYellow = "\x1b[33m"
	sgrDim    = "\x1b[2m"
	sgrBold   = "\x1b[1m"
	sgrReset  = "\x1b[0m"
)

func rankOf(table map[string]severityInfo) map[string]int {
	out := make(map[string]int, len(table))
	for name, info := range table {
		out[name] = info.rank
	}
	return out
}

// severityOf is the table row of severity, case ignored.
func severityOf(severity string) severityInfo {
	if info, ok := severityTable[strings.ToLower(severity)]; ok {
		return info
	}
	return unknownSeverity
}
