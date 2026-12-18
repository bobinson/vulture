package report

import (
	"encoding/json"
	"io"
	"strconv"
	"strings"
)

// GitLab Code Quality JSON (feature 0108 §5.4): an array of issues. The
// fingerprint is the v2 of the row's raw identity, as SARIF's, plus the
// row's position in its v2 group (set at parse time), so two findings of
// one check in one file stay apart and an edit above them renumbers
// nothing. Baseline-matched rows are left out; they keep their place in
// their group.

type gitlabIssue struct {
	Description string         `json:"description"`
	CheckName   string         `json:"check_name"`
	Fingerprint string         `json:"fingerprint"`
	Severity    string         `json:"severity"`
	Location    gitlabLocation `json:"location"`
}

type gitlabLocation struct {
	Path  string      `json:"path"`
	Lines gitlabLines `json:"lines"`
}

type gitlabLines struct {
	Begin int `json:"begin"`
}

func renderGitLab(w io.Writer, r Report) error {
	shown, _ := shownFindings(r)
	issues := make([]gitlabIssue, 0, len(shown)) // [] when empty, never null
	for _, f := range shown {
		issues = append(issues, gitlabIssueOf(f))
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(issues)
}

func gitlabIssueOf(f Finding) gitlabIssue {
	return gitlabIssue{
		Description: f.CheckID + ": " + f.Title + alsoReported(f),
		CheckName:   f.CheckID,
		Fingerprint: f.fingerprintV2() + ":" + strconv.Itoa(f.group),
		Severity:    severityOf(f.Severity).gitlab,
		Location: gitlabLocation{
			Path:  strings.TrimPrefix(f.FilePath, "./"),
			Lines: gitlabLines{Begin: max(1, f.LineStart)},
		},
	}
}
