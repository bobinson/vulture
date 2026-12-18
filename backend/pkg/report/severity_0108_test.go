package report_test

// Feature 0108 S8 (design §5.4 severity table): every per-format severity
// value comes from one table, read ignoring case.
//
//	severity  SARIF level  security-severity  github     gitlab    colour
//	critical  error        9.5                ::error    blocker   red
//	high      error        8.0                ::error    critical  red
//	medium    warning      5.5                ::warning  major     yellow
//	low       note         2.0                ::notice   minor     dim
//	info      note         none               ::notice   info      dim
//	other     note         none               ::notice   info      none
//
// Colours are the ANSI SGR codes red 31, yellow 33, dim 2, written right
// before the severity word.

import (
	"strings"
	"testing"
)

type sevRow0108 struct {
	severity, level, secSev, command, gitlab, colour string
}

var sevTable0108 = []sevRow0108{
	{"critical", "error", "9.5", "error", "blocker", "\x1b[31m"},
	{"high", "error", "8.0", "error", "critical", "\x1b[31m"},
	{"medium", "warning", "5.5", "warning", "major", "\x1b[33m"},
	{"low", "note", "2.0", "notice", "minor", "\x1b[2m"},
	{"info", "note", "", "notice", "info", "\x1b[2m"},
	{"urgent", "note", "", "notice", "info", ""},
	{"HIGH", "error", "8.0", "error", "critical", "\x1b[31m"},
}

// sevDoc0108 is one cwe row of severity.
func sevDoc0108(severity string) map[string]any {
	return doc0108("full", "pass", eng0108{typ: "cwe", status: "complete", exitOn: "high", rows: []map[string]any{
		row0108("cwe.sev", severity, "svc/a.py", 7, "Finding of one severity"),
	}})
}

func TestSeverityTableInEveryFormat_0108(t *testing.T) {
	for _, row := range sevTable0108 {
		t.Run(row.severity, func(t *testing.T) {
			r := report0108(t, sevDoc0108(row.severity))
			run := sarif0108(t, r)
			if res := run.result(t, "cwe.sev"); res.Level != row.level {
				t.Errorf("sarif level %q, want %q", res.Level, row.level)
			}
			got, has := run.rule(t, "cwe.sev").Properties["security-severity"]
			if row.secSev == "" && has || row.secSev != "" && got != row.secSev {
				t.Errorf("sarif security-severity %#v (present %v), want %q", got, has, row.secSev)
			}
			if gh := githubOf(t, r); len(gh) != 1 || gh[0].cmd != row.command {
				t.Errorf("github %+v, want one ::%s line", gh, row.command)
			}
			if gl := gitlabRows(t, r); len(gl) != 1 || gl[0].Severity != row.gitlab {
				t.Errorf("gitlab %+v, want severity %q", gl, row.gitlab)
			}
			text := lineWith(t, colourText(t, r, true), "Finding of one severity")
			word := strings.ToUpper(row.severity)
			if row.colour == "" {
				if strings.Contains(text, "\x1b") || !strings.Contains(text, word) {
					t.Errorf("text row %q: want %s with no colour", text, word)
				}
				return
			}
			if !strings.Contains(text, row.colour+word) {
				t.Errorf("text row %q: want %q right before %s", text, row.colour, word)
			}
		})
	}
}
