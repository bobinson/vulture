package report_test

// Feature 0108 S8 (design §5.3, §10, review focus 4): GitHub Actions runs a
// log line as a workflow command when, after its leading white space, it
// starts with "::". So in text and md no line may start, after white space,
// with "::", however hostile a path or title is; in github each finding is
// one line starting with ::error / ::warning / ::notice file=, and no
// property holds a raw ':' or ','. The inputs survive textutil masking
// (frozen text_test.go:40-43).
//
// The text case fails at HEAD (text.go:48, :76 print the path first); the
// md case is green at RED (guard).

import (
	"strings"
	"testing"
	"unicode"
)

const (
	wcWarnPath = "::warning::x"
	wcStopPath = "::stop-commands::tok"
	wcTitle    = "\n::error::forged"
	wcNSPath   = "::error::ns"
)

func workflowDoc0108() map[string]any {
	doc := doc0108("changed", "blocked", eng0108{typ: "cwe", status: "complete", exitOn: "high", rows: []map[string]any{
		blocking0108(row0108("cwe.a", "high", wcWarnPath, 3, "Plain title")),
		row0108("cwe.b", "medium", wcStopPath, 0, "Another title"),
		row0108("cwe.c", "low", "svc/ok.py", 9, wcTitle),
	}})
	doc["not_scanned"] = []any{
		map[string]any{"path": wcNSPath, "reason": "too_large"},
		map[string]any{"path": "::error::wide", "reason": "long_lines_skipped", "partial": true, "lines_skipped": 2},
	}
	return doc
}

// commandLines are the lines of out that start, after white space, with "::".
func commandLines(out string) []string {
	var found []string
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimLeftFunc(l, unicode.IsSpace), "::") {
			found = append(found, l)
		}
	}
	return found
}

func TestNoTextOrMDLineStartsWithACommand_0108(t *testing.T) {
	r := report0108(t, workflowDoc0108())
	for _, format := range []string{"text", "md"} {
		t.Run(format, func(t *testing.T) {
			out := renderOK(t, format, r)
			if got := commandLines(out); len(got) != 0 {
				t.Errorf("%s lines start with \"::\": %q", format, got)
			}
			seen := readable(format, out)
			for _, want := range []string{wcWarnPath, wcStopPath, "::error::forged", wcNSPath, "::error::wide"} {
				if format == "md" && want == wcNSPath {
					continue // md lists no file not scanned (0110 D35), only the partly scanned
				}
				if !strings.Contains(seen, want) {
					t.Errorf("%s lost the hostile value %q:\n%s", format, want, out)
				}
			}
		})
	}
}

func TestGitHubOneLinePerFindingNoRawPropertyColon_0108(t *testing.T) {
	out := renderOK(t, "github", report0108(t, workflowDoc0108()))
	lines := lines0108(out)
	if len(lines) != 3 {
		t.Fatalf("3 findings gave %d lines:\n%s", len(lines), out)
	}
	for _, l := range lines {
		ok := strings.HasPrefix(l, "::error file=") || strings.HasPrefix(l, "::warning file=") || strings.HasPrefix(l, "::notice file=")
		if !ok {
			t.Errorf("line %q does not start with a command and file=", l)
		}
	}
	for _, g := range githubLines(t, out) {
		for _, kv := range strings.Split(g.props, ",") {
			_, v, _ := strings.Cut(kv, "=")
			if strings.ContainsAny(v, ":,") {
				t.Errorf("property %q holds a raw ':' or ','", kv)
			}
		}
	}
}
