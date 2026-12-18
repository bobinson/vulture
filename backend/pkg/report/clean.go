package report

import (
	"fmt"
	"maps"
	"strings"
	"unicode"

	"github.com/vulture/backend/pkg/textutil"
)

// bidiRunes are the bidirectional formatting characters that can reorder
// what a reader sees (Trojan Source): ALM, LRM, RLM, the embeddings and
// overrides, and the isolates.
var bidiRunes = map[rune]bool{
	0x061c: true, 0x200e: true, 0x200f: true,
	0x202a: true, 0x202b: true, 0x202c: true, 0x202d: true, 0x202e: true,
	0x2066: true, 0x2067: true, 0x2068: true, 0x2069: true,
}

// lineBreaks end a line; they are kept for masking (which works per line)
// and turned into spaces afterwards where one line is wanted.
var lineBreaks = map[rune]bool{'\n': true, '\r': true, 0x2028: true, 0x2029: true}

// keepLinesRune maps every line break to '\n', a TAB to a space, and drops
// every other control and every bidi character.
func keepLinesRune(r rune) rune {
	switch {
	case lineBreaks[r]:
		return '\n'
	case r == '\t':
		return ' '
	case unicode.IsControl(r), bidiRunes[r]:
		return -1
	}
	return r
}

// sanitize returns a copy of r with every dynamic string cleaned, once, for
// every renderer: a finding's title, description and recommendation by its
// category (cleanProse), its code snippet line by line (cleanLines), and
// every other string with the prose pass (clean). Every string but the
// snippet ends up on one line, so a renderer only escapes for its format.
// r itself is never changed (the cli renders one Report per --output), and
// each finding keeps its raw identity for the SARIF fingerprint and URI.
func sanitize(r Report) Report {
	r.Tool, r.Verdict, r.Scope = clean(r.Tool), clean(r.Verdict), clean(r.Scope)
	r.Kind, r.Mode, r.ToolVersion, r.ExitOn = clean(r.Kind), clean(r.Mode), clean(r.ToolVersion), clean(r.ExitOn)
	r.Notes = mapSlice(r.Notes, clean)
	r.Baseline = cleanBaseline(r.Baseline)
	r.Readiness = cleanReadiness(r.Readiness)
	r.Engines = mapSlice(r.Engines, cleanEngine)
	r.NotScanned = mapSlice(r.NotScanned, cleanNotScanned)
	r.Findings = mapSlice(r.Findings, cleanFinding)
	return r
}

// mapSlice returns fn applied to every element of in, in a new slice.
func mapSlice[T any](in []T, fn func(T) T) []T {
	if in == nil {
		return nil
	}
	out := make([]T, len(in))
	for i, v := range in {
		out[i] = fn(v)
	}
	return out
}

// cleanReadiness copies m with its status cleaned (the only readiness
// string a renderer shows).
func cleanReadiness(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := maps.Clone(m)
	out["status"] = clean(fmt.Sprint(m["status"]))
	return out
}

// cleanBaseline cleans a copy of b, never the caller's block.
func cleanBaseline(b *Baseline) *Baseline {
	if b == nil {
		return nil
	}
	out := *b
	out.Path = clean(out.Path)
	return &out
}

// cleanEngine cleans e's strings and keeps its other fields.
func cleanEngine(e Engine) Engine {
	e.Type, e.Status, e.ExitOn = clean(e.Type), clean(e.Status), clean(e.ExitOn)
	e.Errors = mapSlice(e.Errors, clean)
	return e
}

// cleanNotScanned cleans n's strings and keeps its other fields.
func cleanNotScanned(n NotScanned) NotScanned {
	n.Path, n.Reason = clean(n.Path), clean(n.Reason)
	return n
}

func cleanFinding(f Finding) Finding {
	f.raw = identityOf(f)
	f.Title = cleanProse(f.raw.category, f.Title)
	f.Description = cleanProse(f.raw.category, f.Description)
	f.Recommendation = cleanProse(f.raw.category, f.Recommendation)
	f.CodeSnippet = cleanLines(f.CodeSnippet)
	f.CheckID, f.AgentType, f.Severity = clean(f.CheckID), clean(f.AgentType), clean(f.Severity)
	f.Category, f.FilePath = clean(f.Category), clean(f.FilePath)
	f.References = mapSlice(f.References, clean)
	f.engine = clean(f.engine)
	return f
}

// cleanLines strips control and bidi characters and masks secrets, keeping
// line structure (for code snippets). Stripping comes first, so a bidi
// character cannot split a secret past the masks.
func cleanLines(s string) string {
	return textutil.MaskTokenShapes(textutil.RedactSecretText(strings.Map(keepLinesRune, s)))
}

// clean strips control and bidi characters and masks credential-shaped text
// in tool-written prose (ids, paths, statuses, engine errors) on one line:
// every line break becomes a space, so a dynamic string can never start a
// line of its own.
func clean(s string) string {
	return cleanProse("", s)
}

// CleanText is the exported form of clean, for text the CLI prints before
// Prepare (engine errors).
func CleanText(s string) string {
	return clean(s)
}

// cleanProse is clean for a finding's prose: the full code-line redactor
// only for a secret-bearing category (textutil.RedactFindingText), so policy
// text such as "RSA-2048: not approved" is not read as an assignment.
func cleanProse(category, s string) string {
	return strings.ReplaceAll(textutil.RedactFindingText(category, strings.Map(keepLinesRune, s)), "\n", " ")
}
