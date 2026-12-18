// Package report renders a Vulture result for people and tools (feature 0110
// §5.13): text, SARIF 2.1.0, a self-contained HTML page and Markdown for a
// GitHub step summary. The CI client imports it for `check` (from the
// `vulture-check/1` JSON) and for `scan` (from the audit JSON), so both
// commands share one renderer set.
//
// Render re-masks each dynamic string once (sanitize) with the backend's
// secret masks and strips control and bidi characters, on top of the
// engine's own redaction; each renderer then only escapes for its format.
// Rendering never changes the Report: the exit code is computed
// from the full finding list, and only the rendered copy is cut to a limit.
package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/vulture/backend/internal/pathutil"
)

// CheckSchema is the only schema FromCheckJSON accepts.
const CheckSchema = "vulture-check/1"

// NoInScopeSentence is what a run with no in-scope item says instead of a
// bare score of 100 (§5.10).
const NoInScopeSentence = "No key-establishment, signature, certificate or TLS use found"

// ownerRefPrefix marks a finding reference that names an owner.
const ownerRefPrefix = "owner:"

// Finding is one finding row.
type Finding struct {
	CheckID        string   `json:"check_id"`
	AgentType      string   `json:"agent_type"`
	Title          string   `json:"title"`
	Description    string   `json:"description"`
	Severity       string   `json:"severity"`
	Category       string   `json:"category"`
	FilePath       string   `json:"file_path"`
	LineStart      int      `json:"line_start"`
	LineEnd        int      `json:"line_end"`
	CodeSnippet    string   `json:"code_snippet"`
	Recommendation string   `json:"recommendation"`
	References     []string `json:"references"`
	// Baseline is findings[].baseline: true for a row the --baseline file
	// matched, false for a new one, nil without --baseline (feature 0108 §5.2).
	Baseline *bool `json:"baseline,omitempty"`

	// raw is the identity as given, kept by sanitize so the SARIF
	// fingerprint and URI match the stored finding.
	raw findingIdentity
	// engine is the type of the engine that reported the finding, set by
	// FromCheckJSON at parse time; "" when unknown (feature 0108 §5.2).
	engine string
	// blocks says whether the row is in blocking_rows, set by FromCheckJSON
	// at parse time (feature 0108 §5.2).
	blocks bool
}

// Engine is the type of the engine that reported f; "" for an audit report
// and when it is unknown (feature 0108 §5.2).
func (f Finding) Engine() string {
	return f.engine
}

// Blocks reports whether f is one of the rows that block (blocking_rows,
// feature 0108 §5.2).
func (f Finding) Blocks() bool {
	return f.blocks
}

// findingIdentity is the part of a finding its v2 fingerprint is built from.
type findingIdentity struct {
	checkID, title, path, category, agentType string
}

// Engine is one engine's (or, for an audit, one agent's) outcome.
type Engine struct {
	Type   string
	Status string
	Errors []string
	// Summary is engines[].summary; HasSummary is false when the engine's
	// block has none. ExitOn is engines[].exit_on, "" for null (feature 0108
	// §5.2, §6).
	Summary    EngineSummary
	HasSummary bool
	ExitOn     string
}

// EngineSummary is one engine's engines[].summary (feature 0108 §6).
type EngineSummary struct {
	Findings       int
	BySeverity     map[string]int
	Blocking       int
	Scanned        int
	OutsideFileSet int
}

// Baseline is the top-level baseline block of a run with --baseline; Stale
// is nil unless the mode is full (feature 0108 §4.9, §6).
type Baseline struct {
	Path         string
	Matched, New int
	Stale        *int
}

// NotScanned is a file the engine could not read, with the reason. A file
// whose engine skipped only its long lines was partly scanned: Partial is
// set and LinesSkipped counts the lines left out (D35).
type NotScanned struct {
	Path         string `json:"path"`
	Reason       string `json:"reason"`
	Partial      bool   `json:"partial,omitempty"`
	LinesSkipped int    `json:"lines_skipped,omitempty"`
}

// partly reports whether n is a partly scanned file with a count to show.
// linesSkippedWord is the words after the count: singular for one line.
var linesSkippedWord = map[bool]string{true: " long line skipped", false: " long lines skipped"}

func (n NotScanned) partly() bool {
	return n.Partial && n.LinesSkipped > 0
}

// note is what a renderer shows beside n's path: the lines skipped for a
// partly scanned file, else the reason.
func (n NotScanned) note() string {
	if n.partly() {
		return strconv.Itoa(n.LinesSkipped) + linesSkippedWord[n.LinesSkipped == 1]
	}
	return n.Reason
}

// splitPartly splits ns into the partly scanned files and the rest, each in
// its order.
func splitPartly(ns []NotScanned) (partly, rest []NotScanned) {
	for _, n := range ns {
		if n.partly() {
			partly = append(partly, n)
		} else {
			rest = append(rest, n)
		}
	}
	return partly, rest
}

// Report is everything a renderer shows. Score is the readiness score
// (engines[].inventory.score, or scores.cbom for an audit); HasScore says
// whether one was given.
type Report struct {
	Tool, Verdict, Scope string
	Findings             []Finding
	Readiness            map[string]any
	Engines              []Engine
	NotScanned           []NotScanned
	Truncated            int
	FilesSelected        int
	Score                int
	HasScore             bool
	// CycloneDX is the CycloneDX document of a check run with --document
	// (documents.cbom.cyclonedx), decoded once with the rest; nil without one.
	CycloneDX json.RawMessage
	// Kind is "check" (FromCheckJSON) or "audit" (FromAuditJSON). Mode is
	// selection.mode (full, changed, base or files) and ToolVersion the bare
	// tool_version; both are "" for an audit. ExitOn is the top-level
	// exit_on, Baseline the baseline block (nil without one) and FilesSkipped
	// files_skipped. Notes are fixed lines the CLI prints on stderr; no
	// renderer prints them (feature 0108 §5.2).
	Kind, Mode, ToolVersion, ExitOn string
	Baseline                        *Baseline
	FilesSkipped                    int
	Notes                           []string
}

// checkWire is the part of vulture-check/1 the renderers read.
type checkWire struct {
	Schema        *string      `json:"schema"`
	ToolVersion   string       `json:"tool_version"`
	Verdict       string       `json:"verdict"`
	FilesSelected int          `json:"files_selected"`
	NotScanned    []NotScanned `json:"not_scanned"`
	Engines       []engineWire `json:"engines"`
	Findings      []Finding    `json:"findings"`
	Documents     struct {
		CBOM struct {
			CycloneDX json.RawMessage `json:"cyclonedx"`
		} `json:"cbom"`
	} `json:"documents"`
}

func (w checkWire) isCheck() bool {
	return w.Schema != nil && *w.Schema == CheckSchema
}

type engineWire struct {
	Type      string         `json:"type"`
	Status    string         `json:"status"`
	Errors    []any          `json:"errors"`
	Inventory map[string]any `json:"inventory"`
}

// ErrSchema is returned for a document that is not vulture-check/1.
var ErrSchema = errors.New("report: not a " + CheckSchema + " document")

// FromCheckJSON reads a vulture-check/1 document.
func FromCheckJSON(b []byte) (Report, error) {
	var w checkWire
	if err := decodeObject(b, &w); err != nil {
		return Report{}, err
	}
	if !w.isCheck() {
		return Report{}, ErrSchema
	}
	r := Report{
		Tool: toolName(w.ToolVersion), Verdict: w.Verdict, Findings: w.Findings,
		NotScanned: w.NotScanned, FilesSelected: w.FilesSelected,
		Engines: make([]Engine, 0, len(w.Engines)), CycloneDX: w.Documents.CBOM.CycloneDX,
	}
	for _, e := range w.Engines {
		r.Engines = append(r.Engines, Engine{Type: e.Type, Status: e.Status, Errors: errorTexts(e.Errors)})
		r.takeInventory(e.Inventory)
	}
	return r, nil
}

// auditWire is the part of the server's audit JSON the renderers read.
type auditWire struct {
	SourcePath   string         `json:"source_path"`
	Status       string         `json:"status"`
	Types        []string       `json:"types"`
	Scores       map[string]int `json:"scores"`
	PQCReadiness map[string]any `json:"pqc_readiness"`
	Findings     []Finding      `json:"findings"`
}

// FromAuditJSON reads the audit JSON of GET /api/audits/{id}.
func FromAuditJSON(b []byte) (Report, error) {
	var w auditWire
	if err := decodeObject(b, &w); err != nil {
		return Report{}, err
	}
	relativise(w.Findings, w.SourcePath)
	r := Report{Tool: "vulture", Verdict: w.Status, Findings: w.Findings, Readiness: w.PQCReadiness}
	r.Scope, _ = w.PQCReadiness["scope"].(string)
	for _, t := range w.Types {
		r.Engines = append(r.Engines, Engine{Type: t, Status: w.Status})
	}
	r.Score, r.HasScore = w.Scores["cbom"]
	return r, nil
}

// relativise makes server paths relative to the audit's source root, so a
// SARIF URI is repo-relative and its v2 fingerprint matches the stored one.
func relativise(fs []Finding, root string) {
	for i := range fs {
		fs[i].FilePath = pathutil.RelToRoot(strings.TrimSpace(fs[i].FilePath), root)
	}
}

// decodeObject decodes b, which must be one JSON object, into v.
func decodeObject(b []byte, v any) error {
	if !bytes.HasPrefix(bytes.TrimLeft(b, " \t\r\n"), []byte("{")) {
		return errors.New("report: input is not a JSON object")
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("report: decode: %w", err)
	}
	return nil
}

// takeInventory keeps the first engine inventory that carries a readiness.
func (r *Report) takeInventory(inv map[string]any) {
	pr, ok := inv["pqc_readiness"].(map[string]any)
	if !ok || r.Readiness != nil {
		return
	}
	r.Readiness = pr
	r.Scope, _ = pr["scope"].(string)
	if score, ok := inv["score"].(float64); ok {
		r.Score, r.HasScore = int(score), true
	}
}

func toolName(version string) string {
	if version == "" {
		return "vulture"
	}
	return "vulture " + version
}

func errorTexts(errs []any) []string {
	out := make([]string, 0, len(errs))
	for _, e := range errs {
		out = append(out, fmt.Sprint(e))
	}
	return out
}

// renderers maps a format to its renderer.
var renderers = map[string]func(io.Writer, Report) error{
	"text":  renderText,
	"sarif": renderSARIF,
	"html":  renderHTML,
	"md":    renderMD,
}

// Render writes r in format (text, sarif, html or md) to w, from a
// sanitized copy of r.
func Render(w io.Writer, format string, r Report) error {
	fn, ok := renderers[format]
	if !ok {
		return fmt.Errorf("report: unknown format %q (want text, sarif, html or md)", format)
	}
	return fn(w, sanitize(r))
}

// --- shared helpers ---------------------------------------------------------

// severityRank orders severities, most severe first; unknown is last.
var severityRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

func rank(severity string) int {
	if r, ok := severityRank[strings.ToLower(severity)]; ok {
		return r
	}
	return len(severityRank)
}

// sortedFindings returns a copy sorted by severity, then file, then line.
func sortedFindings(fs []Finding) []Finding {
	out := slices.Clone(fs)
	slices.SortStableFunc(out, compareFindings)
	return out
}

func compareFindings(a, b Finding) int {
	if d := rank(a.Severity) - rank(b.Severity); d != 0 {
		return d
	}
	if c := strings.Compare(a.FilePath, b.FilePath); c != 0 {
		return c
	}
	return a.LineStart - b.LineStart
}

// owners returns the owners a finding's references name, space-separated.
func owners(f Finding) string {
	var out []string
	for _, ref := range f.References {
		if o, ok := strings.CutPrefix(ref, ownerRefPrefix); ok {
			out = append(out, o)
		}
	}
	return strings.Join(out, " ")
}

// location is "file:line" (just the file without a line).
func location(f Finding) string {
	if f.LineStart > 0 {
		return f.FilePath + ":" + strconv.Itoa(f.LineStart)
	}
	return f.FilePath
}

// readinessLine is the one-line readiness summary shared by text, md and
// html, or "" when the report has no readiness.
func readinessLine(r Report) string {
	if r.Readiness == nil {
		return ""
	}
	return readinessLabel(r) + ": " + readinessValue(r)
}

func readinessLabel(r Report) string {
	if r.Scope == "changed-files" {
		return "PQC readiness of the " + strconv.Itoa(r.FilesSelected) + " changed files"
	}
	return "PQC readiness"
}

func readinessValue(r Report) string {
	status := fmt.Sprint(r.Readiness["status"])
	if total, ok := r.Readiness["in_scope_total"].(float64); ok && total == 0 && status == "complete" {
		return NoInScopeSentence + " (status " + status + ")"
	}
	return scoreText(r) + " (status " + status + ")"
}

func scoreText(r Report) string {
	if !r.HasScore {
		return "score not given"
	}
	return strconv.Itoa(r.Score) + "/100"
}

// cutNote is the visible note on a rendered copy that left out cut of what
// (findings, partly scanned files) to fit limit.
func cutNote(cut int, what, limit string) string {
	return strconv.Itoa(cut) + " " + what + " were left out to fit " + limit +
		"; the full list is in the json output (--output json)."
}
