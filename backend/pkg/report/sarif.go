package report

import (
	"encoding/json"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	sarifVersion = "2.1.0"
	sarifSchema  = "https://json.schemastore.org/sarif-2.1.0.json"
	// SARIFMaxResults is GitHub code scanning's per-run result limit.
	SARIFMaxResults = 25000
	srcRoot         = "%SRCROOT%"
	// informationURI is the driver's informationUri: the project's home.
	informationURI = "https://github.com/bobinson/vulture"
)

// semverRE matches a SemVer 2.0.0 version (semver.org).
var semverRE = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)` +
	`(?:-(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*)?` +
	`(?:\+[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*)?$`)

// cweRE matches a CWE category and captures its number.
var cweRE = regexp.MustCompile(`^CWE-([1-9][0-9]*)$`)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool              sarifTool         `json:"tool"`
	AutomationDetails *sarifAutomation  `json:"automationDetails,omitempty"`
	Invocations       []sarifInvocation `json:"invocations"`
	Results           []sarifResult     `json:"results"`
	Properties        map[string]any    `json:"properties,omitempty"`
}

type sarifAutomation struct {
	ID string `json:"id"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name            string      `json:"name"`
	SemanticVersion string      `json:"semanticVersion,omitempty"`
	InformationURI  string      `json:"informationUri,omitempty"`
	Rules           []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name,omitempty"`
	ShortDescription sarifText      `json:"shortDescription"`
	FullDescription  *sarifText     `json:"fullDescription,omitempty"`
	Help             sarifHelp      `json:"help"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type sarifHelp struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

type sarifInvocation struct {
	ExecutionSuccessful        bool                `json:"executionSuccessful"`
	ToolExecutionNotifications []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Level   string    `json:"level"`
	Message sarifText `json:"message"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	BaselineState       string            `json:"baselineState,omitempty"`
	Properties          *sarifFoldProps   `json:"properties,omitempty"`
}

// sarifFoldProps name the engines of a folded row and each folded row's
// identity, the shown row's first (feature 0108 §5.6), so code scanning
// shows every engine on one alert.
type sarifFoldProps struct {
	Engines []string      `json:"vultureEngines"`
	Folded  []sarifFolded `json:"vultureFoldedResults"`
}

type sarifFolded struct {
	RuleID string `json:"ruleId"`
	Level  string `json:"level"`
	V2     string `json:"vultureFingerprint/v2"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
	EndLine   int `json:"endLine,omitempty"`
}

// renderSARIF writes a SARIF 2.1.0 log: one rule per check_id, no code
// text, the most severe findings first (prepared order), cut to GitHub's
// result limit. A check report also gets the fields of feature 0108 §5.4
// (driver version, rule help and properties, automationDetails, endLine,
// baselineState); an audit report's log is unchanged.
func renderSARIF(w io.Writer, r Report) error {
	kept, cut := r.Findings, r.Truncated
	if len(kept) > SARIFMaxResults {
		cut += len(kept) - SARIFMaxResults
		kept = kept[:SARIFMaxResults]
	}
	run := sarifRun{
		Tool:              sarifTool{Driver: driver(r, kept)},
		AutomationDetails: automation(r),
		Invocations:       []sarifInvocation{invocation(r, cut)},
		Results:           sarifResults(r, kept),
		Properties:        runProperties(r),
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(sarifLog{Schema: sarifSchema, Version: sarifVersion, Runs: []sarifRun{run}})
}

func driver(r Report, kept []Finding) sarifDriver {
	d := sarifDriver{Name: "vulture", Rules: sarifRules(kept, r.isCheck())}
	if !r.isCheck() {
		return d
	}
	d.InformationURI = informationURI
	if semverRE.MatchString(r.ToolVersion) {
		d.SemanticVersion = r.ToolVersion
	}
	return d
}

// automation is the run's automationDetails: `vulture-check/<mode>/`, no
// type list, so GitHub keeps one alert set per selection mode and a later
// run with more types replaces it (feature 0108 §5.4).
func automation(r Report) *sarifAutomation {
	if !r.isCheck() {
		return nil
	}
	return &sarifAutomation{ID: "vulture-check/" + r.Mode + "/"}
}

func runProperties(r Report) map[string]any {
	props := map[string]any{"verdict": r.Verdict, "scope": r.Scope}
	if r.HasScore {
		props["pqc_readiness_score"] = r.Score
	}
	return props
}

func sarifResults(r Report, kept []Finding) []sarifResult {
	out := make([]sarifResult, 0, len(kept))
	for _, f := range kept {
		res := sarifFinding(f)
		if r.isCheck() {
			checkResult(&res, r, f)
		}
		out = append(out, res)
	}
	return out
}

// checkResult adds a check result's endLine and, with a baseline block,
// its baselineState.
func checkResult(res *sarifResult, r Report, f Finding) {
	if reg := res.Locations[0].PhysicalLocation.Region; reg != nil {
		reg.EndLine = f.endLine()
	}
	res.BaselineState = baselineState(r, f)
	res.Properties = foldProps(f)
}

// foldProps are the properties of a folded row; nil for any other row.
func foldProps(f Finding) *sarifFoldProps {
	if len(f.Engines) == 0 {
		return nil
	}
	p := &sarifFoldProps{Engines: make([]string, len(f.Engines)), Folded: make([]sarifFolded, len(f.Engines))}
	for i, h := range f.Engines {
		p.Engines[i] = h.Engine
		p.Folded[i] = sarifFolded{RuleID: h.CheckID, Level: levelOf(h.Severity), V2: h.FingerprintV2}
	}
	return p
}

func baselineState(r Report, f Finding) string {
	if r.Baseline == nil {
		return ""
	}
	if r.matched(f) {
		return "unchanged"
	}
	return "new"
}

func invocation(r Report, cut int) sarifInvocation {
	inv := sarifInvocation{ExecutionSuccessful: r.Verdict != "error"}
	if cut > 0 {
		note := sarifNotification{Level: "warning", Message: sarifText{cutNote(cut, "findings", "GitHub's "+strconv.Itoa(SARIFMaxResults)+"-result limit")}}
		inv.ToolExecutionNotifications = []sarifNotification{note}
	}
	return inv
}

// sarifRules lists one rule per rule id, in first-seen order: the rule
// takes its fields from its first finding, its most severe.
func sarifRules(fs []Finding, check bool) []sarifRule {
	seen := make(map[string]bool, len(fs))
	rules := make([]sarifRule, 0)
	for _, f := range fs {
		id := ruleID(f)
		if seen[id] {
			continue
		}
		seen[id] = true
		rules = append(rules, sarifRuleOf(id, f, check))
	}
	return rules
}

func sarifRuleOf(id string, f Finding, check bool) sarifRule {
	rule := sarifRule{ID: id, ShortDescription: sarifText{f.Title}, Help: sarifHelp{Text: f.Recommendation}}
	if !check {
		return rule
	}
	rule.Name = id
	rule.Help.Markdown = helpMarkdown(f)
	rule.Properties = ruleProperties(f)
	if f.Description != "" {
		rule.FullDescription = &sarifText{f.Description}
	}
	return rule
}

// helpMarkdown is the recommendation, how to suppress a finding, and the
// CWE link when the category is CWE-n.
func helpMarkdown(f Finding) string {
	md := f.Recommendation + "\n\nSuppress with `# nosec` on the line."
	if m := cweRE.FindStringSubmatch(f.Category); m != nil {
		md += "\n\n[" + f.Category + "](https://cwe.mitre.org/data/definitions/" + m[1] + ".html)"
	}
	return md
}

// ruleProperties are the rule's tags (its category and engine, when known), its
// precision and its security-severity (none for info or an unknown
// severity).
func ruleProperties(f Finding) map[string]any {
	tags := slices.DeleteFunc([]string{"security", f.Category, f.Engine()}, func(t string) bool { return t == "" })
	props := map[string]any{"tags": tags, "precision": "medium"}
	if s := severityOf(f.Severity).securitySeverity; s != "" {
		props["security-severity"] = s
	}
	return props
}

// ruleID is the finding's check_id, or agent.category for a finding that
// has none (an older server).
func ruleID(f Finding) string {
	if id := strings.TrimSpace(f.CheckID); id != "" {
		return id
	}
	return f.AgentType + "." + f.Category
}

func sarifFinding(f Finding) sarifResult {
	v2 := f.fingerprintV2()
	return sarifResult{
		RuleID:    ruleID(f),
		Level:     levelOf(f.Severity),
		Message:   sarifText{message(f)},
		Locations: []sarifLocation{{PhysicalLocation: physical(f)}},
		// v2 has no line, so GitHub would merge two lines of one file;
		// v2line keeps them apart.
		PartialFingerprints: map[string]string{
			"vultureFingerprint/v2":     v2,
			"vultureFingerprint/v2line": v2 + ":" + strconv.Itoa(f.LineStart),
		},
	}
}

func levelOf(severity string) string {
	return severityOf(severity).level
}

func message(f Finding) string {
	if f.Description == "" {
		return f.Title
	}
	return f.Title + ": " + f.Description
}

func physical(f Finding) sarifPhysical {
	p := sarifPhysical{ArtifactLocation: sarifArtifact{URI: artifactURI(f.raw.path), URIBaseID: srcRoot}}
	if f.LineStart > 0 {
		p.Region = &sarifRegion{StartLine: f.LineStart}
	}
	return p
}

// artifactURI is the repo-relative, percent-escaped path.
func artifactURI(path string) string {
	rel := strings.TrimLeft(strings.TrimSpace(path), "/")
	return (&url.URL{Path: rel}).EscapedPath()
}
