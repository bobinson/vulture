package report

import (
	"encoding/json"
	"io"
	"net/url"
	"strconv"
	"strings"

	"github.com/vulture/backend/pkg/findingid"
)

const (
	sarifVersion = "2.1.0"
	sarifSchema  = "https://json.schemastore.org/sarif-2.1.0.json"
	// SARIFMaxResults is GitHub code scanning's per-run result limit.
	SARIFMaxResults = 25000
	srcRoot         = "%SRCROOT%"
)

// sarifLevel maps a severity to a SARIF level.
var sarifLevel = map[string]string{
	"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note",
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations"`
	Results     []sarifResult     `json:"results"`
	Properties  map[string]any    `json:"properties,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name  string      `json:"name"`
	Rules []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID               string    `json:"id"`
	ShortDescription sarifText `json:"shortDescription"`
	Help             sarifText `json:"help"`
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
}

// renderSARIF writes a SARIF 2.1.0 log: one rule per check_id, no code
// text, the most severe findings first, cut to GitHub's result limit.
func renderSARIF(w io.Writer, r Report) error {
	kept := sortedFindings(r.Findings)
	cut := r.Truncated
	if len(kept) > SARIFMaxResults {
		cut += len(kept) - SARIFMaxResults
		kept = kept[:SARIFMaxResults]
	}
	run := sarifRun{
		Tool:        sarifTool{Driver: sarifDriver{Name: "vulture", Rules: sarifRules(kept)}},
		Invocations: []sarifInvocation{invocation(r, cut)},
		Results:     make([]sarifResult, 0, len(kept)),
		Properties:  map[string]any{"verdict": r.Verdict, "scope": r.Scope},
	}
	if r.HasScore {
		run.Properties["pqc_readiness_score"] = r.Score
	}
	for _, f := range kept {
		run.Results = append(run.Results, sarifFinding(f))
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(sarifLog{Schema: sarifSchema, Version: sarifVersion, Runs: []sarifRun{run}})
}

func invocation(r Report, cut int) sarifInvocation {
	inv := sarifInvocation{ExecutionSuccessful: r.Verdict != "error"}
	if cut > 0 {
		note := sarifNotification{Level: "warning", Message: sarifText{cutNote(cut, "findings", "GitHub's "+strconv.Itoa(SARIFMaxResults)+"-result limit")}}
		inv.ToolExecutionNotifications = []sarifNotification{note}
	}
	return inv
}

// sarifRules lists one rule per rule id, in first-seen order.
func sarifRules(fs []Finding) []sarifRule {
	seen := make(map[string]bool, len(fs))
	rules := make([]sarifRule, 0)
	for _, f := range fs {
		id := ruleID(f)
		if seen[id] {
			continue
		}
		seen[id] = true
		rules = append(rules, sarifRule{ID: id, ShortDescription: sarifText{f.Title}, Help: sarifText{f.Recommendation}})
	}
	return rules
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
	id := f.raw
	v2 := findingid.V2(id.checkID, id.title, id.path, "", id.category, id.agentType, false)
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
	if l, ok := sarifLevel[strings.ToLower(severity)]; ok {
		return l
	}
	return "note"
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
