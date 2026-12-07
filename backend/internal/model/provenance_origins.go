package model

import "strings"

// OriginTiers records which tier families a merge survivor's
// validation.provenance_origins names (feature 0074 P4). The provenance=both
// filter reads it (a row corroborated by both tiers), and so does the lineage
// severity rule (feature 0110 D37: a rule-based finding merged into an LLM
// survivor still means a rule-based check reported the row).
type OriginTiers struct{ LLM, Deterministic bool }

// groupingProvenances name a row that GROUPED others (the rollup parent), not
// a tier that detected anything (0074 C11). As an origin such a value is
// neither family, so a rollup spans both tiers only when its leaves do. The
// UI (lib/provenance.ts) and the MCP tool keep the same one-entry set, pinned
// by handler/testdata/provenance_filter_cases_0074.json.
var groupingProvenances = map[string]bool{"catalog_rollup": true}

// TiersOfOrigins reads the origins as written in memory by the dedup
// ([]string) or as decoded from storage ([]interface{}). Any other shape
// (absent, null, a string, an object) and any non-string entry contribute no
// tier, never an error.
func TiersOfOrigins(origins interface{}) OriginTiers {
	var t OriginTiers
	switch o := origins.(type) {
	case []string:
		t.addAll(o)
	case []interface{}:
		t.addEntries(o)
	}
	return t
}

func (t *OriginTiers) addAll(origins []string) {
	for _, s := range origins {
		t.add(s)
	}
}

// addEntries adds the string entries of a decoded JSON array; any other entry
// is read as blank, no tier.
func (t *OriginTiers) addEntries(entries []interface{}) {
	for _, e := range entries {
		s, _ := e.(string)
		t.add(s)
	}
}

// add marks the family of one origin by TierOf; a blank origin or a grouping
// provenance is no tier.
func (t *OriginTiers) add(origin string) {
	norm := strings.ToLower(strings.TrimSpace(origin))
	if norm == "" || groupingProvenances[norm] {
		return
	}
	if TierOf(norm) == TierLLM {
		t.LLM = true
		return
	}
	t.Deterministic = true
}
