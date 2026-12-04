package model

import "testing"

// Feature 0110 D37: the tiers a merge survivor's validation.provenance_origins
// names, read the same way by the provenance=both filter and the lineage
// severity rule.
func TestTiersOfOrigins0110(t *testing.T) {
	cases := []struct {
		name     string
		origins  interface{}
		llm, det bool
	}{
		{"absent", nil, false, false},
		{"in memory, both", []string{"skill", "llm"}, true, true},
		{"decoded, both", []interface{}{"LLM_l5_verified", " skill "}, true, true},
		{"llm only", []string{"llm", "llm_l5_verified"}, true, false},
		{"deterministic only", []interface{}{"skill"}, false, true},
		{"grouping and blank are no tier", []string{"catalog_rollup", " ", ""}, false, false},
		{"non-string entries ignored", []interface{}{1, nil, map[string]interface{}{}, "llm"}, true, false},
		{"a string is not a list", "skill", false, false},
	}
	for _, c := range cases {
		got := TiersOfOrigins(c.origins)
		if got.LLM != c.llm || got.Deterministic != c.det {
			t.Errorf("%s: TiersOfOrigins(%v) = %+v, want llm=%v det=%v", c.name, c.origins, got, c.llm, c.det)
		}
	}
}
