package handler

import "github.com/vulture/backend/internal/model"

// absorbedRuleSeverity is the worst severity of the deterministic rows of the
// survivor's own agent among a merged key's members, "" when there are none,
// and nil when the survivor is not LLM-tier (feature 0110 D37). The dedup
// keeps the MORE severe of a rule-based and an LLM row, so without this the
// lineage row would see only the model's severity on a merged scan. Another
// agent's rule row is left out: it belongs to that agent's lineage rows.
func absorbedRuleSeverity(f model.Finding, members []int, findings []model.Finding) *model.Severity {
	if !isLLMProvenance(f) {
		return nil
	}
	var worst model.Severity
	for _, m := range members {
		worst = worseOwnRule(worst, findings[m], f.AgentType)
	}
	return &worst
}

// worseOwnRule is worst, or m's severity when m is a rule row of agent and
// more severe.
func worseOwnRule(worst model.Severity, m model.Finding, agent string) model.Severity {
	if m.AgentType != agent || isLLMProvenance(m) || severityRank(m.Severity) <= severityRank(worst) {
		return worst
	}
	return m.Severity
}
