package handler

import (
	"testing"

	"github.com/vulture/backend/internal/model"
)

// Feature 0110 D37: the dedup records, in memory, the worst severity of the
// rule-based rows OF THE SURVIVOR'S OWN AGENT merged into an LLM survivor, so
// the lineage row follows the rule-based check (and its real rises) instead of
// the model. A rule finding of another agent lives on that agent's rows and
// never decides this one.

func absorbedFinding(agent, provenance string, sev model.Severity) model.Finding {
	return model.Finding{AgentType: agent, Provenance: provenance, Severity: sev,
		Category: "CWE-326", FilePath: "k.go", LineStart: 9, Title: "RSA-2048 key"}
}

func absorbedOf(t *testing.T, findings ...model.Finding) *model.Severity {
	t.Helper()
	members := make([]int, len(findings))
	for i := range findings {
		members[i] = i
	}
	return mergeSurvivor(findings[0], members, findings).AbsorbedRuleSeverity
}

func TestAbsorbedRuleSeverity0110_SameAgentWorst(t *testing.T) {
	got := absorbedOf(t,
		absorbedFinding("cbom", "llm", model.SeverityCritical),
		absorbedFinding("cbom", "skill", model.SeverityLow),
		absorbedFinding("cbom", "skill", model.SeverityMedium),
		absorbedFinding("cwe", "skill", model.SeverityHigh),
		absorbedFinding("cbom", "llm_l5_verified", model.SeverityHigh))
	if got == nil || *got != model.SeverityMedium {
		t.Fatalf("AbsorbedRuleSeverity = %v, want medium (worst of cbom's own rule rows)", got)
	}
}

func TestAbsorbedRuleSeverity0110_OtherAgentOnlyIsNone(t *testing.T) {
	got := absorbedOf(t,
		absorbedFinding("cbom", "llm", model.SeverityCritical),
		absorbedFinding("cwe", "skill", model.SeverityHigh))
	if got == nil || *got != "" {
		t.Fatalf("AbsorbedRuleSeverity = %v, want set and empty (no rule row of cbom merged)", got)
	}
}

func TestAbsorbedRuleSeverity0110_NotSetOnARuleSurvivorOrAlone(t *testing.T) {
	if got := absorbedOf(t,
		absorbedFinding("cbom", "skill", model.SeverityHigh),
		absorbedFinding("cbom", "llm", model.SeverityMedium)); got != nil {
		t.Errorf("rule-based survivor: AbsorbedRuleSeverity = %v, want nil", *got)
	}
	if got := absorbedOf(t, absorbedFinding("cbom", "llm", model.SeverityHigh)); got != nil {
		t.Errorf("lone LLM row: AbsorbedRuleSeverity = %v, want nil", *got)
	}
}
