package service

import (
	"testing"

	"github.com/vulture/backend/internal/model"
)

// Feature 0110 D37: an LLM survivor carrying AbsorbedRuleSeverity (set by the
// dedup) counts as a rule-based finding with that severity. Set and empty means
// the merge absorbed no rule row of this agent: a plain LLM finding.

func sevAbsorbed(llm string, rule model.Severity, origins []string) model.Finding {
	f := sevLLM(llm, 9, sevProvLLM)
	f.AbsorbedRuleSeverity = &rule
	f.Validation = map[string]interface{}{"provenance_origins": origins}
	return f
}

// The LLM answer wins the dedup on every scan; the row follows the rule-based
// severity it absorbed, a real rise included, and never the model.
func TestLineageSeverity0110_AbsorbedRuleRiseIsFollowed(t *testing.T) {
	s := newSevStore()
	svc := NewLineageService(s)
	both := []string{"skill", sevProvLLM}
	s.scan(t, svc, "audit-1", sevAbsorbed("critical", model.SeverityMedium, both))
	id := s.onlyRow(t).ID
	s.wantSeverity(t, id, "medium")
	s.scan(t, svc, "audit-2", sevAbsorbed("critical", model.SeverityMedium, both))
	s.wantNoChange(t, id)
	s.scan(t, svc, "audit-3", sevAbsorbed("critical", model.SeverityHigh, both))
	s.wantSeverity(t, id, "high")
	s.wantOneChange(t, id, "audit-3", "medium->high")
	s.scan(t, svc, "audit-4", sevAbsorbed("low", model.SeverityHigh, both))
	s.wantOneChange(t, id, "audit-3", "medium->high")
}

// Another agent's rule row was merged in (origins name a rule tier) but none of
// this agent's: the row is LLM-only and ratchets, it is not held.
func TestLineageSeverity0110_OtherAgentsRuleDoesNotHold(t *testing.T) {
	s := newSevStore()
	svc := NewLineageService(s)
	s.scan(t, svc, "audit-1", sevLLM("medium", 9, sevProvLLM))
	id := s.onlyRow(t).ID
	s.scan(t, svc, "audit-2", sevAbsorbed("high", "", []string{"skill", sevProvLLM}))
	s.wantSeverity(t, id, "high")
	s.wantOneChange(t, id, "audit-2", "medium->high")
	s.scan(t, svc, "audit-3", sevAbsorbed("medium", "", []string{"skill", sevProvLLM}))
	s.wantSeverity(t, id, "high")
	s.wantOneChange(t, id, "audit-2", "medium->high")
}
