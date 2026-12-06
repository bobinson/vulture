package service

import (
	"testing"

	"github.com/vulture/backend/internal/model"
)

// Feature 0110 D37, the merge case: an LLM finding that absorbed a rule-based
// finding in the backend dedup (validation.provenance_origins names a
// deterministic tier) means a rule-based check reported the row this scan. Its
// own severity is the LLM's, so it does not set the row; it only stops the LLM
// ratchet, as a rule-based finding with no usable severity does.

func sevMerged(severity string, line int, origins interface{}) model.Finding {
	f := sevLLM(severity, line, sevProvLLM)
	f.Validation = map[string]interface{}{"provenance_origins": origins}
	return f
}

// Rule-only and merged scans alternate: the row holds the rule-based severity
// and logs nothing (both shapes of the origins list: in memory and decoded).
func TestLineageSeverity0110_MergedRuleFindingHoldsTheRow(t *testing.T) {
	for name, origins := range map[string]interface{}{
		"in memory": []string{"skill", sevProvLLM},
		"decoded":   []interface{}{"skill", sevProvLLM},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSevStore()
			svc := NewLineageService(s)
			s.scan(t, svc, "audit-1", sevFinding("medium", 9))
			id := s.onlyRow(t).ID
			for _, a := range []string{"audit-2", "audit-4"} {
				s.scan(t, svc, a, sevMerged("high", 9, origins))
				s.wantSeverity(t, id, "medium")
				s.scan(t, svc, a+"b", sevFinding("medium", 9))
				s.wantSeverity(t, id, "medium")
			}
			s.wantNoChange(t, id)
		})
	}
}

// A merged survivor whose origins are all LLM-tier is still an LLM-only row:
// it ratchets as before.
func TestLineageSeverity0110_LLMOnlyMergeStillRatchets(t *testing.T) {
	s := newSevStore()
	svc := NewLineageService(s)
	s.scan(t, svc, "audit-1", sevLLM("medium", 9, sevProvLLM))
	id := s.onlyRow(t).ID
	s.scan(t, svc, "audit-2", sevMerged("high", 9, []string{sevProvLLM, "llm_l5_verified"}))
	s.wantSeverity(t, id, "high")
	s.wantOneChange(t, id, "audit-2", "medium->high")
}

// A created row whose only finding is a merged survivor takes the survivor's
// severity: there is no other severity to give it.
func TestLineageSeverity0110_CreatedFromMergedSurvivor(t *testing.T) {
	s := newSevStore()
	svc := NewLineageService(s)
	s.scan(t, svc, "audit-1", sevMerged("high", 9, []string{"skill", sevProvLLM}))
	s.wantSeverity(t, s.onlyRow(t).ID, "high")
}
