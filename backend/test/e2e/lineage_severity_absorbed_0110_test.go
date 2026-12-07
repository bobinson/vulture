//go:build e2e

package e2e

// Feature 0110 D37 through the real pipeline: the agent reports a rule-based
// key finding and an LLM one on the same line; the dedup keeps the more severe
// LLM row (critical) on every scan. The rule finding rises from medium to high
// on scan 2. The row must follow the rule finding (medium, then high with one
// event) and never take the model's critical.

import (
	"testing"

	"github.com/vulture/backend/internal/model"
)

func lsevWantCriticalSurvivor(t *testing.T, a cbomAuditView) {
	t.Helper()
	var keys []model.Finding
	for _, f := range a.Findings {
		if f.FilePath == cidKeyFile {
			keys = append(keys, f)
		}
	}
	if len(keys) != 1 || model.TierOf(keys[0].Provenance) != model.TierLLM || keys[0].Severity != model.SeverityCritical {
		t.Fatalf("audit %s: want one merged LLM critical key finding, got %+v", a.ID, keys)
	}
}

func TestLineageSeverity0110_AbsorbedRuleRiseReachesTheRow(t *testing.T) {
	merged := func(rule string) []cbomStep {
		return lsevScript(t, lsevKey(t, rule, 9), lsevWire(t, "critical", "llm", 9))
	}
	h := newCidHarness(t, merged("medium"), merged("high"), merged("high"))
	a1 := h.scan(t)
	lsevWantCriticalSurvivor(t, a1)
	row := lsevWaitRow(t, h, "medium")

	a2 := h.scan(t)
	lsevWantCriticalSurvivor(t, a2)
	lsevWaitReported(t, h, row.ID, a2.ID)
	d := lsevDetail(t, h.env.addr, row.ID)
	d.wantRow(t, "high", string(model.LineageStatusOpen))
	d.wantOneChange(t, a2.ID, "medium->high")

	a3 := h.scan(t)
	lsevWaitReported(t, h, row.ID, a3.ID)
	lsevDetail(t, h.env.addr, row.ID).wantOneChange(t, a2.ID, "medium->high")
}
