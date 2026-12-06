//go:build e2e

package e2e

// Feature 0110 D37, the merge case. A rule-based finding and an LLM finding on
// the same line are merged by the backend dedup before lineage sees them, and
// the dedup keeps the MORE SEVERE row: here the LLM one. Its provenance is
// LLM-tier, but validation.provenance_origins records that a rule-based
// finding was merged into it. Read by provenance alone, the row would see an
// LLM-only scan and ratchet up, then follow the rule finding back down on the
// next scan without the LLM row: one event each way, scan after scan, which is
// the swing the tier rule exists to prevent. A finding whose origins name a
// deterministic tier therefore means "a rule-based check reported this row",
// and its LLM severity does not move the row.
//
// Scans alternate rule-only (medium) and rule + LLM (medium + high, merged
// into one high LLM survivor). The row must stay medium with no event, on an
// accepted_risk row, checked after every scan.

import (
	"testing"

	"github.com/vulture/backend/internal/model"
)

// lsevMergedSurvivor: the audit's only key finding is the merged LLM row, high,
// whose origins name both tiers. A precondition: without the merge the test
// would exercise a plain deterministic scan instead.
func lsevMergedSurvivor(t *testing.T, a cbomAuditView) {
	t.Helper()
	var keys []model.Finding
	for _, f := range a.Findings {
		if f.FilePath == cidKeyFile {
			keys = append(keys, f)
		}
	}
	if len(keys) != 1 {
		t.Fatalf("audit %s: want the two key findings merged into one, got %d", a.ID, len(keys))
	}
	f := keys[0]
	tiers := model.TiersOfOrigins(f.Validation["provenance_origins"])
	if model.TierOf(f.Provenance) != model.TierLLM || f.Severity != model.SeverityHigh || !tiers.LLM || !tiers.Deterministic {
		t.Fatalf("audit %s: survivor provenance=%q severity=%q origins=%v, want an LLM high row merged from both tiers",
			a.ID, f.Provenance, f.Severity, f.Validation["provenance_origins"])
	}
}

// lsevWantHeld: the one key row is still row id, medium, accepted, and has no
// severity_changed event. No wait on the row's own reported event: an
// accepted_risk row gets none (the scan pass skips user-decided rows);
// cidHarness.scan already waited for the noise row's, written after the
// severity step.
func lsevWantHeld(t *testing.T, h *cidHarness, id string, a cbomAuditView) {
	t.Helper()
	if now := h.onlyRow(t, cidKeyFile); now.ID != id {
		t.Fatalf("audit %s moved the finding off row %s: now %+v", a.ID, id, now)
	}
	d := lsevDetail(t, h.env.addr, id)
	d.wantRow(t, "medium", string(model.LineageStatusAcceptedRisk))
	if got := d.changes(); len(got) != 0 {
		t.Fatalf("audit %s: a merged rule-based finding must hold the row, got %s events %+v", a.ID, lsevChanged, got)
	}
}

func TestLineageSeverity0110_MergedRuleFindingHoldsTheRow(t *testing.T) {
	rule := func() []cbomStep { return lsevScript(t, lsevKey(t, "medium", 9)) }
	merged := func() []cbomStep {
		return lsevScript(t, lsevKey(t, "medium", 9), lsevWire(t, "high", "llm", 9))
	}
	h := newCidHarness(t, rule(), merged(), rule(), merged())
	h.scan(t)
	row := lsevWaitRow(t, h, "medium")
	h.triage(t, row.ID, model.LineageStatusAcceptedRisk)

	a2 := h.scan(t)
	lsevMergedSurvivor(t, a2)
	lsevWantHeld(t, h, row.ID, a2)
	lsevWantHeld(t, h, row.ID, h.scan(t))
	a4 := h.scan(t)
	lsevMergedSurvivor(t, a4)
	lsevWantHeld(t, h, row.ID, a4)
}
