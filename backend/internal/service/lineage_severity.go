package service

import (
	"fmt"
	"log"
	"strings"

	"github.com/vulture/backend/internal/model"
)

// Feature 0110 D37: a lineage row's severity follows the latest scan.
//
// Several findings can resolve to one row (neither fingerprint hashes a line),
// so the severity is decided per ROW once the upsert loop has seen every
// finding, never per finding: a per-finding write would move a shared row
// back and forth within one scan and on every scan after it.
//
// Which findings count is decided by the tier of each FINDING
// (model.TierOf(f.Provenance)):
//
//   - any deterministic finding on the row (an LLM survivor the dedup merged
//     one of the agent's rule-based findings into counts, at that finding's
//     severity: see absorbedRule): the row takes the worst deterministic
//     severity, up or down. A rule-based check only changes its
//     answer when the code changes, so it is trusted both ways.
//   - only LLM-tier findings: the severity RATCHETS, raised to their worst when
//     that is higher, never lowered. A model can answer medium on one run and
//     high on the next for the same code; following it both ways would log a
//     change on many scans and make the shown severity swing. Lowering an LLM
//     row is a human call.
//
// A row the scan creates takes its severity by the same rule, silently. A row
// that existed before the scan gets one severity_changed event when its
// severity changes. Status is never touched, and an empty or unknown severity
// never overwrites.

// rowSeverity is what one scan saw of one lineage row.
type rowSeverity struct {
	// stored is the row's severity before this scan's decision, normalised.
	stored string
	// created: the row was written by this scan's create branch.
	created bool
	// hasDet: a deterministic finding resolved to the row. Kept apart from
	// det because a deterministic finding with no severity still means the
	// LLM findings on the row do not decide it.
	hasDet bool
	// det and llm are the worst known severity per tier, "" for none.
	det, llm string
}

// severityTally holds one rowSeverity per row id the scan touched.
type severityTally map[string]*rowSeverity

// note records a finding against the row it resolved to. The first sighting of
// a row fixes its stored severity and whether the scan created it.
func (t severityTally) note(id, stored string, created bool, f *model.Finding) {
	r := t[id]
	if r == nil {
		r = &rowSeverity{stored: normSeverity(stored), created: created}
		t[id] = r
	}
	r.add(f)
}

func (r *rowSeverity) add(f *model.Finding) {
	if model.TierOf(f.Provenance) != model.TierLLM {
		r.addRule(string(f.Severity))
		return
	}
	if rule, absorbed := absorbedRule(f); absorbed {
		r.addRule(rule)
		return
	}
	r.llm = worseSeverity(r.llm, normSeverity(string(f.Severity)))
}

func (r *rowSeverity) addRule(severity string) {
	r.hasDet = true
	r.det = worseSeverity(r.det, normSeverity(severity))
}

// absorbedRule reports whether the backend dedup merged a rule-based finding
// into this LLM survivor, and that finding's severity. The dedup keeps the
// MORE severe row, so the survivor carries the model's severity and
// provenance; read as an LLM finding, the row would ratchet up on a merged
// scan and follow the rule finding back down on the next.
//
//   - AbsorbedRuleSeverity set (the live dedup): the worst severity of the
//     agent's own rule rows it merged, "" for none (then a plain LLM finding:
//     another agent's rule row never decides this row).
//   - not set: only the stored origins can say a rule tier was merged; the row
//     is then held (a rule-based check reported it, at a severity not known).
func absorbedRule(f *model.Finding) (string, bool) {
	if f.AbsorbedRuleSeverity != nil {
		return string(*f.AbsorbedRuleSeverity), *f.AbsorbedRuleSeverity != ""
	}
	return "", model.TiersOfOrigins(f.Validation["provenance_origins"]).Deterministic
}

// target is the severity the row should hold after this scan, "" for no
// decision.
func (r *rowSeverity) target() string {
	if r.hasDet {
		return r.det
	}
	if r.created {
		return r.llm
	}
	return worseSeverity(r.stored, r.llm)
}

// change returns the severity to write, or "" when the row keeps its own.
func (r *rowSeverity) change() string {
	next := r.target()
	if next == r.stored {
		return ""
	}
	return next
}

// logged: the change is recorded as an event. A created row is set silently,
// and a row with no stored severity is being filled in, not changed (its
// "<old>-><new>" token would have no old side).
func (r *rowSeverity) logged() bool {
	return !r.created && r.stored != ""
}

// worseSeverity returns the worse of two normalised severities. An unknown or
// empty b never wins, so it can never overwrite.
func worseSeverity(a, b string) string {
	if model.SeverityRank(model.Severity(b)) > model.SeverityRank(model.Severity(a)) {
		return b
	}
	return a
}

func normSeverity(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

// applySeverities writes each touched row's severity once, with its event.
func (s *lineageService) applySeverities(t severityTally, audit *model.Audit, source *model.Source) {
	for id, r := range t {
		if err := s.applySeverity(id, r, audit, source); err != nil {
			log.Printf("[lineage] severity error id=%s: %v", id, err)
		}
	}
}

func (s *lineageService) applySeverity(id string, r *rowSeverity, audit *model.Audit, source *model.Source) error {
	next := r.change()
	if next == "" {
		return nil
	}
	if err := s.repo.UpdateSeverity(id, next); err != nil {
		return fmt.Errorf("update severity: %w", err)
	}
	if !r.logged() {
		return nil
	}
	return s.repo.AddEvent(&model.LineageEvent{
		LineageID: id,
		EventType: model.LineageEventSeverityChanged,
		AuditID:   audit.ID,
		Notes:     r.stored + "->" + next,
		GitCommit: source.GitCommitShort,
		GitBranch: source.GitBranch,
	})
}
