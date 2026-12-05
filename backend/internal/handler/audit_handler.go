package handler

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/vulture/backend/internal/config"
	"github.com/vulture/backend/internal/model"
	"github.com/vulture/backend/internal/repository"
	"github.com/vulture/backend/internal/service"
	"github.com/vulture/backend/pkg/agentregistry"
	"github.com/vulture/backend/pkg/pluginregistry"
)

// AuditDispatcher starts a created audit's run in the background. Satisfied by
// *StreamHandler; declared as an interface here so audit_handler does not depend
// on stream_handler (mirrors service.PipelineRunner).
type AuditDispatcher interface {
	DispatchAudit(auditID string) bool
}

// principalID returns the acting principal's id for audit-trail logging,
// or "anonymous" when no principal is on the request context. 0065 §5a.3 —
// prep for 5b ownership; logged only, no filtering under 5a.
func principalID(r *http.Request) string {
	if u := getUserFromContext(r); u != nil {
		return u.ID
	}
	return "anonymous"
}

type AuditHandler struct {
	svc         service.AuditService
	proveSvc    service.ProveService
	lineageRepo repository.LineageRepository
	llmHealth   *LLMHealthHandler
	dispatcher  AuditDispatcher
	// pluginReg is the SAME registry stagerouter dispatches from, so the set
	// of types accepted here cannot drift from the set that can actually run.
	// Recomputing it via pluginregistry.Default() would build a second
	// registry and reintroduce exactly that drift.
	pluginReg pluginregistry.Registry
	// localMode decides who may receive masked values (MaskedValues).
	localMode bool
}

// SetLocalMode tells the handler the server runs in local mode (cfg.LocalMode),
// where a masked value is shown only to an explicit token on a loopback Host.
func (h *AuditHandler) SetLocalMode(enabled bool) { h.localMode = enabled }

// SetPluginRegistry wires the plugin registry consulted when validating
// requested audit types. Mirrors AgentHandler.SetPluginRegistry. nil-safe:
// unset, only in-tree agent types are accepted, which is correct for the
// degraded nil-router startup path where no plugin can dispatch anyway.
func (h *AuditHandler) SetPluginRegistry(reg pluginregistry.Registry) { h.pluginReg = reg }

// SetDispatcher wires background dispatch-on-create (feature 0071). When unset,
// Create only creates — which is the pre-0071 behavior and what unit tests
// constructing an AuditHandler directly still get.
func (h *AuditHandler) SetDispatcher(d AuditDispatcher) {
	h.dispatcher = d
}

// SetProveService enables prove-result enrichment on audit responses.
func (h *AuditHandler) SetProveService(svc service.ProveService) {
	h.proveSvc = svc
}

// SetLineageRepo enables ref-number enrichment on /comparison responses
// so the new/fixed/changed lists carry a stable "VLT-XXXX" identifier.
func (h *AuditHandler) SetLineageRepo(repo repository.LineageRepository) {
	h.lineageRepo = repo
}

// SetLLMHealth enables per-audit LLM-health preflight (feature 0039).
// When set, Create reads the cached /api/llm/health value; if degraded
// (LLM unreachable while VULTURE_USE_LLM=true), populates
// audit.DegradedReason with the canonical message string. When
// VULTURE_REQUIRE_LLM=true and LLM is degraded, the request is rejected
// with HTTP 503.
func (h *AuditHandler) SetLLMHealth(handler *LLMHealthHandler) {
	h.llmHealth = handler
}

func NewAuditHandler(svc service.AuditService) *AuditHandler {
	return &AuditHandler{svc: svc}
}

func (h *AuditHandler) Create(w http.ResponseWriter, r *http.Request) {
	log.Printf("0065 audit-trail: audit create by principal=%s", principalID(r))
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20) // 2 MB limit
	var req model.AuditRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	// 0064/§26 M8: broker_token is minted+injected server-side (§6/§25.2) and is
	// NEVER client-supplied — scrub any value that arrived on the request body
	// so a client cannot inject a forged/foreign per-run credential (mirrors the
	// DegradedReason overwrite below).
	req.BrokerToken = ""
	req.ContextWindow, req.ContextWindowSource = 0, "" // §31 / 0074 §5.1(c): broker-injected at dispatch, never client-supplied

	// Reject a type that names no dispatchable agent BEFORE anything is
	// persisted or probed. Dispatch silently skips an unresolvable type, so
	// without this the run is created, completes in milliseconds and reports
	// a clean result it never earned.
	if err := validateAuditTypes(req.Types, h.pluginReg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Feature 0039: per-audit LLM-health preflight.
	hr, degraded := h.degradedLLM(r.Context())
	if degraded && os.Getenv("VULTURE_REQUIRE_LLM") == "true" {
		writeError(w, http.StatusServiceUnavailable, hr.Message)
		return
	}

	req.DegradedReason = hr.Message // "" unless degraded
	audit, err := h.svc.Create(&req)
	if errors.Is(err, service.ErrNotFound) {
		writeError(w, http.StatusNotFound, "source not found")
		return
	}
	if err != nil {
		writeInvalidOrInternal(w, r, "create audit", err)
		return
	}
	// Feature 0071: an audit runs because it was created, not because someone is
	// watching. Before this, the row sat at pending until an SSE client connected
	// — so `vulture scan --wait`, which never opens a stream, polled forever.
	//
	// Dispatch BEFORE writing the response. DispatchAudit registers the run
	// synchronously and only then spawns the goroutine, so ordering it first is
	// what guarantees a client connecting the instant it receives this 201 finds a
	// run to attach to. Dispatching after writeJSON left a window in which the
	// stream GET could beat the registration and land in the orphan branch.
	//
	// The response body is unaffected: it is serialised from the local `audit`
	// value, which the run goroutine never touches (it re-reads its own copy).
	h.autoDispatch(audit.ID)

	writeJSON(w, http.StatusCreated, audit)
}

// degradedLLM reads the cached LLM health (feature 0039). It returns the
// health and true only when the LLM is degraded; otherwise an empty health
// (so its Message is "") and false. Best-effort: if the health check cannot
// reach any agent, the audit goes ahead with no degraded reason rather than
// failing.
func (h *AuditHandler) degradedLLM(ctx context.Context) (LLMHealthResponse, bool) {
	if h.llmHealth == nil {
		return LLMHealthResponse{}, false
	}
	hr, err := h.llmHealth.Get(ctx)
	if err != nil || !llmDegraded(hr) {
		return LLMHealthResponse{}, false
	}
	return hr, true
}

// llmDegraded reports whether the LLM is turned on but cannot be reached.
func llmDegraded(hr LLMHealthResponse) bool {
	return hr.Provider != "disabled" && !hr.Reachable
}

// autoDispatch starts the created audit's run when a dispatcher is wired and
// dispatch-on-create is on (feature 0071).
func (h *AuditHandler) autoDispatch(auditID string) {
	if h.dispatcher != nil && autoDispatchEnabled() {
		h.dispatcher.DispatchAudit(auditID)
	}
}

// autoDispatchEnabled gates feature 0071's dispatch-on-create. Default on;
// VULTURE_AUDIT_AUTODISPATCH=false restores the pre-0071 behavior where only an
// SSE connection starts a run (one-release rollback switch).
func autoDispatchEnabled() bool {
	if v := strings.TrimSpace(os.Getenv("VULTURE_AUDIT_AUTODISPATCH")); v != "" {
		return config.EnvTruthy("VULTURE_AUDIT_AUTODISPATCH")
	}
	return true
}

func (h *AuditHandler) List(w http.ResponseWriter, r *http.Request) {
	log.Printf("0065 audit-trail: audit list by principal=%s", principalID(r))
	limit := queryInt(r, "limit", 20)
	offset := queryInt(r, "offset", 0)

	sourcePath := r.URL.Query().Get("source_path")
	var audits []model.Audit
	var err error
	if sourcePath != "" {
		audits, err = h.svc.ListAuditsBySourcePath(sourcePath, limit, offset)
	} else {
		audits, err = h.svc.List(limit, offset)
	}
	if err != nil {
		writeInternalError(w, r, "list audits", err)
		return
	}
	if audits == nil {
		audits = []model.Audit{}
	}
	for i := range audits {
		h.enrichProveCount(&audits[i])
	}
	writeJSON(w, http.StatusOK, audits)
}

func (h *AuditHandler) Stats(w http.ResponseWriter, r *http.Request) {
	stats, err := h.svc.Stats()
	if err != nil {
		writeInternalError(w, r, "dashboard stats", err)
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (h *AuditHandler) CachedAudit(w http.ResponseWriter, r *http.Request) {
	sourceID := r.URL.Query().Get("source_id")
	typesParam := r.URL.Query().Get("types")
	if sourceID == "" || typesParam == "" {
		writeError(w, http.StatusBadRequest, "source_id and types are required")
		return
	}
	types := strings.Split(typesParam, ",")
	// Same contract as Create. The cache probe short-circuits the scan when it
	// hits, so without this a repeat of an invalid invocation re-serves the
	// empty audit that invocation produced the first time — reporting a cached
	// clean result for a run that never dispatched an agent.
	if err := validateAuditTypes(types, h.pluginReg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	audit, err := h.svc.GetCachedAudit(sourceID, types)
	if err != nil {
		writeInternalError(w, r, "get cached audit", err)
		return
	}
	if audit == nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{"cached": false})
		return
	}
	h.enrichProveResults(audit)
	// Served like GET /api/audits/{id}: the merge record only under ?detail=full.
	omitMergeDetail(audit, r.URL.Query().Get("detail"))
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"cached": true,
		"audit":  audit,
	})
}

func (h *AuditHandler) Get(w http.ResponseWriter, r *http.Request) {
	log.Printf("0065 audit-trail: audit get by principal=%s", principalID(r))
	id := extractAuditID(r.URL.Path, "/api/audits/")
	if id == "" {
		writeError(w, http.StatusBadRequest, "audit id required")
		return
	}
	audit, err := h.svc.Get(id)
	if errors.Is(err, service.ErrNotFound) {
		writeError(w, http.StatusNotFound, "audit not found")
		return
	}
	if err != nil {
		writeInternalError(w, r, "get audit", err)
		return
	}
	h.enrichProveResults(audit)
	// 0096 follow-up: serve the effective coverage (triaged false positives
	// left out); the persisted column stays the scan-time record.
	withEffectiveOwaspCoverage(audit, h.lineageRepo)
	// 0074 P2: select rows by provenance LAST, so every audit-level field
	// above is computed over the full finding set and stays unchanged.
	markOriginsRecorded(audit)
	filterFindingsByProvenance(audit, r.URL.Query().Get("provenance"))
	omitMergeDetail(audit, r.URL.Query().Get("detail"))
	writeJSON(w, http.StatusOK, audit)
}

func extractAuditID(path, prefix string) string {
	rest := strings.TrimPrefix(path, prefix)
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) == 0 {
		return ""
	}
	return parts[0]
}

func (h *AuditHandler) enrichProveResults(audit *model.Audit) {
	if h.proveSvc == nil || audit == nil {
		return
	}
	results, err := h.proveSvc.GetResults(audit.ID)
	if err != nil || len(results) == 0 {
		return
	}
	audit.ProveResults = results
	audit.ProveCount = len(results)
}

func (h *AuditHandler) enrichProveCount(audit *model.Audit) {
	if h.proveSvc == nil || audit == nil {
		return
	}
	// ListAudits / ListAuditsBySourcePath already populate ProveCount via
	// a SQL COUNT against prove_results — skip the per-audit summary
	// round-trip (was N+1 across the page).
	if audit.ProveCount > 0 {
		return
	}
	summary, err := h.proveSvc.GetSummary(audit.ID)
	if err != nil || summary == nil || summary.Total == 0 {
		return
	}
	audit.ProveCount = summary.Total
}

func (h *AuditHandler) Compare(w http.ResponseWriter, r *http.Request) {
	id := extractAuditID(r.URL.Path, "/api/audits/")
	if id == "" {
		writeError(w, http.StatusBadRequest, "audit id required")
		return
	}
	audit, err := h.svc.Get(id)
	if errors.Is(err, service.ErrNotFound) {
		writeError(w, http.StatusNotFound, "audit not found")
		return
	}
	if err != nil {
		writeInternalError(w, r, "get audit", err)
		return
	}

	prev, err := h.svc.GetPreviousCompletedAudit(audit.SourceID, audit.Types, audit.ID)
	if err != nil {
		writeInternalError(w, r, "get previous audit", err)
		return
	}
	if prev == nil {
		writeJSON(w, http.StatusOK, model.AuditComparison{
			HasPrevious:          false,
			CurrentFindingsCount: len(audit.Findings),
		})
		return
	}

	comparison := buildComparison(audit, prev)

	// Enrich the new/fixed/changed lists with lineage ref numbers
	// (e.g. "VLT-3890") so UI consumers can render a stable identifier
	// alongside each summary. Best-effort: if the lineage lookup fails we
	// still return the comparison without refs.
	h.enrichComparisonRefs(audit.SourcePath, &comparison)

	writeJSON(w, http.StatusOK, comparison)
}

// enrichComparisonRefs populates the Ref / RefNumber fields on every
// summary entry in `comp` by batch-fetching FindingLineage records keyed by
// fingerprint + source_path. No-op when the lineage repo isn't wired in.
func (h *AuditHandler) enrichComparisonRefs(sourcePath string, comp *model.AuditComparison) {
	if h.lineageRepo == nil || sourcePath == "" {
		return
	}
	fps := comparisonFingerprints(comp)
	if len(fps) == 0 {
		return
	}
	lin, err := h.lineageRepo.GetLineageByFingerprints(fps, sourcePath)
	if err != nil || len(lin) == 0 {
		return
	}
	applyComparisonRefs(comp, lin)
}

// comparisonFingerprints lists the non-empty fingerprints of the new, fixed
// and changed entries, in that order.
func comparisonFingerprints(comp *model.AuditComparison) []string {
	fps := make([]string, 0, len(comp.NewFindings)+len(comp.FixedFindings)+len(comp.ChangedFindings))
	for _, f := range comp.NewFindings {
		fps = appendNonEmpty(fps, f.Fingerprint)
	}
	for _, f := range comp.FixedFindings {
		fps = appendNonEmpty(fps, f.Fingerprint)
	}
	for _, f := range comp.ChangedFindings {
		fps = appendNonEmpty(fps, f.Fingerprint)
	}
	return fps
}

// appendNonEmpty appends s to ss unless s is empty.
func appendNonEmpty(ss []string, s string) []string {
	if s == "" {
		return ss
	}
	return append(ss, s)
}

// applyComparisonRefs sets Ref / RefNumber on every entry from lin. An entry
// with no lineage row gets an empty ref.
func applyComparisonRefs(comp *model.AuditComparison, lin map[string]*model.FindingLineage) {
	for i := range comp.NewFindings {
		f := &comp.NewFindings[i]
		f.Ref, f.RefNumber = lineageRef(lin, f.Fingerprint, f.AgentType)
	}
	for i := range comp.FixedFindings {
		f := &comp.FixedFindings[i]
		f.Ref, f.RefNumber = lineageRef(lin, f.Fingerprint, f.AgentType)
	}
	for i := range comp.ChangedFindings {
		f := &comp.ChangedFindings[i]
		f.Ref, f.RefNumber = lineageRef(lin, f.Fingerprint, f.AgentType)
	}
}

// lineageRef looks up one entry's ref. GetLineageByFingerprints returns a map
// keyed by "fingerprint|agent_type" (because the lineage table has unique
// (fingerprint, source_path, agent_type) — the same fingerprint can map to
// different agents).
func lineageRef(lin map[string]*model.FindingLineage, fp, agent string) (string, int) {
	if l, ok := lin[fp+"|"+agent]; ok && l != nil {
		return l.FormatRef(), l.RefNumber
	}
	return "", 0
}

func buildComparison(current, previous *model.Audit) model.AuditComparison {
	// The counts are of the rows that entered the diff, AFTER legacy copies
	// are excluded (feature 0096 M7), so they reconcile with the
	// classification: previous = persistent + changed + fixed, current =
	// persistent + changed + new. The excluded copies are reported on their
	// own in ExcludedLegacyCopies and in neither count.
	currFindings, prevFindings, excluded := withoutLegacyCopies(current, previous)
	comp := model.AuditComparison{
		HasPrevious:           true,
		PreviousAuditID:       previous.ID,
		PreviousDate:          previous.CompletedAt,
		PreviousFindingsCount: len(prevFindings),
		CurrentFindingsCount:  len(currFindings),
		ExcludedLegacyCopies:  excluded,
	}
	prevMap := fingerprintMap(prevFindings)
	currMap := fingerprintMap(currFindings)

	for fp, cf := range currMap {
		pf, existed := prevMap[fp]
		if !existed {
			comp.NewCount++
			comp.NewFindings = append(comp.NewFindings, findingSummary(cf))
			continue
		}
		if cf.Severity != pf.Severity {
			comp.ChangedCount++
			comp.ChangedFindings = append(comp.ChangedFindings, model.ComparisonChangedFinding{
				Fingerprint: fp, Title: cf.Title,
				OldSeverity: pf.Severity, NewSeverity: cf.Severity,
				AgentType: cf.AgentType,
				FilePath:  cf.FilePath,
			})
			continue
		}
		comp.PersistentCount++
	}

	for fp, pf := range prevMap {
		if _, exists := currMap[fp]; !exists {
			comp.FixedCount++
			comp.FixedFindings = append(comp.FixedFindings, findingSummary(pf))
		}
	}

	return comp
}

// withoutLegacyCopies returns the two audits' findings with the older audit's
// mapper-agent rows removed when the newer audit is in mapping mode, and how
// many rows were removed.
//
// Feature 0096: a pre-0096 OWASP run re-emitted every scanner finding as a
// second row with agent_type = owasp; a post-0096 run persists none and labels
// the scanner rows instead. Diffing the two shapes would call every copy fixed
// (or, comparing the older audit, new) although its scanner twin is compared
// on its own. "Newer" is by creation time, because the counterpart of an older
// audit is the newest other completed audit. Any other pairing — including a
// newer audit that holds mapper rows again under version skew — is unchanged.
func withoutLegacyCopies(current, previous *model.Audit) (curr, prev []model.Finding, excluded int) {
	curr, prev = current.Findings, previous.Findings
	newer := current
	if previous.CreatedAt.After(current.CreatedAt) {
		newer = previous
	}
	if !inMappingMode(newer) {
		return curr, prev, 0
	}
	if newer == current {
		prev, excluded = dropMapperRows(prev)
		return curr, prev, excluded
	}
	curr, excluded = dropMapperRows(curr)
	return curr, prev, excluded
}

// inMappingMode reports whether the audit ran a mapper agent and holds none of
// its rows — the post-0096 shape, including a clean tree with no rows at all.
func inMappingMode(a *model.Audit) bool {
	ranMapper := false
	for _, t := range a.Types {
		ranMapper = ranMapper || agentregistry.IsMapper(t)
	}
	if !ranMapper {
		return false
	}
	_, n := dropMapperRows(a.Findings)
	return n == 0
}

// dropMapperRows returns findings without mapper-agent rows and how many were
// dropped. The input slice is never modified.
func dropMapperRows(findings []model.Finding) ([]model.Finding, int) {
	kept := make([]model.Finding, 0, len(findings))
	for i := range findings {
		if !agentregistry.IsMapper(findings[i].AgentType) {
			kept = append(kept, findings[i])
		}
	}
	return kept, len(findings) - len(kept)
}

func fingerprintMap(findings []model.Finding) map[string]model.Finding {
	m := make(map[string]model.Finding, len(findings))
	for _, f := range findings {
		if f.Fingerprint != "" {
			m[f.Fingerprint] = f
		}
	}
	return m
}

func findingSummary(f model.Finding) model.ComparisonFindingSummary {
	return model.ComparisonFindingSummary{
		Fingerprint: f.Fingerprint,
		Title:       f.Title,
		Severity:    f.Severity,
		FilePath:    f.FilePath,
		AgentType:   f.AgentType,
	}
}

func queryInt(r *http.Request, key string, fallback int) int {
	v := r.URL.Query().Get(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}
