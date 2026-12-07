package handler

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vulture/backend/internal/agui"
	"github.com/vulture/backend/internal/config"
	"github.com/vulture/backend/internal/model"
	"github.com/vulture/backend/internal/pathutil"
	"github.com/vulture/backend/internal/service"
	"github.com/vulture/backend/pkg/agentregistry"
	"github.com/vulture/backend/pkg/textutil"
)

type StreamHandler struct {
	auditSvc         service.AuditService
	sourceSvc        service.SourceService
	streamSvc        service.StreamService
	memorySvc        service.MemoryService
	lineageSvc       service.LineageService
	proveSvc         service.ProveService
	discoverSvc      service.DiscoverService
	pipelineSvc      service.PipelineService
	webhookSvc       service.WebhookService
	streamTokenStore *service.StreamTokenStore
	lineageH         *LineageHandler
	proveH           *ProveHandler
	discoverH        *DiscoverHandler
	agents           map[string]config.AgentConfig

	// brokerRevoker revokes a finished run's LLM-broker token(s) at
	// terminal state (feature 0064 §6/M3). nil when the broker is off.
	brokerRevoker RunRevoker

	// localSources is the local-path policy a stored local source is
	// re-checked against before dispatch (feature 0102). nil means "not
	// configured", which only tests that predate the setter hit: the server
	// always sets it.
	localSources *pathutil.LocalSources

	// runs maps audit id -> the live (or recently finished) run's broadcaster.
	//
	// It is both the single-flight guard that keeps dispatch exactly-once
	// (feature 0055's original job: two producers for one audit re-dispatch
	// every agent to the shared plugin containers and double-fire the whole
	// persist side-effect set) AND the handle a late subscriber needs to attach
	// to a run already in progress (feature 0071 — before it, the lock loser got
	// no bytes at all for up to 15 minutes).
	runs *broadcastRegistry
}

func NewStreamHandler(auditSvc service.AuditService, sourceSvc service.SourceService, streamSvc service.StreamService, agents map[string]config.AgentConfig) *StreamHandler {
	return &StreamHandler{
		auditSvc:  auditSvc,
		sourceSvc: sourceSvc,
		streamSvc: streamSvc,
		agents:    agents,
		runs:      newBroadcastRegistry(),
	}
}

// RunRevoker revokes all LLM-broker tokens minted for a run (feature 0064
// §6/M3). Satisfied by broker/serve.Broker.
type RunRevoker interface {
	RevokeRun(runID string)
}

// SetBrokerRevoker wires the LLM-broker run-token revoker (feature 0064). When
// unset, run completion simply does not revoke (tokens are short-TTL).
func (h *StreamHandler) SetBrokerRevoker(r RunRevoker) { h.brokerRevoker = r }

// SetLocalSourcePolicy wires the server's local-path policy, so a stored local
// source the policy now refuses is never handed to an agent (feature 0102).
func (h *StreamHandler) SetLocalSourcePolicy(p pathutil.LocalSources) { h.localSources = &p }

func (h *StreamHandler) SetMemoryService(svc service.MemoryService) {
	h.memorySvc = svc
}

// MemoryService exposes the wired memory service so the composition root can
// hand it to the lineage service as its §8 status sync. Returns nil when
// memory is not configured, which the lineage service treats as "sync off".
func (h *StreamHandler) MemoryService() service.MemoryService {
	return h.memorySvc
}

func (h *StreamHandler) SetLineageService(svc service.LineageService) {
	h.lineageSvc = svc
}

func (h *StreamHandler) SetLineageHandler(lh *LineageHandler) {
	h.lineageH = lh
}

func (h *StreamHandler) SetProveService(svc service.ProveService) {
	h.proveSvc = svc
}

func (h *StreamHandler) SetProveHandler(ph *ProveHandler) {
	h.proveH = ph
}

func (h *StreamHandler) SetDiscoverService(svc service.DiscoverService) {
	h.discoverSvc = svc
}

func (h *StreamHandler) SetPipelineService(svc service.PipelineService) {
	h.pipelineSvc = svc
}

func (h *StreamHandler) SetWebhookService(svc service.WebhookService) {
	h.webhookSvc = svc
}

func (h *StreamHandler) DiscoverService() service.DiscoverService {
	return h.discoverSvc
}

func (h *StreamHandler) SetDiscoverHandler(dh *DiscoverHandler) {
	h.discoverH = dh
}

func (h *StreamHandler) DiscoverHandler() *DiscoverHandler {
	return h.discoverH
}

// LineageHandler returns the stored lineage handler, or nil.
func (h *StreamHandler) LineageHandler() *LineageHandler {
	return h.lineageH
}

// SetStreamTokenStore sets the stream token store for creating stream tokens.
func (h *StreamHandler) SetStreamTokenStore(store *service.StreamTokenStore) {
	h.streamTokenStore = store
}

// CreateStreamToken generates a short-lived, single-use token for SSE streaming.
// The client exchanges its long-lived JWT for this ephemeral token, avoiding
// exposure of the JWT in SSE query parameters and server logs.
func (h *StreamHandler) CreateStreamToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	// Extract audit ID from path: /api/audits/{id}/stream-token
	path := strings.TrimPrefix(r.URL.Path, "/api/audits/")
	auditID := strings.TrimSuffix(path, "/stream-token")
	if auditID == "" || auditID == path {
		writeError(w, http.StatusBadRequest, "audit id required")
		return
	}

	user := getUserFromContext(r)
	if user == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	if h.streamTokenStore == nil {
		writeError(w, http.StatusServiceUnavailable, "stream tokens not available")
		return
	}

	// Verify the audit exists and belongs to the requesting user
	audit, err := h.auditSvc.Get(auditID)
	if err != nil || audit == nil {
		writeError(w, http.StatusNotFound, "audit not found")
		return
	}

	token, err := h.streamTokenStore.Create(auditID, user.ID)
	if err != nil {
		writeInternalError(w, r, "create stream token", err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"stream_token": token})
}

// ProveHandler returns the stored prove handler, or nil.
func (h *StreamHandler) ProveHandler() *ProveHandler {
	return h.proveH
}

func (h *StreamHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	auditID := extractStreamAuditID(r.URL.Path)
	if auditID == "" {
		writeError(w, http.StatusBadRequest, "audit id required")
		return
	}

	audit, err := h.auditSvc.Get(auditID)
	if errors.Is(err, service.ErrNotFound) {
		writeError(w, http.StatusNotFound, "audit not found")
		return
	}
	if err != nil {
		writeInternalError(w, r, "get audit", err)
		return
	}

	sseWriter := initSSEWriter(w)
	if sseWriter == nil {
		return
	}

	// Feature 0071: this endpoint no longer dispatches. Dispatch belongs to
	// POST /api/audits, which is the only door behind RequireWrite and
	// ReadOnlyGuard — both are method-based, so a GET reaching a dispatch was a
	// write action executable on a read-only instance.
	//
	// Precedence matters. A live-or-recent broadcaster wins over the persisted
	// replay because replayCompletedAudit is a lossy reconstruction: it
	// synthesizes no StateDelta, no progress and no TextMessageContent (agent
	// thinking text is never persisted), and it drops findings whose AgentType is
	// absent from audit.Types.
	// An empty broadcaster wins ONLY while it is still live. A run that failed
	// before its first event leaves a CLOSED+empty broadcaster behind; serving
	// that would give every client a zero-event stream for the whole TTL instead
	// of the persisted replay, so it must fall through. But a broadcaster that is
	// empty merely because the autodispatched run has not emitted yet (registered
	// synchronously by POST, then the run goroutine blocks in drainResult for the
	// whole scan) is live — attaching is correct, and treating it as an orphan
	// would mark a running audit FAILED and hand the client a fake RunFinished.
	if b, ok := h.attachableRun(auditID); ok {
		h.attachToRun(r, sseWriter, auditID, b)
		return
	}

	if isTerminalAuditStatus(audit.Status) {
		h.replayCompletedAudit(sseWriter, audit)
		return
	}

	// Non-terminal with no broadcaster. Two very different causes:
	//
	// 1. The rollback switch is set, so POST deliberately did not dispatch. Then
	//    this endpoint must dispatch, because that IS the pre-0071 behavior being
	//    restored — including its flaw, that a GET performs a write action on a
	//    read-only instance. Without this branch the switch would not roll
	//    anything back: it would leave every audit permanently unrunnable.
	// 2. Otherwise nothing owns this audit — the process restarted mid-run (the
	//    registry is per-process, with no durable claim). Say so, rather than
	//    silently re-dispatching every agent over the earlier partial results.
	if h.lazyDispatch(r, sseWriter, auditID) {
		return
	}

	h.notifyOrphaned(sseWriter, audit)
}

// attachableRun returns the audit's broadcaster when a client should attach
// to it: it has events, or it is still live. A closed, empty one is left out
// (see ServeHTTP).
func (h *StreamHandler) attachableRun(auditID string) (*broadcaster, bool) {
	b, ok := h.runs.Get(auditID)
	if !ok || (b.IsEmpty() && b.Closed()) {
		return nil, false
	}
	return b, true
}

// isTerminalAuditStatus reports whether an audit has finished, well or not.
func isTerminalAuditStatus(s model.AuditStatus) bool {
	return s == model.AuditStatusCompleted || s == model.AuditStatusFailed
}

// lazyDispatch is the pre-0071 path, used only when the rollback switch
// turned dispatch-on-create off: it starts the run here and attaches to it.
// It reports whether it attached the client to a run.
func (h *StreamHandler) lazyDispatch(r *http.Request, sseWriter *agui.SSEWriter, auditID string) bool {
	if autoDispatchEnabled() {
		return false
	}
	log.Printf("[stream] audit=%s lazy dispatch (VULTURE_AUDIT_AUTODISPATCH is off)", auditID)
	b, ok := h.lazyRun(auditID)
	if ok {
		h.attachToRun(r, sseWriter, auditID, b)
	}
	return ok
}

// lazyRun opens the audit's run and starts it. If another connection opened
// it first (it lost the race), it returns that winner's run instead.
func (h *StreamHandler) lazyRun(auditID string) (*broadcaster, bool) {
	if b, ok := h.runs.Open(auditID, historyFrames()); ok {
		go h.runAudit(auditID, b)
		return b, true
	}
	return h.runs.Get(auditID)
}

// attachToRun streams a run's history-so-far followed by its live tail. The
// subscriber's own goroutine — this request's — is the only writer to this
// SSEWriter, which has no mutex.
func (h *StreamHandler) attachToRun(r *http.Request, sseWriter *agui.SSEWriter, auditID string, b *broadcaster) {
	sub := b.Subscribe(defaultSubscriberBuffer)
	// Deregister on every exit path. Without this an abandoned subscription stays
	// registered for the rest of the run, is iterated on every Send, and pins its
	// buffered frames' bytes past history eviction.
	defer b.Unsubscribe(sub)
	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			// Client hung up. The run continues — that is the point of 0071.
			return
		case f, ok := <-sub.C():
			if !ok {
				// Run ended (or we were dropped for lagging). Flush whatever is
				// buffered: the flush policy skips several types, so a stream
				// ending on one of them would leave the pane blank.
				sseWriter.Flush()
				if sub.Lagged() {
					log.Printf("[stream] audit=%s subscriber dropped for lagging", auditID)
				}
				return
			}
			if err := sseWriter.WriteFrame(f.typ, f.data); err != nil {
				log.Printf("[stream] audit=%s write failed, detaching client: %v", auditID, err)
				return
			}
		}
	}
}

// notifyOrphaned tells the client the audit has no owner, then ends the stream.
//
// It also drives the row to a terminal state. Detecting the orphan is not enough:
// a row left at `running` by a restart is never advanced by anything else, so
// `vulture scan --wait` (whose pollUntilDone has no overall deadline) polls it
// forever. Reconciling the state here is the only place that knows the run has no
// owner. On a read-only replica the write simply fails and is logged.
func (h *StreamHandler) notifyOrphaned(sseWriter *agui.SSEWriter, audit *model.Audit) {
	log.Printf("[stream] audit=%s is %s but no run owns it (orphaned by a restart?)", audit.ID, audit.Status)
	if !isTerminalAuditStatus(audit.Status) {
		h.failAudit(audit.ID, "interrupted: the backend restarted while this audit was running")
	}
	sink := newDirectSink(sseWriter, audit.ID)
	sink.Send(&model.AgUIEvent{
		Type:     model.EventRunStarted,
		RunID:    audit.ID,
		ThreadID: "t-" + audit.ID,
	})
	sink.Send(&model.AgUIEvent{
		Type:      model.EventTextMessageContent,
		MessageID: "msg-thinking",
		Delta: mustJSONString("This audit is not running: no process owns it. " +
			"It was most likely interrupted by a backend restart. Start a new audit to re-scan."),
	})
	sink.Send(&model.AgUIEvent{Type: model.EventRunFinished, RunID: audit.ID})
	sseWriter.Flush()
}

func initSSEWriter(w http.ResponseWriter) *agui.SSEWriter {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	flusher, ok := w.(http.Flusher)
	if !ok {
		return nil
	}
	return agui.NewSSEWriter(w, flusher.Flush)
}

// DispatchAudit starts a created audit's run in the background. It is the single
// dispatch door (feature 0071): POST /api/audits calls it, and so does the
// pipeline. The broadcaster is registered SYNCHRONOUSLY, before the goroutine
// starts, so a client that connects the instant it receives its 201 always finds
// a run to attach to.
//
// Returns false when another dispatch already owns this audit.
func (h *StreamHandler) DispatchAudit(auditID string) bool {
	b, ok := h.runs.Open(auditID, historyFrames())
	if !ok {
		log.Printf("[dispatch] audit=%s already has a run; skipping duplicate dispatch", auditID)
		return false
	}
	go h.runAudit(auditID, b)
	return true
}

// runAudit is the one background run path. It owns the run from status=running
// through persistence, and only then ends the subscribers' streams.
func (h *StreamHandler) runAudit(auditID string, b *broadcaster) {
	// A panic here would take the process down and with it every other in-flight
	// audit. Before 0071 the run lived on an HTTP goroutine, where net/http
	// recovered per connection; a bare `go` has no such net.
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("[dispatch] audit=%s PANIC in run: %v", auditID, rec)
			h.failAudit(auditID, fmt.Sprintf("internal error: %v", rec))
		}
		// Always end the streams, and only after persistence above: both CLI
		// consumers treat body EOF as "results are ready" and immediately GET
		// the audit.
		h.runs.Release(auditID, broadcastTTL())
	}()

	audit, err := h.auditSvc.Get(auditID)
	if err != nil {
		log.Printf("[dispatch] get audit %s: %v", auditID, err)
		return
	}

	source, sourcePath, ok := h.sourceFor(auditID, audit)
	if !ok {
		return
	}

	audit.Status = model.AuditStatusRunning
	_ = h.auditSvc.Update(audit)

	eventCh := make(chan *model.AgUIEvent, eventChCapacity(len(audit.Types)))
	var priorByAgent map[string][]model.PriorFinding
	if auditRequestsFresh(audit.Config) {
		log.Printf("[dispatch] fresh mode: skipping prior-findings memory (audit=%s)", audit.ID)
	} else {
		priorByAgent = h.loadPriorFindings(sourcePath, audit.Types, priorFindingsLimit())
	}

	// b.RunContext() derives from context.Background(), never from a request:
	// feature 0071 requires the run to outlive any client. Boundedness is
	// unaffected — RunAgentWithContext wraps the caller's ctx in
	// VULTURE_AGENT_PROXY_TIMEOUT_SEC, and the agent enforces
	// VULTURE_AGENT_MAX_AUDIT_SECONDS itself.
	//
	// Feature 0080: what this context ADDS is a handle. Before it, the run was
	// started on a bare context.Background() and was therefore uncancellable —
	// a Ctrl-C'd `vulture scan` ran 71 further minutes with no client attached.
	// Cancelling it closes the outbound agent requests (built with
	// http.NewRequestWithContext), which trips each agent's already-proven 0061
	// _cancellable_stream teardown.
	// Feature 0091 §6.1: ask each agent to re-verify the LLM-tier lineage rows
	// the backend still believes are in this tree. This is the ONLY way an
	// LLM-tier row can be closed or carried forward — without it the agent
	// answers no checks and every such row lands at `unconfirmed`.
	checksByAgent := h.pendingLineageChecks(source, audit.Types)

	go h.streamSvc.StreamWithContext(b.RunContext(), audit, sourcePath, h.agents, priorByAgent, checksByAgent, eventCh)

	res := drainResultAt(eventCh, audit.ID, sourcePath, b)

	log.Printf("[dispatch] run complete audit=%s findings=%d proveResults=%d scores=%v",
		audit.ID, len(res.Findings), len(res.ProveResults), res.Scores)
	audit.OwaspCoverage = res.OwaspCoverage
	// Feature 0110 §5.12: the document first, so a failed save can still mark
	// the readiness block and the degraded reason the terminal update writes.
	h.storeCbomDocument(audit.ID, &res)
	audit.PQCReadiness = res.PQCReadiness
	// Feature 0080: a cancelled run must never be recorded as a success. The
	// ctx error is downgraded upstream to an agentUnavailable notice that lacks
	// the "ERROR:" prefix collectErrorText requires, so res.AgentError is empty
	// and the completion branch would otherwise mark this `completed`.
	audit.CancelReason = b.CancelReason()
	h.persistResultsWithError(audit, source, res)
}

// sourceFor loads the audit's source and returns it with the path the agents
// will scan. Source is optional (discover-only audits may have no source):
// then it is (nil, "", true). When the source cannot be loaded, or is a local
// source the local-path policy refuses, the audit is failed and ok is false.
func (h *StreamHandler) sourceFor(auditID string, a *model.Audit) (*model.Source, string, bool) {
	if a.SourceID == "" {
		return nil, "", true
	}
	src, err := h.sourceSvc.Get(a.SourceID)
	if err != nil {
		log.Printf("[dispatch] source %s: %v", a.SourceID, err)
		h.failAudit(auditID, "source unavailable: "+err.Error())
		return nil, "", false
	}
	if !h.localSourceAllowed(auditID, src) {
		return nil, "", false
	}
	return src, src.Path, true
}

// localSourceRefusedReason is the fixed reason an audit fails with when its
// stored local source is outside the local-path policy.
const localSourceRefusedReason = "source refused by the local-path policy"

// localSourceAllowed re-checks a stored local source against the current
// policy. A row stored under an older or wider policy (a bypass spelling, a
// narrowed root, a local-mode database now served centralized) fails the
// audit instead of being scanned, as does any row while the root itself is
// unavailable. Git sources and an unset policy pass.
func (h *StreamHandler) localSourceAllowed(auditID string, src *model.Source) bool {
	if h.localSources == nil || src.Type != model.SourceTypeLocal {
		return true
	}
	err := h.localSources.Recheck(src.Path)
	if err == nil {
		return true
	}
	slog.Warn("local_source_refused", "audit_id", auditID, "source_id", src.ID, "err", err)
	h.failAudit(auditID, localSourceRefusal(err))
	return false
}

// localSourceRefusal is the fixed reason for a refused re-check: the root
// fault's own text when the root is unavailable (the operator's to fix), else
// localSourceRefusedReason. Neither names the path or the root.
func localSourceRefusal(err error) string {
	if errors.Is(err, pathutil.ErrRootUnavailable) {
		return pathutil.ErrRootUnavailable.Error()
	}
	return localSourceRefusedReason
}

// failAudit marks an audit failed after a dispatch-time error, so it does not sit
// at running forever with no owner.
func (h *StreamHandler) failAudit(auditID, reason string) {
	audit, err := h.auditSvc.Get(auditID)
	if err != nil {
		return
	}
	h.persistResultsWithError(audit, nil, DrainResult{AgentError: reason})
}

// eventChCapacity sizes the producer channel. The historical formula yields ZERO
// for an empty Types list — a reachable state, since an empty list is the
// documented "default scan" the router expands — which makes the producer's
// first send block until the reducer reads. The reducer does start immediately,
// but an unbuffered hop between two goroutines for every event of a full scan is
// needless, so floor it.
func eventChCapacity(nTypes int) int {
	if nTypes < 1 {
		nTypes = 1
	}
	return 256 * nTypes
}

// drainEventChannel processes all events from eventCh and optionally writes to SSE.
// Shared by both live-streaming (with sseWriter) and pipeline (without) paths.
//
// Also collects any agent-emitted TextMessageContent that begins with
// "ERROR:" so the caller can mark the audit as failed when an agent
// short-circuited (e.g. discover hitting an invalid config and never
// running). See drainResult / collectErrorText below.
func drainEventChannel(eventCh <-chan *model.AgUIEvent, auditID string, sink EventSink) ([]model.Finding, map[string]int, []model.ProveResult) {
	res := drainResult(eventCh, auditID, sink)
	return res.Findings, res.Scores, res.ProveResults
}

// DrainResult bundles every output of drainEventChannel plus the
// agent-emitted error text (if any). Used by persistResults to decide
// whether to mark the audit as failed.
type DrainResult struct {
	Findings      []model.Finding
	Scores        map[string]int
	ProveResults  []model.ProveResult
	AgentError    string          // non-empty when an agent emitted "ERROR: …"
	OwaspCoverage json.RawMessage // OWASP coverage manifest, if the OWASP agent ran (feature 0063)
	// DegradedReason records a phase the agent LOST but survived — an LLM phase
	// that failed while skill findings still came through (feature 0070 P5 A.3).
	// Distinct from AgentError, which means the run itself failed.
	DegradedReason string
	// ScanOutcomes carries, per agent type, the feature-0091 scope and evidence
	// keys off that agent's result snapshot. An agent that never sent a
	// snapshot — or sent a pre-0091 one — has no entry, and the closure pass
	// then treats its scope as UNKNOWN, which is the safe reading (S26).
	ScanOutcomes map[string]*model.ScanResult
	// Finished names the agents whose own agent_end reported status
	// "completed" — the one signal from an agent, like prove, that reports
	// without a result snapshot (see missingRequestedAgents).
	Finished map[string]bool
	// PQCReadiness and CbomDocument are the pqc_readiness block and the
	// CycloneDX document of the result whose backend-assigned agent type is
	// cbom (feature 0110 §5.12); nil when it sent none.
	PQCReadiness json.RawMessage
	CbomDocument json.RawMessage
}

func drainResult(eventCh <-chan *model.AgUIEvent, auditID string, sink EventSink) DrainResult {
	return drainResultAt(eventCh, auditID, "", sink)
}

// drainResultAt is drainResult with the audit's source root, used by feature
// 0079 A1 to canonicalise the cross-agent dedup key. An empty root reproduces
// pre-0079 behaviour exactly, which is what keeps the three existing
// drainResult call sites and their tests unchanged.
func drainResultAt(eventCh <-chan *model.AgUIEvent, auditID, sourceRoot string, sink EventSink) DrainResult {
	var findings []model.Finding
	var deltaFindings []model.Finding
	var proveResults []model.ProveResult
	scores := map[string]int{}
	fpLookup := map[string]string{}
	// Track per-agent: did this agent emit at least one StateSnapshot?
	// If yes, its snapshot data supersedes any deltas it sent. If no
	// (agent crashed / timed out before emitting one), fall back to
	// its delta-stream findings rather than dropping them silently.
	// Audit 2026-05-26: this fix recovers ~1000 findings per audit
	// when one agent's LLM phase stalls.
	snapshotAgents := map[string]bool{}
	// Feature 0091: the scope + evidence half of each agent's result snapshot.
	scanOutcomes := map[string]*model.ScanResult{}
	var agentError string
	var owaspCoverage json.RawMessage
	var degradedReason string
	// Feature 0096: the OWASP agent's validated mapping, if it sent one.
	var mapping *model.ComplianceMapping
	finished := map[string]bool{}
	// Feature 0110: the cbom readiness block and document.
	var cbom cbomCapture
	for evt := range eventCh {
		if evt == nil {
			// processEvent and WriteEvent both dereference evt.Type unguarded.
			continue
		}
		if finishedRun(evt) {
			finished[evt.AgentType] = true
		}
		mapping = noteAgentSnapshot(evt, snapshotAgents, scanOutcomes, mapping)
		if dr := extractDegradedReason(evt); dr != "" {
			degradedReason = dr
		}
		if cov := extractOwaspCoverage(evt); cov != nil {
			owaspCoverage = cov
		}
		processEvent(evt, auditID, &findings, &deltaFindings, &proveResults, scores, fpLookup)
		if agentError == "" {
			agentError = collectErrorText(evt)
		}
		// Delivery is the sink's problem. It must never abort the drain: this
		// loop is the run's only reducer, and its caller persists the result, so
		// a `break` here truncated the persisted finding set whenever a client
		// disconnected mid-run (fixed in feature 0071).
		cbom.take(evt) // clears evt.Document before any sink sees the event
		sink.Send(evt)
	}
	// Merge: keep all snapshot findings + delta findings ONLY for agents
	// that never sent a snapshot. Previously this was all-or-nothing
	// (`len(findings) == 0 ...`) which dropped deltas from one stalled
	// agent whenever any other agent had completed cleanly.
	findings = rescueDeltaFindings(findings, deltaFindings, snapshotAgents, auditID)
	findings = withoutMapperFindings(findings, scanOutcomes)
	merged := dedupCrossAgentDetailed(findings, sourceRoot)
	findings, rollupShadowed := merged.kept, merged.shadowed
	// Feature 0074 P4 (AC19): account for every LLM row, per emitting agent.
	logDedupBuckets(auditID, merged.llm, scanOutcomes)
	// Feature 0091 S21. The set is global to the run — the parent and the leaf
	// it shadows are routinely different agents — so it is stamped on every
	// agent's outcome rather than split per agent. The 0096 mapping likewise:
	// the mapper sends it, every other agent's lineage sightings write it.
	stampRunWideOutcomes(scanOutcomes, rollupShadowed, mapping)
	// Feature 0096 §3.1: label the FINAL set — after dedup, so a label can
	// only land on a finding that is persisted; before identity stamping and
	// the memory prior, so everything downstream (SaveFindings, webhook,
	// memories, lineage) sees the labelled rows.
	owaspCoverage = labelFinalSet(findings, mapping, owaspMappingMode(scanOutcomes), owaspCoverage)
	// Feature 0079 A3: stamp the stable identity. No-op unless
	// VULTURE_FINDING_IDENTITY is set; under enforce it also swaps which value
	// `fingerprint` carries, retaining the v1 value in LegacyFingerprint so
	// lineage can still match stored rows.
	stampIdentity(findings, sourceRoot)
	// L4 memory_prior (feature 0045): inherit labels from
	// audit_memories.user_label by exact fingerprint match.
	// applyMemoryPrior is wired through the StreamHandler via a closure
	// stored on the struct; nil-safe when memory lookup isn't configured.
	findings = applyMemoryPriorIfEnabled(findings)
	return DrainResult{
		Findings:       findings,
		Scores:         scores,
		ProveResults:   proveResults,
		AgentError:     agentError,
		OwaspCoverage:  owaspCoverage,
		DegradedReason: degradedReason,
		ScanOutcomes:   scanOutcomes,
		Finished:       finished,
		PQCReadiness:   cbom.readiness,
		CbomDocument:   cbom.document,
	}
}

// noteAgentSnapshot records an agent's result snapshot: the agent is marked as
// having sent one, its feature-0091 scope and evidence keys are read, and the
// OWASP answer, if any, is taken. It returns the mapping to keep. Any other
// event changes nothing.
func noteAgentSnapshot(evt *model.AgUIEvent, snapshotAgents map[string]bool, scanOutcomes map[string]*model.ScanResult, mapping *model.ComplianceMapping) *model.ComplianceMapping {
	if evt.Type != model.EventStateSnapshot || evt.AgentType == "" {
		return mapping
	}
	snapshotAgents[evt.AgentType] = true
	// Read the 0091 keys off the same bytes the findings parser reads,
	// via its own envelope so neither half can cost the other.
	prev := scanOutcomes[evt.AgentType]
	scanOutcomes[evt.AgentType] = agui.ParseScanOutcome(evt.Snapshot)
	return noteOwaspAnswer(evt, prev, scanOutcomes, mapping)
}

// rescueDeltaFindings appends the delta findings of agents that never sent a
// snapshot (or that carry no agent type) to findings, and logs how many.
func rescueDeltaFindings(findings, deltaFindings []model.Finding, snapshotAgents map[string]bool, auditID string) []model.Finding {
	rescued := 0
	for _, f := range deltaFindings {
		if f.AgentType == "" || !snapshotAgents[f.AgentType] {
			findings = append(findings, f)
			rescued++
		}
	}
	if rescued > 0 {
		log.Printf("[stream] rescued %d delta findings from agents that never sent a snapshot (audit=%s)",
			rescued, auditID)
	}
	return findings
}

// stampRunWideOutcomes puts the run-wide shadowed set and OWASP mapping on
// every agent's scan outcome.
func stampRunWideOutcomes(scanOutcomes map[string]*model.ScanResult, shadowed map[string]bool, mapping *model.ComplianceMapping) {
	for at := range scanOutcomes {
		scanOutcomes[at].RollupShadowed = shadowed
		scanOutcomes[at].ComplianceMapping = mapping
	}
}

// finishedRun reports whether evt is an agent's own statement that its run
// completed: agent_end with status "completed". "skipped" and "failed" ended a
// run without doing it.
func finishedRun(evt *model.AgUIEvent) bool {
	return evt.Type == model.EventStepFinished && evt.AgentType != "" && evt.RunStatus == "completed"
}

// extractOwaspCoverage returns the owasp_coverage manifest embedded in an
// OWASP agent result StateSnapshot, or nil for any other event. Feature 0063:
// the manifest is persisted so it survives reload/replay (the live stream is
// not the only place a user views results). Feature 0096 M3: read only from
// the snapshot whose BACKEND-assigned agent type is owasp — the trust rule of
// the mapping (§3.4) — so no scan agent can write the audit's OWASP coverage.
func extractOwaspCoverage(evt *model.AgUIEvent) json.RawMessage {
	if !isOwaspSnapshot(evt) {
		return nil
	}
	var payload struct {
		OwaspCoverage json.RawMessage `json:"owasp_coverage"`
	}
	if json.Unmarshal(evt.Snapshot, &payload) != nil {
		return nil
	}
	return payload.OwaspCoverage
}

// owaspAgentType is the one agent whose result may be read as a compliance
// mapping (feature 0096 §3.4). It is the backend-assigned AgentType, never a
// payload field, so no other agent can opt its own result out of lineage.
const owaspAgentType = "owasp"

// extractDegradedReason pulls a partial-degradation note off the result
// snapshot. Feature 0070 P5 (A.3): an audit whose LLM phase failed still
// returns its skill findings, so completeAuditWithError's `len(findings)==0`
// gate never fired and the loss was invisible once the stream closed. This is
// NOT an error — the audit completed, just with less than it intended.
func extractDegradedReason(evt *model.AgUIEvent) string {
	if evt == nil || evt.Type != model.EventStateSnapshot || len(evt.Snapshot) == 0 {
		return ""
	}
	var payload struct {
		DegradedReason string `json:"degraded_reason"`
	}
	if json.Unmarshal(evt.Snapshot, &payload) != nil {
		return ""
	}
	return strings.TrimSpace(payload.DegradedReason)
}

// collectErrorText returns the trimmed error message when evt is a
// TextMessageContent whose delta begins with "ERROR:". Empty for any
// other event shape.
//
// The Delta field carries a JSON-encoded string for text messages
// (the AgUI translator marshals the content via json.Marshal), so we
// unmarshal back to a Go string before substring matching.
func collectErrorText(evt *model.AgUIEvent) string {
	if evt == nil || evt.Type != model.EventTextMessageContent {
		return ""
	}
	if len(evt.Delta) == 0 {
		return ""
	}
	var content string
	if err := json.Unmarshal(evt.Delta, &content); err != nil {
		// Some agents may emit the delta as raw text (not JSON-encoded).
		// Fall back to the raw bytes.
		content = string(evt.Delta)
	}
	delta := strings.TrimSpace(content)
	if !strings.HasPrefix(strings.ToUpper(delta), "ERROR:") {
		return ""
	}
	return strings.TrimSpace(delta[len("ERROR:"):])
}

func processEvent(evt *model.AgUIEvent, auditID string, findings *[]model.Finding, deltaFindings *[]model.Finding, proveResults *[]model.ProveResult, scores map[string]int, fpLookup map[string]string) {
	if evt.Type == model.EventStateSnapshot && evt.Snapshot != nil {
		parseSnapshot(evt.Snapshot, auditID, evt.AgentType, findings, scores)
		addFingerprints(*findings, fpLookup)
	}
	if evt.Type == model.EventStateDelta && evt.Delta != nil {
		prevLen := len(*deltaFindings)
		extractDeltaFindings(evt.Delta, auditID, evt.AgentType, deltaFindings)
		addFingerprints((*deltaFindings)[prevLen:], fpLookup)
		extractProveResult(evt.Delta, auditID, fpLookup, proveResults)
	}
}

func addFingerprints(findings []model.Finding, fpLookup map[string]string) {
	for _, f := range findings {
		if f.ID != "" && f.Fingerprint != "" {
			fpLookup[f.ID] = f.Fingerprint
		}
	}
}

func (h *StreamHandler) replayCompletedAudit(sseWriter *agui.SSEWriter, audit *model.Audit) {
	// Emit RunStarted
	_ = sseWriter.WriteEvent(&model.AgUIEvent{
		Type:     model.EventRunStarted,
		RunID:    audit.ID,
		ThreadID: "t-" + audit.ID,
	})

	// Group findings by agent type and emit step events with a snapshot per agent
	findingsByAgent := map[string][]model.Finding{}
	for _, f := range audit.Findings {
		findingsByAgent[f.AgentType] = append(findingsByAgent[f.AgentType], f)
	}

	for _, at := range audit.Types {
		displayName := agui.AgentDisplayName(at)
		_ = sseWriter.WriteEvent(&model.AgUIEvent{
			Type:     model.EventStepStarted,
			StepName: displayName,
			StepID:   "step-" + at,
		})

		snapshot := replaySnapshot(at, findingsByAgent[at], audit.Scores[at], audit.PQCReadiness)
		_ = sseWriter.WriteEvent(&model.AgUIEvent{
			Type:      model.EventStateSnapshot,
			Snapshot:  snapshot,
			AgentType: at,
		})

		_ = sseWriter.WriteEvent(&model.AgUIEvent{
			Type:     model.EventStepFinished,
			StepName: displayName,
			StepID:   "step-" + at,
		})
	}

	// Feature 0063: re-emit the persisted OWASP coverage manifest so the
	// attach/replay path renders it just like a live stream (the synthesized
	// per-agent snapshots above only carry findings + score). 0096 follow-up:
	// the same effective manifest GET /api/audits/{id} serves.
	withEffectiveOwaspCoverage(audit, h.lineageSvc)
	if len(audit.OwaspCoverage) > 0 {
		snapshot, _ := json.Marshal(map[string]interface{}{
			"findings":       []model.Finding{},
			"owasp_coverage": audit.OwaspCoverage,
		})
		_ = sseWriter.WriteEvent(&model.AgUIEvent{
			Type:      model.EventStateSnapshot,
			Snapshot:  snapshot,
			AgentType: "owasp",
		})
	}

	// Emit RunFinished
	_ = sseWriter.WriteEvent(&model.AgUIEvent{
		Type:  model.EventRunFinished,
		RunID: audit.ID,
	})

	log.Printf("[stream] replay complete audit=%s events sent for %d agent types", audit.ID, len(audit.Types))
}

func parseSnapshot(snapshot json.RawMessage, auditID string, agentType string, findings *[]model.Finding, scores map[string]int) {
	// Feature 0082 C3: row extraction is delegated to agui.ParseSnapshotFindings
	// so the snapshot path is per-row tolerant like the delta path, and so the
	// two parsers cannot drift. Previously one malformed row (e.g. a model
	// answering `"line_start": "55"`) failed the whole unmarshal and took every
	// finding in the report to zero, silently. Id/fingerprint stamping below
	// stays here — it is persistence policy, not parsing.
	parsed, malformed := agui.ParseSnapshotFindings(snapshot, agentType)
	if malformed > 0 {
		log.Printf("[parseSnapshot] agent=%s malformedRows=%d (dropped individually, batch preserved)", agentType, malformed)
	}
	score, _ := agui.ParseSnapshotScore(snapshot)
	log.Printf("[parseSnapshot] agent=%s parsedFindings=%d score=%.1f", agentType, len(parsed), score)
	baseIndex := len(*findings)
	for i := range parsed {
		f := &parsed[i]
		// Preserve rollup-parent IDs (deterministic SHA-derived).
		if f.IsRollup {
			// preserve rollup-parent id verbatim — cross-audit stable by design
		} else if f.ID == "" {
			f.ID = generateFindingID(auditID, f.Title, f.FilePath, baseIndex+i)
		} else {
			// Namespace plugin-supplied IDs by audit so re-scans don't collide.
			f.ID = namespaceFindingID(auditID, f.ID)
		}
		f.AuditID = auditID
		// Feature 0050 BLOCKER #2: unconditional overwrite — a
		// container plugin must not be able to spoof another plugin's
		// identity in its SSE payload.
		f.AgentType = agentType
		if f.IsRollup {
			f.Fingerprint = generateFingerprint(f.Title, f.FilePath, f.Category, "rollup-parent")
		} else {
			f.Fingerprint = generateFingerprint(f.Title, f.FilePath, f.Category, f.AgentType)
		}
		*findings = append(*findings, *f)
	}
	if agentType != "" {
		scores[agentType] = int(score)
	}
}

// truncate caps s at maxLen bytes without splitting a rune, marking a cut.
func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return textutil.CutAtRune(s, maxLen) + "..."
}

func generateFindingID(auditID, title, filePath string, index int) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%s:%d", auditID, title, filePath, index)))
	return fmt.Sprintf("%x", h[:16])
}

// namespaceFindingID scopes a pre-set (plugin-supplied) finding ID by audit.
// Plugins (e.g. opengrep) emit deterministic IDs like "{check_id}:{path}:{line}"
// that are byte-identical across audits of an unchanged repo. Without this,
// re-scans collide with prior audit rows on the findings PK and get dropped
// (Postgres ON CONFLICT DO NOTHING). The result is unique per audit yet stable
// within a single audit run, and deterministic for the same (auditID, rawID).
func namespaceFindingID(auditID, rawID string) string {
	h := sha256.Sum256([]byte(auditID + "\x00" + rawID))
	return fmt.Sprintf("%x", h[:16])
}

func generateFingerprint(title, filePath, category, agentType string) string {
	norm := fmt.Sprintf("%s|%s|%s|%s",
		strings.ToLower(strings.TrimSpace(title)),
		strings.TrimSpace(filePath),
		strings.ToLower(strings.TrimSpace(category)),
		strings.ToLower(strings.TrimSpace(agentType)))
	h := sha256.Sum256([]byte(norm))
	return fmt.Sprintf("%x", h[:16])
}

// deduplicateCrossAgent removes duplicate findings that different agents
// (e.g. OWASP and CWE) report for the same vulnerability in the same file.
// Uses a cross-agent key (title + file + line) to detect overlap.
// When duplicates exist, the finding with richer detail is kept.
// The winner's CrossAgentOrigins is set to the list of other agent types.
func deduplicateCrossAgent(findings []model.Finding) []model.Finding {
	return deduplicateCrossAgentAt(findings, "")
}

// deduplicateCrossAgentAt is deduplicateCrossAgent with a source root for the
// feature-0079 A1 key canonicalisation. root == "" reproduces the pre-0079
// behaviour byte for byte, which is how the replay path and all 14 existing
// call sites stay unaffected.
func deduplicateCrossAgentAt(findings []model.Finding, sourceRoot string) []model.Finding {
	kept, _ := dedupCrossAgentWithShadow(findings, sourceRoot)
	return kept
}

// dedupCrossAgentWithShadow is deduplicateCrossAgentAt plus the fingerprints
// it removed BECAUSE a rollup parent covering the same site won the key.
//
// FEATURE 0091 S21. `findingDetailScore` gives a rollup parent 1_000_000, so a
// parent always evicts a leaf twin sharing its (category-group, file, line).
// The leaf is then absent from the result the closure pass sees, and the
// deterministic rule reads absence as repair — closing a finding whose code is
// demonstrably still there, for a purely structural reason, and re-opening it
// as a regression on the next scan that does not roll it up. That churn is
// exactly what §14 promised to end.
//
// Recorded HERE rather than re-derived in the pass because this is the only
// place the relation is a fact rather than a guess: the pass holds fingerprints
// and a lineage row whose `file_path` may be stored in either coordinate form,
// so re-deriving "is a parent covering this row present" would compare paths
// that do not have to match. The eviction itself is unambiguous.
func dedupCrossAgentWithShadow(findings []model.Finding, sourceRoot string) ([]model.Finding, map[string]bool) {
	out := dedupCrossAgentDetailed(findings, sourceRoot)
	return out.kept, out.shadowed
}

// dedupOutcome is everything one cross-agent merge decides: the surviving
// rows, the S21 rollup-shadow record, and (feature 0074 P4) what happened to
// every LLM-tier row, charged to the agent that emitted it.
type dedupOutcome struct {
	kept     []model.Finding
	shadowed map[string]bool
	llm      map[string]llmTally
}

// dedupCrossAgentDetailed is the merge itself. The dedup key is always
// canonicalised against the source root: the deterministic tier emits the
// absolute path it walked, the LLM tier the relative one the prompt showed, so
// with a raw key they could never collide. An empty root is identity, which is
// how the replay path keeps byte-identical behaviour.
func dedupCrossAgentDetailed(findings []model.Finding, sourceRoot string) dedupOutcome {
	if len(findings) <= 1 {
		// Nothing to merge across agents: the one row there may be (index 0)
		// is kept, with what its own agent merged folded in (C3).
		return dedupOutcome{kept: soloSurvivors(findings), llm: tallyLLMRows(findings, map[int]bool{0: true})}
	}
	idx := buildDedupIndex(findings, sourceRoot)
	kept := idx.keptIndices()
	shadowed := rollupShadowed(findings, idx, kept)
	result := make([]model.Finding, 0, len(kept))
	for i, f := range findings {
		if kept[i] {
			result = append(result, mergeSurvivor(f, idx.members[idx.keys[i]], findings))
		}
	}
	logDedupRemoval(len(findings), len(result), len(shadowed))
	return dedupOutcome{kept: result, shadowed: shadowed, llm: tallyLLMRows(findings, kept)}
}

func logDedupRemoval(before, after, shadowed int) {
	if removed := before - after; removed > 0 {
		log.Printf("[dedup] removed %d cross-agent duplicate findings (%d → %d, %d shadowed by a rollup parent)",
			removed, before, after, shadowed)
	}
}

// dedupEntry is the current winner of one dedup key.
type dedupEntry struct {
	index int
	score int
}

// dedupIndex groups the rows by cross-agent key: each row's key, the winner
// of each key, and every row index that contributed to it (in input order),
// so the survivor can be told about each of them in O(1) per row.
type dedupIndex struct {
	keys    []string
	winner  map[string]dedupEntry
	members map[string][]int
}

func buildDedupIndex(findings []model.Finding, root string) dedupIndex {
	idx := dedupIndex{
		keys:    make([]string, len(findings)),
		winner:  make(map[string]dedupEntry, len(findings)),
		members: make(map[string][]int, len(findings)),
	}
	for i := range findings {
		idx.add(i, findings, root)
	}
	return idx
}

func (x dedupIndex) add(i int, findings []model.Finding, root string) {
	f := findings[i]
	key := crossAgentKeyWithRoot(f, root)
	x.keys[i] = key
	x.members[key] = append(x.members[key], i)
	s := findingDetailScore(f)
	prev, ok := x.winner[key]
	if !ok || crossAgentPrefers(f, findings[prev.index], s, prev.score) {
		x.winner[key] = dedupEntry{index: i, score: s}
	}
}

func (x dedupIndex) keptIndices() map[int]bool {
	kept := make(map[int]bool, len(x.winner))
	for _, e := range x.winner {
		kept[e.index] = true
	}
	return kept
}

// rollupShadowed is the rollup half of the eviction record (S21): a finding
// removed because the row that won its key IS a rollup parent was reported by
// the agent and consolidated, not repaired.
func rollupShadowed(findings []model.Finding, idx dedupIndex, kept map[int]bool) map[string]bool {
	var shadowed map[string]bool
	for i, f := range findings {
		if isShadowedByRollup(i, f, findings, idx, kept) {
			shadowed = markShadowed(shadowed, f)
		}
	}
	return shadowed
}

func isShadowedByRollup(i int, f model.Finding, findings []model.Finding, idx dedupIndex, kept map[int]bool) bool {
	if kept[i] || f.IsRollup || f.Fingerprint == "" {
		return false
	}
	return findings[idx.winner[idx.keys[i]].index].IsRollup
}

func markShadowed(shadowed map[string]bool, f model.Finding) map[string]bool {
	if shadowed == nil {
		shadowed = map[string]bool{}
	}
	shadowed[f.Fingerprint] = true
	if f.FingerprintV2 != "" {
		shadowed[f.FingerprintV2] = true
	}
	return shadowed
}

// mergeSurvivor stamps the key's winner with what the rows merged into it
// carried: absorbed CWE categories (0096 H2), the other agents
// (CrossAgentOrigins, which drives the L3 re-vote), an adopted provenance
// when it lacks one (0058 R6/T5), and — feature 0074 P4 — every contributing
// tier and the losers' descriptions, beside the verdict and never inside it.
func mergeSurvivor(f model.Finding, members []int, findings []model.Finding) model.Finding {
	f.AbsorbedCategories = absorbedCategories(keyLabelSources(members, findings), f)
	if len(members) < 2 {
		return recordAgentMerges(f, members, findings)
	}
	f.CrossAgentOrigins = deduplicateStrings(otherAgents(members, findings, f.AgentType))
	if f.Provenance == "" {
		f.Provenance = lastProvenance(members, findings)
	}
	// L3 cross-agent merge (feature 0045): each additional confirming agent
	// adds +0.10 weight (capped at +0.30) and re-votes.
	f = applyCrossAgentValidation(f)
	f.AbsorbedRuleSeverity = absorbedRuleSeverity(f, members, findings)
	return recordMergedRows(f, members, findings)
}

// keyLabelSources is the key's distinct canonical CWE categories (0096 H2).
func keyLabelSources(members []int, findings []model.Finding) []string {
	var cats []string
	for _, m := range members {
		cats = appendLabelSource(cats, findings[m])
	}
	return cats
}

func otherAgents(members []int, findings []model.Finding, own string) []string {
	origins := make([]string, 0, len(members)-1)
	for _, m := range members {
		if at := findings[m].AgentType; at != own {
			origins = append(origins, at)
		}
	}
	return origins
}

// lastProvenance is the provenance of the last contributing row that has one.
func lastProvenance(members []int, findings []model.Finding) string {
	out := ""
	for _, m := range members {
		if p := findings[m].Provenance; p != "" {
			out = p
		}
	}
	return out
}

// appendLabelSource adds a row's canonical CWE category to its dedup key's
// distinct set (feature 0096 H2). A mapper's copy row is never a label
// source, so it contributes nothing.
func appendLabelSource(cats []string, f model.Finding) []string {
	if f.AgentType == owaspAgentType || !model.IsCWECategory(f.Category) {
		return cats
	}
	c := model.CanonicalCWE(f.Category)
	if slices.Contains(cats, c) {
		return cats
	}
	return append(cats, c)
}

// absorbedCategories is the key's distinct CWE categories other than the
// survivor's own: what the rows dedup folded into it were persisted for.
// Nil when it absorbed none, so an unmerged finding carries nothing extra.
func absorbedCategories(keyCats []string, survivor model.Finding) []string {
	own := model.CanonicalCWE(survivor.Category)
	var out []string
	for _, c := range keyCats {
		if c != own {
			out = append(out, c)
		}
	}
	return out
}

// newValidationSeed is the validation blob a finding that has none starts
// from: its own verdict and an empty check list.
func newValidationSeed(f model.Finding) map[string]interface{} {
	return map[string]interface{}{
		"status":     f.ValidationStatus,
		"confidence": f.ValidationConfidence,
		"checks":     []interface{}{},
	}
}

// applyCrossAgentValidation appends an L3 cross-agent merge check to a
// finding's validation.checks and re-votes the result. Mutates and
// returns the finding. Idempotent: if `cross_agent` already in the
// checks, it's replaced rather than duplicated.
func applyCrossAgentValidation(f model.Finding) model.Finding {
	if len(f.CrossAgentOrigins) == 0 {
		return f
	}
	weight := 0.10 * float64(len(f.CrossAgentOrigins))
	if weight > 0.30 {
		weight = 0.30
	}
	newCheck := map[string]interface{}{
		"id":     "cross_agent",
		"result": "merged",
		"weight": weight,
		"reason": fmt.Sprintf("confirmed by %d additional agent(s)", len(f.CrossAgentOrigins)),
		"extras": map[string]interface{}{
			"agents": f.CrossAgentOrigins,
		},
	}
	// Build/extend the validation map.
	if f.Validation == nil {
		f.Validation = newValidationSeed(f)
	}
	replaceCheckAndRevote(&f, "cross_agent", newCheck)
	return f
}

// replaceCheckAndRevote swaps newCheck into f's validation checks, dropping
// any earlier check with this id (so it is idempotent), then re-votes and
// stores the verdict on both the finding and its validation blob.
// f.Validation must not be nil.
func replaceCheckAndRevote(f *model.Finding, id string, newCheck map[string]interface{}) {
	checks, _ := f.Validation["checks"].([]interface{})
	keep := append(withoutCheck(checks, id), newCheck)
	f.Validation["checks"] = keep

	res := service.Vote(voterChecksOf(keep))
	f.ValidationStatus = res.Status
	f.ValidationConfidence = res.Confidence
	f.Validation["status"] = res.Status
	f.Validation["confidence"] = res.Confidence
}

// withoutCheck removes the checks whose id equals id, filtering in place.
func withoutCheck(checks []interface{}, id string) []interface{} {
	keep := checks[:0]
	for _, c := range checks {
		if m, ok := c.(map[string]interface{}); ok && m["id"] == id {
			continue
		}
		keep = append(keep, c)
	}
	return keep
}

// voterChecksOf collects the (id, weight, result) of every map-shaped check
// for the Go voter.
func voterChecksOf(checks []interface{}) []service.VoterCheck {
	voterChecks := make([]service.VoterCheck, 0, len(checks))
	for _, c := range checks {
		m, ok := c.(map[string]interface{})
		if !ok {
			continue
		}
		id, _ := m["id"].(string)
		w, _ := m["weight"].(float64)
		// Feature 0072 G1: `result` MUST be carried. It is where an obligation's
		// state and a judge verdict's admissibility live, so dropping it here
		// erases the gate on the first L3/L4 re-vote while the agent still
		// believes it applied.
		res, _ := m["result"].(string)
		voterChecks = append(voterChecks, service.VoterCheck{ID: id, Weight: w, Result: res})
	}
	return voterChecks
}

// memoryLookup is set by server.New() when a DB is available.
// applyMemoryPriorIfEnabled becomes a no-op when nil.
var memoryLookup *service.MemoryPriorLookup

// SetMemoryLookup wires the L4 memory-prior lookup into the package-
// scoped variable used by applyMemoryPriorIfEnabled. Called from
// server.New(); idempotent.
func SetMemoryLookup(lk *service.MemoryPriorLookup) {
	memoryLookup = lk
}

// applyMemoryPriorIfEnabled runs L4: for each finding, look up the
// `user_label` in audit_memories by fingerprint and inherit a
// `memory` check accordingly. Re-votes affected findings.
//
// Batched: one DB round-trip for all fingerprints.
// Nil-safe: returns findings unmodified if memoryLookup isn't set.
func applyMemoryPriorIfEnabled(findings []model.Finding) []model.Finding {
	if memoryLookup == nil || len(findings) == 0 {
		return findings
	}
	labels := lookupMemoryLabels(nonEmptyFingerprints(findings))
	if len(labels) == 0 {
		return findings
	}
	for i := range findings {
		applyMemoryLabel(&findings[i], labels)
	}
	return findings
}

// nonEmptyFingerprints lists the findings' fingerprints, skipping empty ones.
func nonEmptyFingerprints(findings []model.Finding) []string {
	fps := make([]string, 0, len(findings))
	for _, f := range findings {
		fps = appendNonEmpty(fps, f.Fingerprint)
	}
	return fps
}

// lookupMemoryLabels batch-loads the user labels for fps in one round-trip.
// On a lookup error it logs and returns nil, so the caller changes nothing.
func lookupMemoryLabels(fps []string) map[string]string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	labels, err := memoryLookup.LookupLabels(ctx, fps)
	if err != nil {
		log.Printf("[validate.l4] lookup failed (skipping): %v", err)
		return nil
	}
	memoryLookup.LogQueryStats(len(fps), len(labels))
	return labels
}

// memoryVerdict is the check a user label turns into.
type memoryVerdict struct {
	weight float64
	result string
}

// memoryVerdicts maps a user label to its memory check. Any other label is
// ignored.
var memoryVerdicts = map[string]memoryVerdict{
	"fp": {weight: -0.40, result: "inherited_fp"},
	"tp": {weight: 0.40, result: "inherited_tp"},
}

// applyMemoryLabel adds the `memory` check for f's labelled prior, if it has
// one, and re-votes f.
func applyMemoryLabel(f *model.Finding, labels map[string]string) {
	label, ok := labels[f.Fingerprint]
	if !ok {
		return
	}
	v, ok := memoryVerdicts[label]
	if !ok {
		return
	}
	newCheck := map[string]interface{}{
		"id":     "memory",
		"result": v.result,
		"weight": v.weight,
		"reason": "exact-fingerprint match against labelled prior finding",
		"extras": map[string]interface{}{"label": label},
	}
	if f.Validation == nil {
		f.Validation = newValidationSeed(*f)
	}
	replaceCheckAndRevote(f, "memory", newCheck)
}

func deduplicateStrings(ss []string) []string {
	seen := make(map[string]bool, len(ss))
	result := make([]string, 0, len(ss))
	for _, s := range ss {
		if !seen[s] {
			seen[s] = true
			result = append(result, s)
		}
	}
	return result
}

// crossAgentKey builds a dedup key independent of agent type.
//
// Two-key dedup: we collapse on (lowercased title, file, line) for
// the existing exact-match case AND on (CWE category, file, line) so
// near-duplicate titles like "Hardcoded credentials detected" vs
// "Hardcoded API key detected" — emitted by separate detectors at the
// same site — collapse into one finding. Category is the canonical
// identifier (CWE-798 vs CWE-321 etc.); same-category-same-line is
// almost always the same underlying issue.
func crossAgentKey(f model.Finding) string {
	title := strings.ToLower(strings.TrimSpace(f.Title))
	cat := strings.TrimSpace(f.Category)
	// When category is set, use it as the primary discriminant — title
	// drift across detectors no longer prevents dedup. Related CWE ids
	// are folded to their taxonomy family (feature 0058 R5b) so e.g.
	// CWE-22 and CWE-73 at the same site reconcile to one finding.
	if cat != "" {
		return fmt.Sprintf("cat:%s|%s|%d", canonicalCWEGroup(cat), f.FilePath, f.LineStart)
	}
	return fmt.Sprintf("%s|%s|%d", title, f.FilePath, f.LineStart)
}

// crossAgentPrefers reports whether the challenger should displace the current
// keeper of a cross-agent key. A deterministic (skill) row outranks an `llm`
// row at equal-or-lower severity; anything the provenance rule does not settle
// falls through to the detail score, ties going to the first seen.
func crossAgentPrefers(challenger, incumbent model.Finding, challengerScore, incumbentScore int) bool {
	{
		if d := deterministicPreference(challenger, incumbent); d != 0 {
			return d > 0
		}
	}
	if challengerScore != incumbentScore {
		return challengerScore > incumbentScore
	}
	// Feature 0079 D1. Everything above is unchanged; this only decides what
	// used to be decided by ARRIVAL ORDER.
	//
	// The old rule ended `return challengerScore > incumbentScore`, false on a
	// tie, so the first row to reach the map kept the key -- and that order is
	// the interleaving of concurrent agent goroutines into one channel. Measured
	// consequence: helpers.ts:138 flipped 4-2 across six runs of the same image
	// between two xss rows scoring 53-53, and three findings produced THREE
	// different winners across the six permutations of one set.
	//
	// That matters beyond the flip itself: generateFingerprint hashes the title,
	// so whichever row survives determines the run's cross-audit identity.
	//
	// This lands BEFORE the key changes in the rest of 0079 because each of them
	// manufactures collisions that do not exist today; without a total order,
	// every new collision would be resolved by coin flip.
	if !stableTieBreakEnabled() {
		return false
	}
	return tieBreakKey(challenger) < tieBreakKey(incumbent)
}

// stableTieBreakEnabled gates the deterministic tie-break.
// VULTURE_DEDUP_STABLE_TIEBREAK=false restores, exactly, the pre-0079
// first-seen-wins behaviour: an equal-score challenger never displaces the
// incumbent. Read at merge time so the switch stays flippable.
func stableTieBreakEnabled() bool {
	if v := strings.TrimSpace(os.Getenv("VULTURE_DEDUP_STABLE_TIEBREAK")); v != "" {
		return config.EnvTruthy("VULTURE_DEDUP_STABLE_TIEBREAK")
	}
	return true
}

// tieBreakKey is a deterministic total order over findings, used only when the
// detail scores are equal.
//
// Every component is CONTENT, so the order is stable across processes, machines
// and runs. Deliberately excluded: model.Finding.ID, which is itself
// order-dependent -- the agent hashes the accumulation index into it
// (audit_runner.py `raw = f"{audit_id}:{title}:{file_path}:{index}"`, fed by
// `len(skill_findings)` under a nondeterministic as_completed), so keying on it
// would import the very nondeterminism this removes. Also excluded: anything
// address-, hash-seed- or clock-derived.
//
// check_id leads because it is the stable per-detector identity this feature
// makes persistent; where two rows carry one, it decides without consulting the
// free text at all.
func tieBreakKey(f model.Finding) string {
	return f.AgentType + "\x00" + f.CheckID + "\x00" + f.Category + "\x00" + f.Title
}

// deterministicPreference decides a collision on Provenance alone: +1 when the
// challenger wins, -1 when the incumbent does, 0 when provenance does not
// decide and findingDetailScore should.
//
// 0076 D5: a deterministic row outranks an `llm` row at equal-or-lower
// severity. Re-anchoring newly creates these collisions, so the guard ships
// with it. The preference is hard-wired; no switch restores 0075 behaviour.
// Scope is exactly llm-vs-deterministic: det-vs-det (feature 0058 R6) and
// llm-vs-llm merges are left to the detail score, as is any collision
// involving a rollup parent (feature 0045 keeps parents ahead of members).
func deterministicPreference(challenger, incumbent model.Finding) int {
	if challenger.IsRollup != incumbent.IsRollup {
		return 0
	}
	challengerLLM, incumbentLLM := isLLMProvenance(challenger), isLLMProvenance(incumbent)
	if challengerLLM == incumbentLLM {
		return 0
	}
	if challengerLLM {
		return llmSeverityVerdict(challenger, incumbent)
	}
	return -llmSeverityVerdict(incumbent, challenger)
}

// llmSeverityVerdict returns +1 when the `llm` row is strictly more severe
// than the deterministic row it collides with — the one case where 0075's
// behaviour is unchanged — and -1 at equal or lower severity.
func llmSeverityVerdict(llm, deterministic model.Finding) int {
	if severityRank(llm.Severity) > severityRank(deterministic.Severity) {
		return 1
	}
	return -1
}

// isLLMProvenance reports whether a finding was authored by the LLM tier.
// Every other value (including the empty one) counts as deterministic.
//
// The whole `llm*` FAMILY counts, not just the bare tag: the agents promote a
// surviving LLM row to `llm_l5_verified` after the L5 judge
// (agents/shared/shared/validate/__init__.py:191), and on the measured target
// 181 of 710 stored LLM rows carry that tag. Matching only "llm" classified
// those as deterministic, so this guard did not apply to the LLM findings that
// had travelled furthest through validation — the ones most likely to be
// claiming a high severity against a real skill finding.
func isLLMProvenance(f model.Finding) bool {
	return model.TierOf(f.Provenance) == model.TierLLM
}

// findingDetailScore ranks how rich a finding is. Higher = more detail.
func findingDetailScore(f model.Finding) int {
	// Rollup parents always beat their members: a parent represents
	// the consolidated view that the UI should show by default. If we
	// kept a member, the user sees one instance and has no idea
	// there are 50 more. (Feature 0045.)
	if f.IsRollup {
		return 1_000_000
	}
	score := 0
	score += severityRank(f.Severity) * 10
	if len(f.References) > 0 {
		score += len(f.References)
	}
	if f.CodeSnippet != "" {
		score += 3
	}
	if len(f.VerificationHints) > 0 {
		score += 2
	}
	if f.CheckID != "" {
		score++
	}
	return score
}

func severityRank(s model.Severity) int {
	return model.SeverityRank(s)
}

// Cap on the size of the `validation` JSON blob we accept on a
// replace patch (audit issue #17). Defends against a misbehaving
// agent that emits a multi-megabyte validation payload per finding.
// L5 verdict JSON is realistically < 2 KiB.
const maxValidationBytes = 32 * 1024

// findingPatch is one JSON-Patch-like op in an agent's StateDelta.
type findingPatch struct {
	Op    string          `json:"op"`
	Path  string          `json:"path"`
	Value json.RawMessage `json:"value"`
}

func extractDeltaFindings(delta json.RawMessage, auditID string, agentType string, findings *[]model.Finding) {
	var patches []findingPatch
	if json.Unmarshal(delta, &patches) != nil {
		return
	}
	// Build id→index map lazily and KEEP IT FRESH across adds.
	// Issue #18: previously we invalidated to nil on every add op,
	// forcing a full rebuild on the next replace. Now we update
	// incrementally so a mixed add/replace stream is O(N+M), not O(N²).
	var idIndex map[string]int
	for _, p := range patches {
		switch {
		case p.Op == "add" && p.Path == "/findings/-":
			addDeltaFinding(p.Value, auditID, agentType, findings, idIndex)
		case p.Op == "replace" && strings.HasPrefix(p.Path, "/findings/"):
			idIndex = ensureFindingIndex(idIndex, *findings)
			applyValidationReplace(p.Path, p.Value, findings, idIndex)
		}
	}
}

// addDeltaFinding decodes one added finding, gives it this audit's identity,
// appends it, and keeps idIndex (when built) up to date.
func addDeltaFinding(value json.RawMessage, auditID, agentType string, findings *[]model.Finding, idIndex map[string]int) {
	f, ok := agui.DecodeAgentFinding(value)
	if !ok {
		return
	}
	f.AuditID = auditID
	// Feature 0050 BLOCKER #2: unconditional overwrite — a
	// container plugin must not be able to spoof another
	// plugin's identity in its SSE payload.
	f.AgentType = agentType
	f.ID = deltaFindingID(f, auditID, len(*findings))
	f.Fingerprint = deltaFindingFingerprint(f)
	*findings = append(*findings, f)
	if idIndex != nil {
		idIndex[f.ID] = len(*findings) - 1
	}
}

// deltaFindingID returns the id an added finding is stored under. n is the
// number of findings already collected.
func deltaFindingID(f model.Finding, auditID string, n int) string {
	switch {
	case f.IsRollup:
		// V6 (feature 0045): preserve rollup-parent IDs verbatim
		// (SHA-derived, used for cross-audit idempotency).
		return f.ID
	case f.ID == "":
		return generateFindingID(auditID, f.Title, f.FilePath, n)
	default:
		// Namespace plugin-supplied IDs by audit so re-scans don't collide.
		return namespaceFindingID(auditID, f.ID)
	}
}

// deltaFindingFingerprint returns an added finding's fingerprint. A rollup
// parent is keyed as "rollup-parent" instead of by its agent.
func deltaFindingFingerprint(f model.Finding) string {
	kind := f.AgentType
	if f.IsRollup {
		kind = "rollup-parent"
	}
	return generateFingerprint(f.Title, f.FilePath, f.Category, kind)
}

// ensureFindingIndex returns idIndex, building it from findings the first
// time it is needed.
func ensureFindingIndex(idIndex map[string]int, findings []model.Finding) map[string]int {
	if idIndex != nil {
		return idIndex
	}
	idIndex = make(map[string]int, len(findings))
	for i := range findings {
		idIndex[findings[i].ID] = i
	}
	return idIndex
}

// applyValidationReplace handles the L5 streaming patches of the form
// `/findings/<id>/{validation_status|validation_confidence|validation}`.
// Findings not yet in the slice are ignored (the L5 event may arrive
// before the originating finding event in pathological orderings; the
// final result event will reconcile).
func applyValidationReplace(path string, value json.RawMessage, findings *[]model.Finding, idIndex map[string]int) {
	id, field, ok := splitFindingPatchPath(path)
	if !ok {
		return
	}
	i, ok := idIndex[id]
	if !ok {
		return
	}
	if set, ok := validationFieldSetters[field]; ok {
		set(&(*findings)[i], value)
	}
}

// splitFindingPatchPath splits `/findings/<id>/<field>` into id and field.
// It fails when the id is empty or there is no field part.
func splitFindingPatchPath(path string) (id, field string, ok bool) {
	rest := strings.TrimPrefix(path, "/findings/")
	slash := strings.Index(rest, "/")
	if slash <= 0 {
		return "", "", false
	}
	return rest[:slash], rest[slash+1:], true
}

// validationFieldSetters maps a patch field to the code that applies it. A
// value that does not decode leaves the finding as it was.
var validationFieldSetters = map[string]func(f *model.Finding, value json.RawMessage){
	"validation_status":     setValidationStatus,
	"validation_confidence": setValidationConfidence,
	"validation":            setValidationBlob,
}

func setValidationStatus(f *model.Finding, value json.RawMessage) {
	var s string
	if json.Unmarshal(value, &s) == nil {
		f.ValidationStatus = s
	}
}

func setValidationConfidence(f *model.Finding, value json.RawMessage) {
	var c float64
	if json.Unmarshal(value, &c) == nil {
		f.ValidationConfidence = c
	}
}

func setValidationBlob(f *model.Finding, value json.RawMessage) {
	// Issue #17: cap the validation blob so a misbehaving agent
	// can't OOM the backend with a multi-MB payload per finding.
	if len(value) > maxValidationBytes {
		return
	}
	var v map[string]interface{}
	if json.Unmarshal(value, &v) == nil {
		f.Validation = v
	}
}

func extractProveResult(delta json.RawMessage, auditID string, fpLookup map[string]string, results *[]model.ProveResult) {
	var m map[string]json.RawMessage
	if json.Unmarshal(delta, &m) != nil {
		return
	}
	raw, ok := m["proof_result"]
	if !ok {
		return
	}
	var pr struct {
		FindingID      string `json:"finding_id"`
		Status         string `json:"status"`
		Evidence       string `json:"evidence"`
		IterationsUsed int    `json:"iterations_used"`
		StagingURL     string `json:"staging_url"`
	}
	if json.Unmarshal(raw, &pr) != nil {
		return
	}
	idHash := sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%d", auditID, pr.FindingID, len(*results))))
	id := fmt.Sprintf("%x", idHash[:16])
	fp := fpLookup[pr.FindingID]
	*results = append(*results, model.ProveResult{
		ID:             id,
		AuditID:        auditID,
		FindingID:      pr.FindingID,
		Fingerprint:    fp,
		Status:         model.ProveStatus(pr.Status),
		Evidence:       pr.Evidence,
		IterationsUsed: pr.IterationsUsed,
		StagingURL:     pr.StagingURL,
		CreatedAt:      time.Now().UTC(),
	})
}

func (h *StreamHandler) persistResults(audit *model.Audit, source *model.Source, findings []model.Finding, scores map[string]int, proveResults []model.ProveResult) {
	h.persistResultsWithError(audit, source, DrainResult{Findings: findings, Scores: scores, ProveResults: proveResults})
}

// persistResultsWithError records audit state, propagating an
// agent-emitted error so audit.status becomes failed when the agent
// short-circuited (zero findings + ERROR text). Discover-agent
// short-circuits on bad config used to land as status=completed; this
// path now surfaces the failure.
func (h *StreamHandler) persistResultsWithError(audit *model.Audit, source *model.Source, res DrainResult) {
	findings, scores, scanOutcomes := res.Findings, res.Scores, res.ScanOutcomes
	log.Printf("[persist] audit=%s findings=%d scores=%v", audit.ID, len(findings), scores)

	saveFindings(h.auditSvc, audit.ID, findings)
	missing := missingRequestedAgents(audit.Types, res)
	completeAuditWithError(h.auditSvc, audit, findings, scores, res.AgentError, res.DegradedReason, missing)
	// Feature 0064 §6/M3: the run reached a terminal state — revoke its
	// broker token(s) so a leaked token can't keep spending. No-op when the
	// broker is off (revoker nil / run had no minted tokens).
	if h.brokerRevoker != nil {
		h.brokerRevoker.RevokeRun(audit.ID)
	}
	dispatchWebhook(h.webhookSvc, audit, findings, scores)
	backfillAndSaveProve(h.proveSvc, findings, res.ProveResults, audit.ID)
	storeMemoriesAndLineage(h, audit, source, findings, scanOutcomes)

	if h.pipelineSvc != nil {
		if err := h.pipelineSvc.AdvanceStage(audit.ID, audit.Status); err != nil {
			log.Printf("[persist] advance pipeline stage: %v", err)
		}
	}

	cleanupRunDir(source, audit)
}

// RunPipelineStage runs agents for a pipeline-created audit in the background.
// Satisfies service.PipelineRunner. Feature 0071 collapsed this onto the single
// dispatch path — the old dedicated variant lacked the OwaspCoverage carry-over
// and had no panic guard.
func (h *StreamHandler) RunPipelineStage(auditID string) {
	h.DispatchAudit(auditID)
}

func consumeEventsNoSSE(eventCh <-chan *model.AgUIEvent, auditID string) ([]model.Finding, map[string]int, []model.ProveResult) {
	// nopSink, never nil: EventSink is an interface, so a nil would panic on the
	// first Send rather than being skipped by a nil check.
	return drainEventChannel(eventCh, auditID, nopSink{})
}

func saveFindings(svc service.AuditService, auditID string, findings []model.Finding) {
	if len(findings) == 0 {
		return
	}
	if err := svc.SaveFindings(auditID, findings); err != nil {
		log.Printf("[persist] save findings error: %v", err)
	} else {
		log.Printf("[persist] saved %d findings to DB", len(findings))
	}
}

// missingRequestedAgents returns the agent types this audit asked for that
// produced no result snapshot, in the order requested.
//
// Stated over the OUTCOME rather than over each skip site, deliberately.
// Dispatch has at least five ways to drop a requested agent without raising an
// error:
//
//   - dispatchLegacy: the type names an agent with no URL configured;
//   - dispatchViaRouter: source staging failed;
//   - dispatchViaRouter: the type produced no router target while others did —
//     not even logged;
//   - runOwaspMapping: OWASP unconfigured, which sends an agentUnavailable
//     NOTICE that deliberately lacks the "ERROR:" prefix collectErrorText needs;
//   - an agent dispatched that died before emitting its snapshot.
//
// Every one of them used to persist as `completed` with an empty
// degraded_reason. Measured live: audit 914bd27a requested cwe and the SAST
// plugin, the plugin was skipped because the staging root was root-owned, and the record
// read completed / scores {"cwe":16} / no reason. The requested detector never
// ran and nothing said so — a false all-clear for everything it would have
// caught.
//
// A per-site check would have to be repeated at every future `continue`. This
// one cannot be bypassed, because it asks the only question that matters: did
// the detector the caller asked for actually report?
//
// An empty Types list is the documented "default scan" — the router chooses the
// set, so there is no per-agent contract to violate.
//
// "Did not run" is judged on FOUR signals, not just the snapshot: an agent
// counts as having reported if it sent a result snapshot, or carries a score,
// or contributed a finding, or ended its own run with agent_end status
// "completed". A snapshot-only test was too strict and wrongly failed an agent
// whose findings and score were both present — and it would have re-failed the
// rescued-delta path (an agent that streamed findings then died before its
// snapshot), whose whole purpose is to salvage that work. A genuinely skipped
// agent contributes none of the four, which is exactly what makes the
// disjunction safe: it is narrow enough to still catch every skip path and wide
// enough never to accuse an agent that did something.
//
// The fourth exists for prove, which reports verdicts on OTHER agents'
// findings: no snapshot, no score, no finding of its own. Without it every
// prove audit failed as "did not run: prove", including runs that verified
// findings. A completed agent_end is sent only at the end of a run the agent
// finished; no skip path above produces one, and an agent that dies mid-run
// never sends it. A "skipped" or "failed" status does not count.
func missingRequestedAgents(requested []string, res DrainResult) []string {
	if len(requested) == 0 {
		return nil
	}
	contributed := reportedAgents(res)
	var missing []string
	seen := make(map[string]bool, len(requested))
	for _, t := range requested {
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		if !contributed[t] {
			missing = append(missing, t)
		}
	}
	return missing
}

// reportedAgents is every agent carrying any of missingRequestedAgents' four
// signals.
func reportedAgents(res DrainResult) map[string]bool {
	contributed := make(map[string]bool, len(res.ScanOutcomes)+len(res.Scores)+len(res.Finished))
	for at := range res.ScanOutcomes {
		contributed[at] = true
	}
	for at := range res.Scores {
		contributed[at] = true
	}
	for at := range res.Finished {
		contributed[at] = true
	}
	for _, f := range res.Findings {
		if f.AgentType != "" {
			contributed[f.AgentType] = true
		}
	}
	return contributed
}

// completeAuditWithError records final state. When agentError is
// non-empty AND no findings landed, the audit is marked failed with
// the error captured in degraded_reason. This surfaces silent-failure
// modes such as the discover-agent rejecting an invalid config.
func completeAuditWithError(
	svc service.AuditService,
	audit *model.Audit,
	findings []model.Finding,
	scores map[string]int,
	agentError string,
	degradedReason string,
	missingAgents []string,
) {
	now := time.Now().UTC()
	audit.CompletedAt = &now
	audit.Scores = scores
	audit.Findings = findings
	if audit.CancelReason != "" {
		// Feature 0080. Deliberately FIRST, and deliberately not gated on
		// len(findings) == 0: a cancel arriving after some findings have streamed
		// is still a cancel, and the old ordering would have called that
		// `completed` with a partial score that looks authoritative.
		//
		// Status stays within the closed, formally verified set
		// (verification/isabelle/Pipeline_State.thy declares exactly
		// AuditCompleted | AuditFailed) -- the cancel fact lives in its own
		// column instead, so no terminal-state consumer needs to learn a fifth
		// value. Scores are dropped for the same reason a partial score is
		// misleading; the findings already streamed are kept.
		audit.Status = model.AuditStatusFailed
		audit.Scores = nil
		log.Printf("[persist] audit=%s marked FAILED (cancelled): %s", audit.ID, audit.CancelReason)
	} else if agentError != "" && len(findings) == 0 {
		audit.Status = model.AuditStatusFailed
		audit.DegradedReason = agentError
		log.Printf("[persist] audit=%s marked FAILED: %s", audit.ID, agentError)
	} else if len(missingAgents) > 0 {
		// A requested agent that never reported means the audit's coverage is
		// not the coverage that was asked for, and a scan reporting completion
		// it did not earn is the worst failure mode this tool has.
		//
		// Deliberately NOT gated on len(findings) == 0, for the same reason the
		// cancel branch above is not: the agents that DID run produce findings,
		// and the old ordering called that `completed` with a score that looks
		// authoritative for a detector set that never ran.
		//
		// Findings and scores are KEPT. The verdict is about completeness, not
		// about the evidence — discarding real findings would make the honest
		// answer more expensive than the dishonest one, which is how a guard
		// ends up switched off. The score map's key set is itself the record of
		// which agents reported.
		audit.Status = model.AuditStatusFailed
		reason := "requested agents did not run: " + strings.Join(missingAgents, ", ")
		if degradedReason != "" {
			reason += "; " + degradedReason
		}
		audit.DegradedReason = reason
		log.Printf("[persist] audit=%s marked FAILED (incomplete coverage): %s", audit.ID, reason)
	} else {
		audit.Status = model.AuditStatusCompleted
		// Feature 0070 P5 (A.3): a COMPLETED audit can still have lost a phase.
		// Deliberately outside the branch above — that one requires zero
		// findings, and skill findings always survive an LLM failure, which is
		// exactly why the loss used to vanish once the stream closed. Never
		// overwrite a reason already set.
		if audit.DegradedReason == "" && degradedReason != "" {
			audit.DegradedReason = degradedReason
			log.Printf("[persist] audit=%s completed DEGRADED: %s", audit.ID, degradedReason)
		} else {
			log.Printf("[persist] audit=%s marked completed", audit.ID)
		}
	}
	if err := svc.Update(audit); err != nil {
		log.Printf("[persist] update audit error: %v", err)
	}
}

func dispatchWebhook(svc service.WebhookService, audit *model.Audit, findings []model.Finding, scores map[string]int) {
	if svc == nil || audit.WebhookURL == "" {
		return
	}
	payload := &model.WebhookPayload{
		AuditID:       audit.ID,
		Status:        string(audit.Status),
		FindingsCount: len(findings),
		Scores:        scores,
		CompletedAt:   *audit.CompletedAt,
	}
	svc.DeliverAsync(audit.ID, audit.WebhookURL, payload)
}

func backfillAndSaveProve(proveSvc service.ProveService, findings []model.Finding, proveResults []model.ProveResult, auditID string) {
	if len(proveResults) == 0 {
		return
	}
	backfillProveFingerprints(findings, proveResults)
	if proveSvc == nil {
		return
	}
	if err := proveSvc.SaveResults(proveResults); err != nil {
		log.Printf("[persist] save prove results error: %v", err)
	} else {
		log.Printf("[persist] saved %d prove results to DB", len(proveResults))
	}
}

func backfillProveFingerprints(findings []model.Finding, proveResults []model.ProveResult) {
	fpMap := map[string]string{}
	for _, f := range findings {
		if f.ID != "" && f.Fingerprint != "" {
			fpMap[f.ID] = f.Fingerprint
		}
	}
	for i := range proveResults {
		if proveResults[i].Fingerprint == "" {
			proveResults[i].Fingerprint = fpMap[proveResults[i].FindingID]
		}
	}
}

// cleanupRunDir removes a per-run source directory after audit completion.
// Gated by VULTURE_CLEANUP_RUN_DIRS=true so local dev keeps sources for debugging.
// Only removes directories whose path contains "run-" as a safety guard.
func cleanupRunDir(source *model.Source, audit *model.Audit) {
	if source == nil || os.Getenv("VULTURE_CLEANUP_RUN_DIRS") != "true" {
		return
	}
	runDir := service.SourceRunDir(
		filepath.Join(os.TempDir(), "vulture-sources"),
		source.ID, audit.ID,
	)
	if !strings.Contains(runDir, "run-") {
		return
	}
	if err := os.RemoveAll(runDir); err != nil {
		log.Printf("[cleanup] remove run dir %s: %v", runDir, err)
	}
}

// hasWorkToRecord reports whether this run has anything to persist.
//
// FEATURE 0091. The guard used to be `len(findings) == 0`, which was right
// while a scan could only ever CREATE lineage from what it reported. It is now
// wrong in the one case that matters most: a scan that finds nothing still
// carries scope and the agent's evidence answers, and it is precisely the scan
// on which closure decisions are due. Dropping it here meant the backend
// asked for evidence, the agent read the files and answered, and the reply was
// discarded — silently, and only on clean scans, so a target that was actually
// fixed would keep its rows open forever and a row whose code was still there
// would never record `confirmed_by_evidence`.
func hasWorkToRecord(findings []model.Finding, scanOutcomes map[string]*model.ScanResult) bool {
	return len(findings) > 0 || len(scanOutcomes) > 0
}

func storeMemoriesAndLineage(h *StreamHandler, audit *model.Audit, source *model.Source,
	findings []model.Finding, scanOutcomes map[string]*model.ScanResult) {
	if !hasWorkToRecord(findings, scanOutcomes) {
		return
	}
	sourcePath := ""
	if source != nil {
		sourcePath = source.Path
	}
	go func() {
		if h.memorySvc != nil {
			if err := h.memorySvc.StoreFindingsAsMemories(audit.ID, sourcePath, findings); err != nil {
				log.Printf("store memories: %v", err)
			}
		}
		if h.lineageSvc == nil || source == nil {
			return
		}
		recordLineageOutcomes(h.lineageSvc, audit, source, findings, scanOutcomes)
	}()
}

// recordLineageOutcomes runs one closure pass per agent that actually ran.
//
// The per-agent split is the point (S17): fix detection must run only for the
// agent types this scan dispatched, or shrinking the agent set would close
// every row belonging to the agents that were dropped. Each pass carries that
// agent's own result — its scope and its evidence — so one agent's degraded
// LLM phase cannot suppress, or licence, closures for another.
//
// An agent with no recorded outcome (it never sent a snapshot, or predates
// 0091) falls back to an empty ScanResult, i.e. UNKNOWN scope: deterministic
// closure still applies, LLM-tier closure does not.
// agentsThatSpoke groups findings by agent and adds an empty entry for every
// agent that sent a result but no findings. That second half matters: an agent
// can report ZERO findings and still carry scope and evidence, and dropping it
// would leave its rows unexamined — silently, and only on the clean scans.
func agentsThatSpoke(findings []model.Finding, scanOutcomes map[string]*model.ScanResult) map[string][]model.Finding {
	byAgent := map[string][]model.Finding{}
	for _, f := range findings {
		if f.AgentType != "" {
			byAgent[f.AgentType] = append(byAgent[f.AgentType], f)
		}
	}
	for at := range scanOutcomes {
		if _, ok := byAgent[at]; !ok {
			byAgent[at] = nil
		}
	}
	return byAgent
}

func recordLineageOutcomes(svc service.LineageService, audit *model.Audit, source *model.Source,
	findings []model.Finding, scanOutcomes map[string]*model.ScanResult) {
	byAgent := agentsThatSpoke(findings, scanOutcomes)
	mapping := runComplianceMapping(scanOutcomes)
	for at, agentFindings := range byAgent {
		result := scanOutcomes[at]
		if reason := lineageSkipReason(at); reason != "" {
			log.Printf("[lineage] agent=%s skipped: %s", at, reason)
			continue
		}
		if result == nil {
			// This agent contributed findings but never sent a result
			// snapshot, so it was killed, cancelled or crashed and what we
			// hold is the partial delta rescue. An agent that COMPLETED
			// always leaves a snapshot, even a pre-0091 one — so the two are
			// distinguishable here, and only this one must be barred from
			// closing rows on its silence. Its rescued findings were
			// labelled with the rest, so their sightings carry the mapping.
			result = &model.ScanResult{NoResultSnapshot: true, ComplianceMapping: mapping}
		}
		result.Findings = agentFindings
		if err := svc.RecordScanOutcome(audit, source, at, result); err != nil {
			log.Printf("process lineage agent=%s: %v", at, err)
		}
	}
}

// lineageSkipReason names why an agent must not reach the lineage pass at
// all, or "" when it must (feature 0096 §5, I3, I4, M1): a MAPPER agent owns
// no lineage, in any mode. In mapping mode it carries zero findings by
// design, so its silence proves nothing; in legacy mode (a pre-0096 agent
// under version skew) its copy rows are persisted as findings, in their
// legacy shape, but they restate the CWE rows' own sightings — a lineage row
// for a copy would be a second identity for one weakness, and a copy's
// absence (its CWE stage failed, or dedup moved it) would close it. So no
// mapper result creates, re-sights or closes a lineage row, whatever it
// carries; the OWASP rows a pre-0096 backend wrote are left as they were.
func lineageSkipReason(agentType string) string {
	if agentregistry.IsMapper(agentType) {
		return "mapper agents do not own lineage (0096)"
	}
	return ""
}

// runComplianceMapping returns the run's compliance mapping, which the drain
// stamps on every agent's outcome, or nil.
func runComplianceMapping(scanOutcomes map[string]*model.ScanResult) *model.ComplianceMapping {
	for _, r := range scanOutcomes {
		if r != nil && r.ComplianceMapping != nil {
			return r.ComplianceMapping
		}
	}
	return nil
}

// pendingLineageChecks builds the per-agent `lineage_checks_requested` block.
// Nil-safe on every dependency: a run with no lineage service, or no source,
// simply asks for nothing and every LLM-tier row is left untouched — which is
// the conservative outcome, never a closure.
func (h *StreamHandler) pendingLineageChecks(source *model.Source, auditTypes []string) map[string]*model.LineageChecksRequest {
	if h.lineageSvc == nil || source == nil || len(auditTypes) == 0 {
		return nil
	}
	checks := h.lineageSvc.PendingChecks(source, auditTypes)
	for at, req := range checks {
		log.Printf("[lineage] agent=%s lineage_checks_requested rows=%d", at, len(req.Rows))
	}
	return checks
}

func (h *StreamHandler) loadPriorFindings(sourcePath string, auditTypes []string, limit int) map[string][]model.PriorFinding {
	if h.memorySvc == nil {
		return nil
	}
	if limit <= 0 {
		limit = 50
	}

	memoriesByAgent, err := h.memorySvc.ListByCodebasePathMulti(sourcePath, auditTypes, limit)
	if err != nil {
		log.Printf("[stream] loadPriorFindings multi error: %v", err)
		return nil
	}

	result := make(map[string][]model.PriorFinding, len(memoriesByAgent))
	for at, memories := range memoriesByAgent {
		prior := make([]model.PriorFinding, 0, len(memories))
		for _, m := range memories {
			// Feature 0091 §8. A memory the scanner has already closed must
			// leave the prior-findings block, because that block carries
			// "skip known issues, report NEW findings only". Left in, a fixed
			// finding is suppressed on every later scan: it can never be
			// re-reported and therefore never regress — permanently invisible.
			//
			// Only `resolved` is dropped. `false_positive` and
			// `accepted_risk` deliberately STAY (S13): a human dismissed
			// those, and the point of showing them to the model is to stop it
			// re-reporting them.
			if m.RemediationStatus == "resolved" {
				continue
			}
			pf := model.PriorFinding{
				ID:                m.ID,
				AgentType:         m.AgentType,
				Title:             m.Title,
				Severity:          string(m.Severity),
				Category:          m.Category,
				Description:       m.Content,
				FilePath:          firstOrEmpty(m.FilePaths),
				RemediationStatus: m.RemediationStatus,
				ConfidenceScore:   m.ConfidenceScore,
				CreatedAt:         m.CreatedAt.Format(time.RFC3339),
				CheckID:           m.FindingType,
			}
			prior = append(prior, pf)
		}
		result[at] = prior
	}
	return result
}

// priorFindingsLimit returns the max prior findings to load per agent.
// Configurable via VULTURE_PRIOR_FINDINGS_LIMIT env var (default 50).
// Python agents auto-scale via _resolve_context_limits() based on model context.
// Suggested values: small models (<=32K) → 25, medium (<=200K) → 50, large → 100.
func priorFindingsLimit() int {
	if v := os.Getenv("VULTURE_PRIOR_FINDINGS_LIMIT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return 50
}

// auditRequestsFresh reports whether the audit config opts this run out of the
// prior-findings memory (`{"fresh": true}`). A "fresh" scan loads NO prior
// findings, so the LLM phase isn't steered by — and the L4 voter doesn't
// inherit labels from — earlier audits of the same source. Intended for
// critical test runs and new-model evaluation, where prior findings must not
// bias or mask the result. Absent / false / malformed / non-bool config keeps
// memory ON (the default). Deterministic skills + signatures are unaffected
// either way (they never consult prior findings).
func auditRequestsFresh(cfg json.RawMessage) bool {
	if len(cfg) == 0 {
		return false
	}
	var probe struct {
		Fresh bool `json:"fresh"`
	}
	if err := json.Unmarshal(cfg, &probe); err != nil {
		return false
	}
	return probe.Fresh
}

func firstOrEmpty(ss []string) string {
	if len(ss) > 0 {
		return ss[0]
	}
	return ""
}

func extractStreamAuditID(path string) string {
	prefix := "/api/audits/"
	rest := strings.TrimPrefix(path, prefix)
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) == 0 {
		return ""
	}
	return parts[0]
}

// CancelRun stops a dispatched audit. Feature 0080.
//
// The defect it closes: `vulture scan` submits and exits without opening an SSE
// stream, VULTURE_AUDIT_AUTODISPATCH starts the run in the background, and the
// run was started on a bare context.Background() — uncancellable. A Ctrl-C'd
// scan was measured running 71 further minutes and persisting 394 findings with
// no client attached, because nothing in the process held a handle to it.
//
// Cancelling closes the run context, which closes the outbound agent requests
// (built with http.NewRequestWithContext), which trips each agent's already
// proven 0061 `_cancellable_stream` teardown. No new agent-side code is needed.
//
// Self-gating on method and identity, following CreateStreamToken: /api/audits/
// is registered WITHOUT RequireWrite (unlike /api/audits), so a mutating
// sub-path must check for itself rather than relying on the mux.
func (h *StreamHandler) CancelRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/audits/")
	auditID := strings.TrimSuffix(path, "/cancel")
	if auditID == "" || auditID == path {
		writeError(w, http.StatusBadRequest, "audit id required")
		return
	}

	// Resolution order matters: report 404 for an id we have never seen and 409
	// for one that has already finished, so a client can tell "wrong id" from
	// "too late". Both are read through the audit service, which accepts either
	// id spelling, before touching the registry.
	audit := h.getAuditEitherSpelling(auditID)
	if audit == nil {
		writeError(w, http.StatusNotFound, "audit not found")
		return
	}
	if audit.Status == model.AuditStatusCompleted || audit.Status == model.AuditStatusFailed {
		writeError(w, http.StatusConflict, "audit already finished")
		return
	}

	reason := cancelReasonFor(r)
	// The registry resolves either id spelling via canonicalRunKey: generateID()
	// returns 32 undashed hex chars while Postgres renders the same id dashed, so
	// every SPA client holds the dashed form. Keying on the raw string once made
	// the stream handler mark a LIVE audit as failed (broadcaster.go:415-432).
	effective, did, found := h.runs.Cancel(auditID, reason)
	if !found {
		// The row exists and is non-terminal but no run is registered here: this
		// replica does not own it. Not an error the caller can fix, and NOT a
		// reason to rewrite the row — that is the orphan-mislabel landmine.
		writeError(w, http.StatusConflict, "run is not owned by this instance")
		return
	}
	log.Printf("0080 audit-trail: cancel audit=%s reason=%q first=%t", auditID, effective, did)
	writeJSON(w, http.StatusAccepted, map[string]interface{}{
		"audit_id":      auditID,
		"cancel_reason": effective,
		"already":       !did,
	})
}

// getAuditEitherSpelling resolves an audit by id in EITHER spelling.
//
// One audit legitimately has two string forms: generateID() returns 32 undashed
// hex chars -- what POST /api/audits returns and what SQLite stores verbatim --
// while Postgres keeps it in a `uuid` column and renders it back DASHED, so
// every client that read the audit from the API holds the dashed form.
//
// Postgres accepts either spelling natively; SQLite compares strings, so a
// dashed lookup misses. Without this the cancel endpoint 404s for every SPA
// client on the default dev/native backend while working on Postgres -- exactly
// the cross-store divergence class this project has been bitten by before.
// The registry already solves the same problem with canonicalRunKey.
func (h *StreamHandler) getAuditEitherSpelling(auditID string) *model.Audit {
	if a, err := h.auditSvc.Get(auditID); err == nil && a != nil {
		return a
	}
	if alt := canonicalRunKey(auditID); alt != auditID {
		if a, err := h.auditSvc.Get(alt); err == nil && a != nil {
			return a
		}
	}
	return nil
}

// cancelReasonFor builds the recorded reason, naming the principal when one is
// known so the audit trail says WHO stopped the run.
func cancelReasonFor(r *http.Request) string {
	if u := getUserFromContext(r); u != nil && u.Email != "" {
		return "cancelled by " + u.Email
	}
	return "cancelled by client request"
}
