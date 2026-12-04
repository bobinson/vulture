package handler

import (
	"encoding/json"
	"log/slog"

	"github.com/vulture/backend/internal/agui"
	"github.com/vulture/backend/internal/model"
)

// Feature 0110 §5.12 (D8, D17): what a run keeps of the CBOM agent's result
// beyond its findings: the pqc_readiness block, stored on the audit row, and
// the CycloneDX document, stored beside the audit and served by
// GET /api/audits/{id}/cbom.

const (
	// cbomDocumentKind is the audit_documents kind of the CBOM document.
	cbomDocumentKind = "cbom"
	// cbomMediaType is how the CBOM document is encoded, and what /cbom serves.
	cbomMediaType = "application/vnd.cyclonedx+json"
	// cbomNotStoredReason is added to degraded_reason when the document could
	// not be saved (F14). A literal: the storage error goes to the log only.
	cbomNotStoredReason = "cbom document not stored"
	// docNotStored is pqc_readiness.document when the save failed.
	docNotStored = "not_stored"
)

// cbomCapture collects, during the drain, the readiness block and the
// document of the result whose backend-assigned agent type is cbom.
type cbomCapture struct {
	readiness json.RawMessage
	document  json.RawMessage
}

// take reads evt and clears its Document, whatever agent sent it, so no sink,
// buffer or history the event reaches keeps the document. Only a cbom result
// snapshot is read; the same keys from any other agent are ignored.
func (c *cbomCapture) take(evt *model.AgUIEvent) {
	doc := evt.Document
	evt.Document = nil
	if !isCbomResult(evt) {
		return
	}
	if d := agui.DocumentOrNil(doc); d != nil {
		c.document = d
	}
	if r := snapshotReadiness(evt.Snapshot); r != nil {
		c.readiness = r
	}
}

// isCbomResult reports whether evt is the result snapshot of the agent the
// backend calls cbom.
func isCbomResult(evt *model.AgUIEvent) bool {
	return evt.Type == model.EventStateSnapshot && evt.AgentType == agui.CbomAgentType
}

// snapshotReadiness returns the pqc_readiness of a result snapshot, or nil.
func snapshotReadiness(snapshot json.RawMessage) json.RawMessage {
	var payload struct {
		PQCReadiness json.RawMessage `json:"pqc_readiness"`
	}
	if json.Unmarshal(snapshot, &payload) != nil {
		return nil
	}
	return agui.DocumentOrNil(payload.PQCReadiness)
}

// storeCbomDocument saves the run's CBOM document, if it sent one, before the
// audit reaches its terminal state. A failed save never fails the audit or
// loses a finding (F14): the cause is logged under the audit id, the
// readiness block says not_stored, and degraded_reason says so.
func (h *StreamHandler) storeCbomDocument(auditID string, res *DrainResult) {
	if res.CbomDocument == nil {
		return
	}
	err := h.auditSvc.SaveDocument(&model.AuditDocument{
		AuditID: auditID, AgentType: agui.CbomAgentType, Kind: cbomDocumentKind,
		ContentType: cbomMediaType, Body: res.CbomDocument,
	})
	res.CbomDocument = nil
	if err == nil {
		return
	}
	slog.Warn("cbom_document_not_stored", "audit_id", auditID, "err", err)
	res.PQCReadiness = withDocumentStatus(res.PQCReadiness, docNotStored)
	res.DegradedReason = joinReasons(res.DegradedReason, cbomNotStoredReason)
}

// withDocumentStatus returns the readiness block with `document` set to
// status and every other key as sent. A missing or unreadable block becomes
// one holding only `document`, so /cbom can still say why there is none.
func withDocumentStatus(readiness json.RawMessage, status string) json.RawMessage {
	block := map[string]json.RawMessage{}
	_ = json.Unmarshal(readiness, &block)
	if block == nil {
		block = map[string]json.RawMessage{}
	}
	block["document"], _ = json.Marshal(status)
	out, _ := json.Marshal(block)
	return out
}

// joinReasons appends reason to an existing degraded reason.
func joinReasons(existing, reason string) string {
	if existing == "" {
		return reason
	}
	return existing + "; " + reason
}

// replaySnapshot is the synthesized result snapshot of one agent on replay.
// The cbom snapshot also carries the stored pqc_readiness, never the document.
func replaySnapshot(agentType string, findings []model.Finding, score int, readiness json.RawMessage) json.RawMessage {
	payload := map[string]interface{}{"findings": findings, "score": score}
	if agentType == agui.CbomAgentType && len(readiness) > 0 {
		payload["pqc_readiness"] = readiness
	}
	out, _ := json.Marshal(payload)
	return out
}
