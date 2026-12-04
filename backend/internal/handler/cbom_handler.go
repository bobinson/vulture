package handler

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"slices"

	"github.com/vulture/backend/internal/agui"
	"github.com/vulture/backend/internal/model"
	"github.com/vulture/backend/internal/service"
	"github.com/vulture/backend/pkg/cbomcsv"
)

// Feature 0110 §5.12 (D7, D17): GET /api/audits/{id}/cbom serves the CBOM
// document stored for the audit, as is or (?format=csv) rendered by
// pkg/cbomcsv. Routed from auditDetailRouter, so it has the authorization of
// GET /api/audits/{id}.

// cbomFormatCSV is the one `format` value besides none.
const cbomFormatCSV = "csv"

// The 404 reasons, curated literals (CWE-209): a stored value is mapped onto
// one of these, never echoed.
const (
	cbomReasonNotRequested   = "not_requested"
	cbomReasonNotBuilt       = "not_built"
	cbomReasonDroppedForSize = "dropped_for_size"
	cbomReasonNotStored      = docNotStored
)

// GetCBOM answers GET /api/audits/{id}/cbom[?format=csv].
func (h *AuditHandler) GetCBOM(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	if !cbomFormatOK(format) {
		writeError(w, http.StatusBadRequest, "unsupported format: leave it out for CycloneDX JSON, or use csv")
		return
	}
	doc, ok := h.cbomDocument(w, r, extractAuditID(r.URL.Path, "/api/audits/"))
	if !ok {
		return
	}
	if format == cbomFormatCSV {
		writeCbomCSV(w, r, doc)
		return
	}
	w.Header().Set("Content-Type", cbomMediaType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(doc.Body)
}

// cbomFormatOK reports whether format is one /cbom serves: none or csv.
func cbomFormatOK(format string) bool {
	return format == "" || format == cbomFormatCSV
}

// cbomDocument loads the audit and its CBOM document. When either is missing
// or the store fails it writes the answer and returns false.
func (h *AuditHandler) cbomDocument(w http.ResponseWriter, r *http.Request, id string) (*model.AuditDocument, bool) {
	audit, err := h.svc.Get(id)
	if err != nil {
		writeAuditLookupError(w, r, err)
		return nil, false
	}
	doc, err := h.svc.GetDocument(audit.ID, agui.CbomAgentType, cbomDocumentKind)
	if errors.Is(err, service.ErrNotFound) {
		writeNoCbomDocument(w, cbomMissingReason(audit))
		return nil, false
	}
	if err != nil {
		writeInternalError(w, r, "get cbom document", err)
		return nil, false
	}
	return doc, true
}

// writeAuditLookupError answers a failed audit lookup as GET /api/audits/{id}.
func writeAuditLookupError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, service.ErrNotFound) {
		writeError(w, http.StatusNotFound, "audit not found")
		return
	}
	writeInternalError(w, r, "get audit", err)
}

// cbomMissingReason says why an audit has no CBOM document: cbom was not
// requested; the agent dropped it for size or its save failed, as the stored
// readiness block records; or else it was never built (a failed or partial
// run, or a result frame that never arrived).
func cbomMissingReason(audit *model.Audit) string {
	if !slices.Contains(audit.Types, agui.CbomAgentType) {
		return cbomReasonNotRequested
	}
	var block struct {
		Document string `json:"document"`
	}
	_ = json.Unmarshal(audit.PQCReadiness, &block)
	switch block.Document {
	case cbomReasonDroppedForSize, cbomReasonNotStored:
		return block.Document
	}
	return cbomReasonNotBuilt
}

// writeCbomCSV renders the document with cbomcsv (D7) before writing any
// header, so a document it cannot read is a 500, never a half-written 200.
// The file name uses the stored audit id, not the request path.
func writeCbomCSV(w http.ResponseWriter, r *http.Request, doc *model.AuditDocument) {
	var buf bytes.Buffer
	if err := cbomcsv.Write(&buf, doc.Body); err != nil {
		writeInternalError(w, r, "render cbom csv", err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="vulture-cbom-`+doc.AuditID+`.csv"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}
