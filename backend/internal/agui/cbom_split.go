package agui

import (
	"bytes"
	"encoding/json"
)

// CbomAgentType is the backend-assigned type of the CBOM agent, the one agent
// whose result carries a CycloneDX document (feature 0110 §5.12).
const CbomAgentType = "cbom"

// cbomDocumentKey is the result key the CBOM agent sends its document under.
const cbomDocumentKey = "cbom_document"

// splitCbomDocument moves the CBOM agent's document out of its result
// payload, once, at the source: the snapshot every later reader sees (the
// drain, the frame encoder, the broadcast history, the browser) is the payload
// without `cbom_document`, and the document is returned byte for byte as the
// agent sent it. A JSON null document is returned as nil. Only the
// backend-assigned type cbom is split; every other agent's payload, and a
// cbom payload that does not decode or carries no document, is returned
// unchanged and not re-encoded.
func splitCbomDocument(agentType string, data json.RawMessage) (snapshot, document json.RawMessage) {
	if !mayCarryCbomDocument(agentType, data) {
		return data, nil
	}
	var env map[string]json.RawMessage
	if json.Unmarshal(data, &env) != nil {
		return data, nil
	}
	doc, ok := env[cbomDocumentKey]
	if !ok {
		return data, nil
	}
	delete(env, cbomDocumentKey)
	// Cannot fail: every value was just decoded from valid JSON.
	rest, _ := json.Marshal(env)
	return rest, DocumentOrNil(doc)
}

// mayCarryCbomDocument is the cheap test before any decoding: the agent is
// cbom and the payload names the document key somewhere.
func mayCarryCbomDocument(agentType string, data json.RawMessage) bool {
	return agentType == CbomAgentType && bytes.Contains(data, []byte(cbomDocumentKey))
}

// DocumentOrNil returns raw, or nil when it holds no document (empty or a
// JSON null).
func DocumentOrNil(raw json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	return raw
}
