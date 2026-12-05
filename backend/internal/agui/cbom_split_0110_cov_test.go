package agui

import (
	"bytes"
	"encoding/json"
	"testing"
)

// Feature 0110: the cbom payloads splitCbomDocument passes through unchanged.
func TestSplitCbomDocument_PassThrough_0110(t *testing.T) {
	for name, payload := range map[string]string{
		"no document key":                    `{"findings":[],"score":1}`,
		"key text only inside a value":       `{"findings":[],"summary":"no cbom_document here"}`,
		"undecodable payload naming the key": `{"cbom_document": `,
	} {
		snap, doc := splitCbomDocument(CbomAgentType, json.RawMessage(payload))
		if !bytes.Equal(snap, []byte(payload)) || doc != nil {
			t.Errorf("%s: got (%s, %q), want the payload unchanged and no document", name, snap, doc)
		}
	}
}

func TestDocumentOrNil_0110(t *testing.T) {
	for in, want := range map[string]bool{"": false, " ": false, "null": false, " null\n": false, "{}": true} {
		if got := DocumentOrNil(json.RawMessage(in)) != nil; got != want {
			t.Errorf("DocumentOrNil(%q) present = %v, want %v", in, got, want)
		}
	}
}
