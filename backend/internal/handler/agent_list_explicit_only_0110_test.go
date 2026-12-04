package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/vulture/backend/internal/config"
	"github.com/vulture/backend/pkg/agentregistry"
	"github.com/vulture/backend/pkg/pluginregistry"
)

// Feature 0110 §5.1 / §10.7: "/api/agents adds `explicit_only: true` to
// `AgentInfo`", and cbom keeps `Optional: true` "so /api/agents keeps its
// 'optional' badge". Every other agent leaves the key out (or false).
//
// The body is decoded as raw JSON on purpose: the test pins the wire key the
// frontend reads, not a Go field name.

// listAgents0110 runs GET /api/agents over every registry agent (empty URLs,
// so the health probe is a fast "unknown") plus one enabled external plugin.
func listAgents0110(t *testing.T) map[string]map[string]any {
	t.Helper()
	agents := make(map[string]config.AgentConfig, len(agentregistry.AllAgents))
	for _, a := range agentregistry.AllAgents {
		agents[a.Type] = config.AgentConfig{Name: a.Name, Type: a.Type}
	}
	h := NewAgentHandler(agents)
	h.SetPluginRegistry(fakePluginReg{plugins: []pluginregistry.Plugin{
		mkPlugin("semgrep", "Semgrep (bundled)", true),
	}}, func(pluginregistry.Plugin) string { return "" })

	w := httptest.NewRecorder()
	h.List(w, httptest.NewRequest(http.MethodGet, "/api/agents", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/agents = %d, want 200", w.Code)
	}
	var rows []map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
		t.Fatalf("decode /api/agents: %v", err)
	}
	byType := make(map[string]map[string]any, len(rows))
	for _, r := range rows {
		typ, _ := r["type"].(string)
		byType[typ] = r
	}
	return byType
}

func TestAgentsListCBOMExplicitOnly_0110(t *testing.T) {
	rows := listAgents0110(t)
	cbom, ok := rows["cbom"]
	if !ok {
		t.Fatalf("/api/agents has no cbom row: %v", rows)
	}
	if v, ok := cbom["explicit_only"].(bool); !ok || !v {
		t.Errorf("cbom explicit_only = %v (present=%v), want true", cbom["explicit_only"], ok)
	}
	// "Optional: true as well, so /api/agents keeps its 'optional' badge".
	if v, ok := cbom["optional"].(bool); !ok || !v {
		t.Errorf("cbom optional = %v, want true", cbom["optional"])
	}
}

// Only explicit-only agents carry the key as true: the rest omit it (the
// AgentInfo omitempty convention, as `optional` does) or send false. External
// plugins never carry it.
func TestAgentsListExplicitOnlyOnlyForExplicitOnlyAgents_0110(t *testing.T) {
	rows := listAgents0110(t)
	if _, ok := rows["semgrep"]; !ok {
		t.Fatal("the enabled plugin is missing, so its explicit_only check would be vacuous")
	}
	for typ, r := range rows {
		want := false
		if e, ok := findRegistryEntry0110(typ); ok {
			want = e.ExplicitOnly
		}
		got, _ := r["explicit_only"].(bool)
		if got != want {
			t.Errorf("%s explicit_only = %v, want %v", typ, r["explicit_only"], want)
		}
	}
}

func findRegistryEntry0110(typ string) (agentregistry.AgentRegistryEntry, bool) {
	for _, a := range agentregistry.AllAgents {
		if a.Type == typ {
			return a, true
		}
	}
	return agentregistry.AgentRegistryEntry{}, false
}
