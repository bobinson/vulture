package handler

import (
	"testing"

	"github.com/vulture/backend/pkg/pluginregistry"
)

// Coverage of the helpers List was split into (feature 0110): a plugin row
// without a display name, a registry wired with no URL resolver, and a
// nameless plugin, which is never listed.
func TestAgentHandlerPluginTargetsEdges_0110(t *testing.T) {
	h := NewAgentHandler(nil)
	h.SetPluginRegistry(fakePluginReg{plugins: []pluginregistry.Plugin{
		mkPlugin("tool", "", true),
		mkPlugin("", "Nameless", true),
	}}, nil)

	got := h.pluginTargets(map[string]bool{})
	if len(got) != 1 {
		t.Fatalf("pluginTargets = %+v, want only the named plugin", got)
	}
	if got[0].url != "" {
		t.Errorf("url = %q, want empty without a resolver", got[0].url)
	}
	if got[0].info.Name != "tool" || got[0].info.ExplicitOnly {
		t.Errorf("info = %+v, want the name as display and no explicit_only", got[0].info)
	}
}

func TestAgentHandlerPluginTargetsWithoutRegistry_0110(t *testing.T) {
	if got := NewAgentHandler(nil).pluginTargets(map[string]bool{}); got != nil {
		t.Errorf("pluginTargets without a registry = %+v, want nil", got)
	}
}
