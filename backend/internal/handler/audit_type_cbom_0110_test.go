package handler

import (
	"testing"

	"github.com/vulture/backend/pkg/pluginregistry"
)

// Feature 0110 §5.1: "A named `cbom` is accepted: `knownAuditTypes` builds the
// valid set from `AllAgents`". Explicit-only means "runs only when named", so
// naming it must never be refused, with or without a plugin registry.

func TestKnownAuditTypesAcceptsCBOM_0110(t *testing.T) {
	regs := map[string]pluginregistry.Registry{
		"nil registry":   nil,
		"empty registry": fakePluginReg{},
	}
	for name, reg := range regs {
		t.Run(name, func(t *testing.T) {
			if !knownAuditTypes(reg)["cbom"] {
				t.Error("knownAuditTypes does not contain cbom")
			}
			if err := validateAuditTypes([]string{"cbom"}, reg); err != nil {
				t.Errorf("validateAuditTypes([cbom]) = %v, want nil", err)
			}
			if err := validateAuditTypes([]string{"cwe", "cbom"}, reg); err != nil {
				t.Errorf("validateAuditTypes([cwe cbom]) = %v, want nil", err)
			}
		})
	}
}
