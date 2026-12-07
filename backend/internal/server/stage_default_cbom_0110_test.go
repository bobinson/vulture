package server

import (
	"os"
	"regexp"
	"slices"
	"testing"

	"github.com/vulture/backend/internal/config"
	"github.com/vulture/backend/pkg/pluginregistry"
	"github.com/vulture/backend/pkg/stagerouter"
)

// Feature 0110 §5.1 / §10.7: the stage-router default (server.go, the
// registerPipelineRoutes defaultScanTypes provider) excludes cbom. The
// provider is a closure, so the test runs the same composition over a
// registry holding every in-tree agent as a virtual plugin (as production
// does), and pins that server.go still composes it that way.

type virtualReg0110 struct{ plugins []pluginregistry.Plugin }

func (r virtualReg0110) All() []pluginregistry.Plugin { return r.plugins }
func (r virtualReg0110) Enabled() []pluginregistry.Plugin {
	out := make([]pluginregistry.Plugin, 0, len(r.plugins))
	for _, p := range r.plugins {
		if p.Enabled {
			out = append(out, p)
		}
	}
	return out
}
func (r virtualReg0110) ByName(name string) (pluginregistry.Plugin, bool) {
	for _, p := range r.plugins {
		if p.Name() == name {
			return p, true
		}
	}
	return pluginregistry.Plugin{}, false
}

func TestStageRouterDefaultExcludesCBOM_0110(t *testing.T) {
	reg := virtualReg0110{plugins: pluginregistry.AllVirtualPlugins()}
	if _, ok := reg.ByName("cbom"); !ok {
		t.Fatal("no virtual plugin for cbom, so the exclusion check would be vacuous")
	}
	got := stagerouter.DefaultScanAgentTypes(reg, config.ScanAgentTypes())
	if slices.Contains(got, "cbom") {
		t.Errorf("stage-router default scan types = %v; must not contain cbom", got)
	}
	if !slices.Contains(got, "cwe") {
		t.Errorf("stage-router default scan types = %v; lost the default scanner cwe", got)
	}
}

var defaultScanTypesRe0110 = regexp.MustCompile(`stagerouter\.DefaultScanAgentTypes\([^)]*config\.ScanAgentTypes\(\)\s*\)`)

func TestStageRouterDefaultComposition_0110(t *testing.T) {
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatalf("read server.go: %v", err)
	}
	if !defaultScanTypesRe0110.Match(src) {
		t.Error("server.go no longer builds the pipeline default as " +
			"stagerouter.DefaultScanAgentTypes(reg, config.ScanAgentTypes()); " +
			"re-check that the new default still leaves explicit-only agents out")
	}
}
