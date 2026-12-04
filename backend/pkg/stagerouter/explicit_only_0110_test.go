package stagerouter

import (
	"testing"

	"github.com/vulture/backend/pkg/pluginregistry"
)

// Feature 0110 D3: an explicit-only agent (cbom) is opt-in on every path.
// A request that names no types walks every enabled plugin, and must still
// leave cbom out; a request that names cbom must route it.

func explicitOnlyFixture() Router {
	caps := []pluginregistry.Capability{{Phase: "scan", Emits: []string{"finding"}}}
	reg := &fakeRegistry{plugins: []pluginregistry.Plugin{
		mkPlugin("chaos", true, caps),
		mkPlugin("cbom", true, caps),
	}}
	agents := mkAgents("chaos", "http://chaos")
	agents["cbom"] = mkAgents("cbom", "http://cbom")["cbom"]
	return New(reg, agents)
}

func routedNames(t *testing.T, r Router, req RouteRequest) []string {
	t.Helper()
	out, err := r.Route(req)
	if err != nil {
		t.Fatalf("Route err: %v", err)
	}
	names := make([]string, 0, len(out))
	for _, d := range out {
		names = append(names, d.PluginName)
	}
	return names
}

func TestRoute0110_NoTypesSkipsExplicitOnly(t *testing.T) {
	got := routedNames(t, explicitOnlyFixture(), RouteRequest{Stage: StageScan})
	if len(got) != 1 || got[0] != "chaos" {
		t.Fatalf("no requested types: got %v, want [chaos] (cbom is explicit-only)", got)
	}
}

func TestRoute0110_NamedExplicitOnlyRoutes(t *testing.T) {
	got := routedNames(t, explicitOnlyFixture(), RouteRequest{Stage: StageScan, RequestedTypes: []string{"cbom"}})
	if len(got) != 1 || got[0] != "cbom" {
		t.Fatalf("cbom named: got %v, want [cbom]", got)
	}
}

func TestRoute0110_NamedWithOthersRoutesBoth(t *testing.T) {
	got := routedNames(t, explicitOnlyFixture(), RouteRequest{Stage: StageScan, RequestedTypes: []string{"chaos", "cbom"}})
	if len(got) != 2 {
		t.Fatalf("chaos+cbom named: got %v, want both", got)
	}
}
