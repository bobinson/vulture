package stagerouter

import (
	"reflect"
	"testing"

	"github.com/vulture/backend/internal/model"
	"github.com/vulture/backend/pkg/pluginregistry"
)

// These tests pin what matchCapability returns for every stage and
// every branch, so the function can be split up without changing
// what it does.

func pluginWithTier(tier string) *pluginregistry.Plugin {
	p := &pluginregistry.Plugin{}
	p.Manifest.Trust.Tier = tier
	return p
}

func TestMatchCapability_Characterization(t *testing.T) {
	cweFinding := model.PriorFinding{ID: "a", Category: "CWE-79"}
	checkFinding := model.PriorFinding{ID: "b", Category: "other", CheckID: "sql.inject"}
	otherFinding := model.PriorFinding{ID: "c", Category: "CWE-1"}
	all := []model.PriorFinding{cweFinding, checkFinding, otherFinding}

	inTree := pluginWithTier(pluginregistry.TierInTree)
	thirdParty := pluginWithTier(pluginregistry.TierUserSupplied)

	cases := []struct {
		name   string
		req    RouteRequest
		p      *pluginregistry.Plugin
		c      pluginregistry.Capability
		want   []model.PriorFinding
		wantOK bool
	}{
		{"scan any language", RouteRequest{Stage: StageScan, Languages: []string{"go"}}, thirdParty,
			pluginregistry.Capability{}, nil, true},
		{"scan language overlap", RouteRequest{Stage: StageScan, Languages: []string{"go"}}, thirdParty,
			pluginregistry.Capability{Languages: []string{"py", "go"}}, nil, true},
		{"scan no overlap", RouteRequest{Stage: StageScan, Languages: []string{"go"}}, thirdParty,
			pluginregistry.Capability{Languages: []string{"py"}}, nil, false},
		{"scan no request languages", RouteRequest{Stage: StageScan}, thirdParty,
			pluginregistry.Capability{Languages: []string{"py"}}, nil, false},
		{"discover any stack", RouteRequest{Stage: StageDiscover, TechStacks: []string{"x"}}, thirdParty,
			pluginregistry.Capability{}, nil, true},
		{"discover cold request", RouteRequest{Stage: StageDiscover}, thirdParty,
			pluginregistry.Capability{TechStacks: []string{"x"}}, nil, true},
		{"discover overlap", RouteRequest{Stage: StageDiscover, TechStacks: []string{"x"}}, thirdParty,
			pluginregistry.Capability{TechStacks: []string{"x"}}, nil, true},
		{"discover no overlap", RouteRequest{Stage: StageDiscover, TechStacks: []string{"y"}}, thirdParty,
			pluginregistry.Capability{TechStacks: []string{"x"}}, nil, false},
		{"prove catch-all in-tree", RouteRequest{Stage: StageProve, PriorFindings: all}, inTree,
			pluginregistry.Capability{}, all, true},
		{"prove catch-all in-tree empty prefix", RouteRequest{Stage: StageProve, PriorFindings: all}, inTree,
			pluginregistry.Capability{MatchesCheckIDPrefix: []string{""}}, all, true},
		{"prove catch-all in-tree no findings", RouteRequest{Stage: StageProve}, inTree,
			pluginregistry.Capability{}, nil, true},
		{"prove catch-all third party", RouteRequest{Stage: StageProve, PriorFindings: all}, thirdParty,
			pluginregistry.Capability{}, nil, false},
		{"prove cwe match", RouteRequest{Stage: StageProve, PriorFindings: all}, thirdParty,
			pluginregistry.Capability{MatchesCWE: []string{"CWE-79"}}, []model.PriorFinding{cweFinding}, true},
		{"prove prefix match", RouteRequest{Stage: StageProve, PriorFindings: all}, thirdParty,
			pluginregistry.Capability{MatchesCheckIDPrefix: []string{"sql."}}, []model.PriorFinding{checkFinding}, true},
		{"prove cwe or prefix", RouteRequest{Stage: StageProve, PriorFindings: all}, inTree,
			pluginregistry.Capability{MatchesCWE: []string{"CWE-79"}, MatchesCheckIDPrefix: []string{"sql."}},
			[]model.PriorFinding{cweFinding, checkFinding}, true},
		{"prove no match", RouteRequest{Stage: StageProve, PriorFindings: all}, inTree,
			pluginregistry.Capability{MatchesCWE: []string{"CWE-89"}}, nil, false},
		{"prove no findings", RouteRequest{Stage: StageProve}, inTree,
			pluginregistry.Capability{MatchesCWE: []string{"CWE-89"}}, nil, false},
		{"validate on", RouteRequest{Stage: StageValidate, ValidateEnabled: true}, thirdParty,
			pluginregistry.Capability{}, nil, true},
		{"validate off", RouteRequest{Stage: StageValidate}, thirdParty,
			pluginregistry.Capability{}, nil, false},
		{"unknown stage", RouteRequest{Stage: Stage("other"), ValidateEnabled: true}, inTree,
			pluginregistry.Capability{}, nil, false},
		{"empty stage", RouteRequest{}, inTree,
			pluginregistry.Capability{}, nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.c
			got, ok := matchCapability(&tc.req, tc.p, &c, nil)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %#v, want %#v", got, tc.want)
			}
		})
	}
}

// The in-tree catch-all hands back the request's own slice, not a copy.
func TestMatchCapability_CatchAllReturnsSameSlice(t *testing.T) {
	findings := []model.PriorFinding{{ID: "a"}, {ID: "b"}}
	req := &RouteRequest{Stage: StageProve, PriorFindings: findings}
	got, ok := matchCapability(req, pluginWithTier(pluginregistry.TierInTree), &pluginregistry.Capability{}, nil)
	if !ok || len(got) != 2 || &got[0] != &findings[0] {
		t.Fatalf("catch-all should return the request slice itself")
	}
}
