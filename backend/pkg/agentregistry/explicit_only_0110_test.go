package agentregistry

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// frameLiteralRe matches a 16 MiB size written as a literal.
var frameLiteralRe = regexp.MustCompile(`16\s*\*\s*1024\s*\*\s*1024|16\s*<<\s*20|16777216`)

// Feature 0110 §5.1 / D3: the cbom agent is opt-in on every path. It runs only
// when named (--types cbom, or ticked in the UI), never by a default scan.

// wantCBOM is the registry entry §5.1 fixes field by field.
var wantCBOM = AgentRegistryEntry{
	Type:         "cbom",
	Name:         "CBOM (PQC readiness)",
	DefaultPort:  "28012",
	DirName:      "cbom",
	Module:       "cbom_agent.main:app",
	INIKey:       "agent_cbom",
	Optional:     true,
	ExplicitOnly: true,
}

func TestCBOMRegistryEntry_0110(t *testing.T) {
	got, ok := find("cbom")
	if !ok {
		t.Fatal("no registry entry for cbom")
	}
	// Field by field, not ==: a later non-comparable field must not stop
	// this frozen test from compiling.
	fields := []struct{ name, got, want string }{
		{"Type", got.Type, wantCBOM.Type},
		{"Name", got.Name, wantCBOM.Name},
		{"DefaultPort", got.DefaultPort, wantCBOM.DefaultPort},
		{"DirName", got.DirName, wantCBOM.DirName},
		{"Module", got.Module, wantCBOM.Module},
		{"INIKey", got.INIKey, wantCBOM.INIKey},
		{"Kind", got.Kind, wantCBOM.Kind},
	}
	for _, f := range fields {
		if f.got != f.want {
			t.Errorf("cbom %s = %q, want %q", f.name, f.got, f.want)
		}
	}
	if got.Optional != wantCBOM.Optional || got.ExplicitOnly != wantCBOM.ExplicitOnly {
		t.Errorf("cbom Optional=%v ExplicitOnly=%v, want both true", got.Optional, got.ExplicitOnly)
	}
	if !IsInTree("cbom") {
		t.Error("IsInTree(cbom) = false")
	}
	if IsMapper("cbom") {
		t.Error("cbom is a scanner, not a mapper")
	}
}

// ExplicitOnly implies Optional, so /api/agents keeps its "optional" badge.
func TestExplicitOnlyImpliesOptional_0110(t *testing.T) {
	for _, a := range AllAgents {
		if a.ExplicitOnly && !a.Optional {
			t.Errorf("%s: ExplicitOnly without Optional", a.Type)
		}
	}
}

// Neither default set, nor the "everything available" set, carries an
// explicit-only agent; the opt-in agents keep their old places.
func TestScanSetsExcludeExplicitOnly_0110(t *testing.T) {
	cases := []struct {
		name    string
		fn      func() []string
		absent  []string
		present []string
	}{
		{"ScanAgentTypes", ScanAgentTypes, []string{"cbom", "prove", "discover", "do178c", "owasp"}, []string{"cwe", "chaos", "soc2", "xss", "ssdf", "asvs"}},
		{"AllScanAgentTypes", AllScanAgentTypes, []string{"cbom", "prove", "discover"}, []string{"cwe", "chaos", "soc2", "xss", "ssdf", "asvs", "owasp", "do178c"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.fn()
			for _, a := range tc.absent {
				if slices.Contains(got, a) {
					t.Errorf("%s() = %v; must not contain %q", tc.name, got, a)
				}
			}
			for _, p := range tc.present {
				if !slices.Contains(got, p) {
					t.Errorf("%s() = %v; must still contain %q", tc.name, got, p)
				}
			}
		})
	}
}

// Every explicit-only registry entry is left out of both scan sets, whatever
// its name: the rule is the field, not a hand list of types.
func TestNoExplicitOnlyEntryInAnyScanSet_0110(t *testing.T) {
	scan, all := ScanAgentTypes(), AllScanAgentTypes()
	for _, a := range AllAgents {
		if !a.ExplicitOnly {
			continue
		}
		if slices.Contains(scan, a.Type) || slices.Contains(all, a.Type) {
			t.Errorf("explicit-only %q appears in a scan set (scan=%v all=%v)", a.Type, scan, all)
		}
	}
}

func TestExplicitOnlyAgentTypes_0110(t *testing.T) {
	got := ExplicitOnlyAgentTypes()
	var want []string
	for _, a := range AllAgents {
		if a.ExplicitOnly {
			want = append(want, a.Type)
		}
	}
	if !sameSet(got, want) || len(got) != len(want) {
		t.Errorf("ExplicitOnlyAgentTypes() = %v, want the registry's ExplicitOnly set %v", got, want)
	}
	if !slices.Contains(got, "cbom") {
		t.Errorf("ExplicitOnlyAgentTypes() = %v; must contain cbom", got)
	}
	for _, notExplicit := range []string{"cwe", "owasp", "do178c", "prove", "discover"} {
		if slices.Contains(got, notExplicit) {
			t.Errorf("ExplicitOnlyAgentTypes() = %v; %q is not explicit-only", got, notExplicit)
		}
	}
}

// The returned slice belongs to the caller: changing it must not change the
// registry's answer next time.
func TestExplicitOnlyAgentTypes_ReturnsCopy_0110(t *testing.T) {
	first := ExplicitOnlyAgentTypes()
	if len(first) == 0 {
		t.Fatal("ExplicitOnlyAgentTypes() is empty")
	}
	first[0] = "mutated"
	if second := ExplicitOnlyAgentTypes(); slices.Contains(second, "mutated") {
		t.Errorf("ExplicitOnlyAgentTypes() shares storage with a previous result: %v", second)
	}
}

// §5.11: the 16 MB frame ceiling becomes a named constant.
func TestMaxAgentFrameBytes_0110(t *testing.T) {
	const want = 16 << 20
	if MaxAgentFrameBytes != want {
		t.Errorf("MaxAgentFrameBytes = %d, want %d", MaxAgentFrameBytes, want)
	}
}

// §5.11: "That literal becomes a named constant ... used at the same place
// (no behaviour change)". The proxy's SSE scanner buffer must be sized from
// the constant, so the Python budget test that reads the constant reads the
// value the backend really enforces.
func TestAgentProxyUsesMaxAgentFrameBytes_0110(t *testing.T) {
	path := filepath.Join(repoRoot(t), "backend", "internal", "service", "agent_proxy_service.go")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	src := string(b)
	if !strings.Contains(src, "agentregistry.MaxAgentFrameBytes") {
		t.Error("agent_proxy_service.go does not use agentregistry.MaxAgentFrameBytes")
	}
	// Code lines only (comments may still say "16MB"): no scanner buffer
	// sized by a literal.
	for _, line := range strings.Split(src, "\n") {
		code, _, _ := strings.Cut(line, "//")
		if strings.Contains(code, "scanner.Buffer(") && frameLiteralRe.MatchString(code) {
			t.Errorf("agent_proxy_service.go sizes a scanner with a literal: %q", strings.TrimSpace(line))
		}
	}
}

// Ports stay unique across the registry and the bundled plugins (§5.1:
// 28011 is the opengrep plugin's, so cbom takes 28012).
func TestRegistryPortsUnique_0110(t *testing.T) {
	seen := map[string]string{}
	for _, a := range AllAgents {
		if prev, dup := seen[a.DefaultPort]; dup {
			t.Errorf("port %s used by %s and %s", a.DefaultPort, prev, a.Type)
		}
		seen[a.DefaultPort] = a.Type
	}
	ports := pluginPorts(t)
	if len(ports) == 0 {
		t.Fatal("no plugins/*/plugin.toml port found, so this check would be vacuous")
	}
	for _, p := range ports {
		if who, clash := seen[p]; clash {
			t.Errorf("registry agent %s uses port %s, which a bundled plugin declares", who, p)
		}
	}
}
