package agentregistry

// Feature 0108 S6 RED tests: the offline types of `vulture check` and their
// default gates are registry data (design §5.1, decisions P1, audit #12).
//
// The test reads the Python engine registry (agents/shared/shared/offline/
// engines.py) and each listed engine's own file, the way agent_lists_test.go
// reads repository files, so Go and Python cannot drift. Every loop is driven
// by the parsed ENGINES keys, never by OfflineTypes() (a stub returns nil at
// RED) and never by a literal list, so a fast rollback of one engine (its key
// removed, Offline: false) leaves the test green.

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// engines0108Block is the ENGINES dict literal of engines.py.
var engines0108Block = regexp.MustCompile(`(?s)\nENGINES\s*:[^=]*=\s*\{(.*?)\n\}`)

// engines0108Entry is one `"type": "module.path:attribute"` line of it.
var engines0108Entry = regexp.MustCompile(`"([a-z0-9_]+)"\s*:\s*"([A-Za-z0-9_.]+):[A-Za-z0-9_]+"`)

// gate0108Arg is the default_gate argument of an engine file: a quoted
// severity, or None.
var gate0108Arg = regexp.MustCompile(`default_gate\s*=\s*(?:["']([a-z]+)["']|None\b)`)

// parsedEngines0108 returns the ENGINES keys in file order and each key's
// module path.
func parsedEngines0108(t *testing.T) ([]string, map[string]string) {
	t.Helper()
	src := readRepoFile(t, "agents/shared/shared/offline/engines.py")
	block := engines0108Block.FindStringSubmatch(src)
	if block == nil {
		t.Fatal("engines.py has no ENGINES dict literal")
	}
	var keys []string
	modules := map[string]string{}
	for _, m := range engines0108Entry.FindAllStringSubmatch(block[1], -1) {
		keys = append(keys, m[1])
		modules[m[1]] = m[2]
	}
	if len(keys) == 0 {
		t.Fatalf("no ENGINES entry parsed from %q", block[1])
	}
	return keys, modules
}

// entry0108 returns the registry entry of agentType.
func entry0108(t *testing.T, agentType string) AgentRegistryEntry {
	t.Helper()
	for _, a := range AllAgents {
		if a.Type == agentType {
			return a
		}
	}
	t.Fatalf("ENGINES names %q, which has no registry entry", agentType)
	return AgentRegistryEntry{}
}

// engineGate0108 is the default_gate the engine file of agentType sets, ""
// when it sets none or None: agents/<DirName>/<package>/offline_engine.py,
// <package> the first part of the ENGINES module path. A default_gate this
// test cannot read (a constant, an expression) fails the test, so it is never
// read as "".
func engineGate0108(t *testing.T, a AgentRegistryEntry, module string) string {
	t.Helper()
	pkg, _, _ := strings.Cut(module, ".")
	rel := filepath.ToSlash(filepath.Join("agents", a.DirName, pkg, "offline_engine.py"))
	src := readRepoFile(t, rel)
	if m := gate0108Arg.FindStringSubmatch(src); m != nil {
		return m[1]
	}
	if strings.Contains(src, "default_gate") {
		t.Fatalf("%s sets default_gate, but not as a quoted severity or None", rel)
	}
	return ""
}

// The set of OfflineTypes() is the set of ENGINES keys.
func TestOfflineTypesAreTheEngineKeys_0108(t *testing.T) {
	keys, _ := parsedEngines0108(t)
	got := slices.Sorted(slices.Values(OfflineTypes()))
	want := slices.Sorted(slices.Values(keys))
	if !slices.Equal(got, want) {
		t.Fatalf("OfflineTypes() = %v, want the ENGINES keys %v", OfflineTypes(), want)
	}
}

// OfflineTypes() lists the offline entries in registry order, each once.
func TestOfflineTypesInRegistryOrder_0108(t *testing.T) {
	keys, _ := parsedEngines0108(t)
	var want []string
	for _, a := range AllAgents {
		if a.Offline {
			want = append(want, a.Type)
		}
	}
	if len(want) != len(keys) {
		t.Fatalf("%d registry entries are Offline, ENGINES has %d keys %v", len(want), len(keys), keys)
	}
	if got := OfflineTypes(); !slices.Equal(got, want) {
		t.Fatalf("OfflineTypes() = %v, want registry order %v", got, want)
	}
}

// For each ENGINES key: the entry is Offline, and its OfflineGate ==
// DefaultGate == the engine file's default_gate ("" when it sets none).
func TestOfflineGateMatchesTheEngineFile_0108(t *testing.T) {
	keys, modules := parsedEngines0108(t)
	for _, key := range keys {
		t.Run(key, func(t *testing.T) {
			a := entry0108(t, key)
			if !a.Offline {
				t.Fatalf("registry entry %q is not Offline, but ENGINES lists it", key)
			}
			want := engineGate0108(t, a, modules[key])
			if a.OfflineGate != want {
				t.Errorf("OfflineGate = %q, want the engine file's default_gate %q", a.OfflineGate, want)
			}
			if got := DefaultGate(key); got != want {
				t.Errorf("DefaultGate(%q) = %q, want %q", key, got, want)
			}
		})
	}
}

// A type that is not offline, or not in the registry, has no gate; no entry
// that is not Offline carries one. Green at RED (guard).
func TestDefaultGateOfOtherTypesIsEmpty_0108(t *testing.T) {
	for _, a := range AllAgents {
		if a.Offline {
			continue
		}
		if a.OfflineGate != "" {
			t.Errorf("%s is not Offline but has OfflineGate %q", a.Type, a.OfflineGate)
		}
		if got := DefaultGate(a.Type); got != "" {
			t.Errorf("DefaultGate(%q) = %q, want \"\" for a type that is not offline", a.Type, got)
		}
	}
	if got := DefaultGate("no-such-type-0108"); got != "" {
		t.Errorf("DefaultGate of an unknown type = %q, want \"\"", got)
	}
}

// OfflineTypes returns a fresh slice: a caller that changes it does not
// change the next answer.
func TestOfflineTypesIsAFreshCopy_0108(t *testing.T) {
	first := OfflineTypes()
	if len(first) == 0 {
		t.Fatal("OfflineTypes() is empty")
	}
	first[0] = "changed-0108"
	if OfflineTypes()[0] == "changed-0108" {
		t.Fatal("OfflineTypes() shares its backing array with the caller")
	}
}
