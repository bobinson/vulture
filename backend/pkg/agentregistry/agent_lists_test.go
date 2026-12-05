package agentregistry

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Feature 0110 §6 (D2) mechanical guard. Every hand-written list below held
// every registry agent on develop before 0110 (checked against that tree), so
// a new agent missing from one of them is a real omission, not old drift.
// Lists that already named a subset of the registry (e.g. test_fleet_llm_tier3's
// SCAN_AGENTS) are left to the §6 review. So are the frontend AGENT_TYPES,
// AGENT_DESC_KEYS and locale keys (they leave out prove, and some discover);
// only EXPLICIT_ONLY_AGENT_TYPES is guarded there, as §6 names it.

// repoRoot is the repository root, three levels above this package.
func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("repo root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "backend", "go.mod")); err != nil {
		t.Fatalf("repo root %s has no backend/go.mod: %v", root, err)
	}
	return root
}

func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(b)
}

var pluginPortRe = regexp.MustCompile(`(?m)^\s*port\s*=\s*(\d+)`)

// pluginPorts lists the ports the bundled plugins declare in plugin.toml.
func pluginPorts(t *testing.T) []string {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(repoRoot(t), "plugins", "*", "plugin.toml"))
	if err != nil {
		t.Fatalf("glob plugins: %v", err)
	}
	var ports []string
	for _, m := range matches {
		b, err := os.ReadFile(m)
		if err != nil {
			t.Fatalf("read %s: %v", m, err)
		}
		for _, sm := range pluginPortRe.FindAllStringSubmatch(string(b), -1) {
			ports = append(ports, sm[1])
		}
	}
	return ports
}

// listCheck is one hand-written list: a file and, per registry entry, the
// regular expression that must match somewhere in it.
type listCheck struct {
	file    string
	pattern func(a AgentRegistryEntry) string
}

func modulePackage(a AgentRegistryEntry) string {
	return strings.SplitN(a.Module, ".", 2)[0]
}

var everyAgentLists = []listCheck{
	{"config.ini.example", func(a AgentRegistryEntry) string {
		return `(?m)^` + regexp.QuoteMeta(a.INIKey) + `\s*=\s*` + a.DefaultPort + `\s*$`
	}},
	{"docker-compose.yml", func(a AgentRegistryEntry) string { // backend env
		return regexp.QuoteMeta(a.EnvURLKey() + "=http://" + a.DefaultHost() + ":${" + a.EnvPortKey() + ":-" + a.DefaultPort + "}")
	}},
	{"docker-compose.yml", func(a AgentRegistryEntry) string { // service block
		return `(?m)^  ` + regexp.QuoteMeta(a.DefaultHost()) + `:\s*$`
	}},
	{"docker-compose.yml", func(a AgentRegistryEntry) string { // backend depends_on
		return `(?m)^      ` + regexp.QuoteMeta(a.DefaultHost()) + `:\s*\n\s+condition: service_healthy`
	}},
	{"docker-compose.yml", func(a AgentRegistryEntry) string { // cache volume
		return `(?m)^  ` + regexp.QuoteMeta(a.DefaultHost()) + `-cache:`
	}},
	{"Makefile", func(a AgentRegistryEntry) string {
		return `(?m)^\s*cd agents/` + regexp.QuoteMeta(a.DirName) + ` && .*pytest tests/unit/`
	}},
	{"Makefile", func(a AgentRegistryEntry) string {
		return `(?m)^\s*cd agents/` + regexp.QuoteMeta(a.DirName) + ` && .*pytest tests/e2e/`
	}},
	{"agents/ruff.toml", func(a AgentRegistryEntry) string {
		return `(?s)known-first-party\s*=\s*\[[^\]]*"` + regexp.QuoteMeta(modulePackage(a)) + `"`
	}},
	{"scripts/build-docker.sh", func(a AgentRegistryEntry) string {
		return `\b` + regexp.QuoteMeta(a.DefaultHost()) + `\b`
	}},
	{"scripts/mode-b-smoke.sh", func(a AgentRegistryEntry) string {
		return `(?m)^` + regexp.QuoteMeta(a.EnvPortKey()) + `=` + a.DefaultPort + `\s*$`
	}},
	{"scripts/dev/restart_agent.sh", func(a AgentRegistryEntry) string {
		return `\b` + regexp.QuoteMeta(a.Type) + ` ` + a.DefaultPort + `\b`
	}},
	{"README.md", func(a AgentRegistryEntry) string {
		return "`" + regexp.QuoteMeta(a.EnvURLKey()) + "`\\s*\\|\\s*`http://" + regexp.QuoteMeta(a.DefaultHost()) + ":" + a.DefaultPort + "`"
	}},
}

func TestEveryRegistryAgentInEveryList_0110(t *testing.T) {
	for _, lc := range everyAgentLists {
		src := readRepoFile(t, lc.file)
		for _, a := range AllAgents {
			re := regexp.MustCompile(lc.pattern(a))
			if !re.MatchString(src) {
				t.Errorf("%s: agent %q missing (pattern %s)", lc.file, a.Type, re)
			}
		}
	}
}

var (
	shellLoopRe   = regexp.MustCompile(`(?m)^\s*for \w+ in ([^;\n]*);\s*do`)
	derivedLoopRe = regexp.MustCompile(`\*/pyproject\.toml`)
)

// The agent loops of the release build and CI are either derived from
// agents/*/pyproject.toml (§6 rows 4-5) or name every registry directory.
// Any literal loop that lists agent directories (it holds "shared") must be
// complete; with no such loop left, the file must glob agents/*/pyproject.toml.
func TestAgentLoopsDerivedOrComplete_0110(t *testing.T) {
	for _, file := range []string{"scripts/build-release.sh", ".github/workflows/ci.yml"} {
		t.Run(file, func(t *testing.T) {
			checkAgentLoop(t, file, readRepoFile(t, file))
		})
	}
}

func checkAgentLoop(t *testing.T, file, src string) {
	t.Helper()
	literal := false
	for _, m := range shellLoopRe.FindAllStringSubmatch(src, -1) {
		words := strings.Fields(m[1])
		if !slices.Contains(words, "shared") {
			continue
		}
		literal = true
		for _, a := range AllAgents {
			if !slices.Contains(words, a.DirName) {
				t.Errorf("%s: agent loop %q misses %q", file, m[1], a.DirName)
			}
		}
	}
	if !literal && !derivedLoopRe.MatchString(src) {
		t.Errorf("%s: no agent loop found (neither a literal list nor derived from */pyproject.toml)", file)
	}
}

// A new agent directory without a registry entry fails, and so does an entry
// without its directory.
func TestAgentDirectoriesMatchRegistry_0110(t *testing.T) {
	root := repoRoot(t)
	manifests, err := filepath.Glob(filepath.Join(root, "agents", "*", "pyproject.toml"))
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	dirs := map[string]bool{}
	for _, m := range manifests {
		dirs[filepath.Base(filepath.Dir(m))] = true
	}
	delete(dirs, "shared")
	known := map[string]bool{}
	for _, a := range AllAgents {
		known[a.DirName] = true
		if !dirs[a.DirName] {
			t.Errorf("registry agent %q: agents/%s/pyproject.toml missing", a.Type, a.DirName)
		}
	}
	for d := range dirs {
		if !known[d] {
			t.Errorf("agents/%s has a pyproject.toml but no registry entry", d)
		}
	}
}

var tsStringRe = regexp.MustCompile(`"([^"]+)"|'([^']+)'`)

// tsConstArray returns the string literals of `export const NAME = [ ... ]`
// (also `new Set([ ... ])`, either quote style).
func tsConstArray(t *testing.T, src, name string) []string {
	t.Helper()
	re := regexp.MustCompile(`(?s)export const ` + regexp.QuoteMeta(name) + `\b[^=]*=\s*(?:new\s+Set\s*(?:<[^>]*>)?\(\s*)?\[(.*?)\]`)
	m := re.FindStringSubmatch(src)
	if m == nil {
		t.Fatalf("constants.ts: no array %s", name)
	}
	var out []string
	for _, sm := range tsStringRe.FindAllStringSubmatch(m[1], -1) {
		out = append(out, sm[1]+sm[2])
	}
	return out
}

func sameSet(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(slices.Compact(x), slices.Compact(y))
}

func TestFrontendExplicitOnlyMatchesRegistry_0110(t *testing.T) {
	src := readRepoFile(t, "frontend/src/lib/constants.ts")
	got := tsConstArray(t, src, "EXPLICIT_ONLY_AGENT_TYPES")
	if want := ExplicitOnlyAgentTypes(); !sameSet(got, want) {
		t.Errorf("EXPLICIT_ONLY_AGENT_TYPES = %v, registry ExplicitOnly set = %v", got, want)
	}
}
