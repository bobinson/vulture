// Package agentregistry holds the canonical list of in-tree agents.
//
// Feature 0047 introduced the `vulture-plugin/1.0` contract spec
// (`docs/spec/plugin-v1/contract.md`). Feature 0048 introduced the
// runtime plugin registry under `pkg/pluginregistry/` for discovering
// external plugins; that package imports this one to synthesise virtual
// manifests for the in-tree agents. This file remains the canonical
// source for the existing 10 in-tree agents. New agents added here
// MUST also produce a conformant manifest (see
// `docs/spec/plugin-v1/examples/in-tree-cwe.toml`).
package agentregistry

import "strings"

// AgentRegistryEntry defines a single agent type in the central registry.
type AgentRegistryEntry struct {
	Type        string // e.g. "chaos"
	Name        string // e.g. "Chaos Engineering"
	DefaultPort string // e.g. "28001"
	DirName     string // agents/ subdirectory, e.g. "chaos_engineering"
	Module      string // uvicorn module, e.g. "chaos_agent.main:app"
	INIKey      string // config.ini [ports] key, e.g. "agent_chaos"

	// Optional agents are excluded from ScanAgentTypes(), the default
	// scan set used when the operator doesn't pass --types. They still
	// appear in AllScanAgentTypes() and on /api/agents so users can
	// discover them and opt-in via the CLI flag or the frontend
	// selector. Use this flag for niche / domain-specific scanners
	// (e.g. avionics-only DO-178C) where running by default would add
	// noise for users outside that domain.
	Optional bool

	// Kind is "" for a scanner (it reads the tree and reports findings) or
	// KindMapper for an agent that only relabels other agents' findings
	// (feature 0096 §5). A mapper owns no lineage: in every mode — mapping
	// or legacy copies — the backend keeps it out of lineage entirely, so
	// its silence (or its copies) can never create, reopen or close a row.
	Kind string

	// ExplicitOnly agents run only when named (--types cbom, or ticked in
	// the UI): they are left out of both ScanAgentTypes() and
	// AllScanAgentTypes() (feature 0110 D3). A registry property, not an
	// environment flag. ExplicitOnly implies Optional, so /api/agents keeps
	// its "optional" badge.
	ExplicitOnly bool

	// Offline marks a type that `vulture check` runs offline: its engine is
	// listed in agents/shared/shared/offline/engines.py (feature 0108 §5.1).
	Offline bool

	// OfflineGate is the offline engine's default gate, the engine file's
	// default_gate ("" = alert-only).
	OfflineGate string
}

// MaxAgentFrameBytes is the largest single SSE frame the backend reads from
// an agent (feature 0110 §5.11). The agent proxy sizes its scanner buffer
// from it, and the CBOM document budget is checked against it.
const MaxAgentFrameBytes = 16 << 20

// KindMapper marks a registry entry as a mapper rather than a scanner.
const KindMapper = "mapper"

// AllAgents is the central registry of all agent types.
// Adding a new agent requires only appending one entry here.
var AllAgents = []AgentRegistryEntry{
	{Type: "chaos", Name: "Chaos Engineering", DefaultPort: "28001", DirName: "chaos_engineering", Module: "chaos_agent.main:app", INIKey: "agent_chaos"},
	// Feature 0063: OWASP is a deferred MAPPER (it categorizes CWE findings
	// onto the OWASP Top 10), not a detector. It is Optional so it never runs
	// concurrently with CWE in the default scan set; the backend runs it after
	// the scan phase, feeding it the CWE findings. It stays launched, listed
	// (AllScanAgentTypes / /api/agents), and selectable.
	{Type: "owasp", Name: "OWASP", DefaultPort: "28002", DirName: "owasp", Module: "owasp_agent.main:app", INIKey: "agent_owasp", Optional: true, Kind: KindMapper},
	{Type: "soc2", Name: "SOC2", DefaultPort: "28003", DirName: "soc2", Module: "soc2_agent.main:app", INIKey: "agent_soc2"},
	{Type: "cwe", Name: "CWE", DefaultPort: "28004", DirName: "cwe", Module: "cwe_agent.main:app", INIKey: "agent_cwe", Offline: true, OfflineGate: "high"},
	{Type: "prove", Name: "Prove", DefaultPort: "28005", DirName: "prove", Module: "prove_agent.main:app", INIKey: "agent_prove"},
	{Type: "xss", Name: "XSS Scanner", DefaultPort: "28006", DirName: "xss", Module: "xss_agent.main:app", INIKey: "agent_xss"},
	{Type: "ssdf", Name: "NIST SSDF v1.1", DefaultPort: "28007", DirName: "ssdf", Module: "ssdf_agent.main:app", INIKey: "agent_ssdf"},
	{Type: "discover", Name: "Endpoint Discover", DefaultPort: "28008", DirName: "discover", Module: "discover_agent.main:app", INIKey: "agent_discover"},
	// Avionics-only — opt-in via --types do178c (CLI) or the frontend selector.
	{Type: "do178c", Name: "DO-178C Compliance Auditor", DefaultPort: "28009", DirName: "do178c", Module: "do178c_agent.main:app", INIKey: "agent_do178c", Optional: true},
	{Type: "asvs", Name: "ASVS Compliance Auditor", DefaultPort: "28010", DirName: "asvs", Module: "asvs_agent.main:app", INIKey: "agent_asvs"},
	// Feature 0110: cryptography inventory with post-quantum readiness. Opt-in
	// on every path (ExplicitOnly); 28011 is the opengrep plugin's port.
	{Type: "cbom", Name: "CBOM (PQC readiness)", DefaultPort: "28012", DirName: "cbom", Module: "cbom_agent.main:app", INIKey: "agent_cbom", Optional: true, ExplicitOnly: true, Offline: true},
}

// ScanAgentTypes returns the default scan agent set: every registry
// entry that isn't a pipeline stage (prove/discover) and isn't
// flagged Optional. This is what runs when the user invokes a scan
// without an explicit --types list.
//
// Optional agents (e.g. do178c) are intentionally excluded from this
// set so the default flow doesn't dispatch domain-specific scanners
// outside their target audience. Use AllScanAgentTypes() for the
// "everything available" view.
func ScanAgentTypes() []string {
	return collectTypes(func(a AgentRegistryEntry) bool { return !a.Optional })
}

// AllScanAgentTypes returns every scan-capable agent including those
// flagged Optional. Pipeline stages (prove/discover) are still
// excluded — they aren't scanners — and so are ExplicitOnly agents, which
// the CLI help text and the frontend selector list through
// ExplicitOnlyAgentTypes() instead.
func AllScanAgentTypes() []string {
	return collectTypes(func(AgentRegistryEntry) bool { return true })
}

// ExplicitOnlyAgentTypes returns the agents that run only when named
// (feature 0110 D3). The slice is a fresh copy owned by the caller.
func ExplicitOnlyAgentTypes() []string {
	var types []string
	for _, a := range AllAgents {
		if a.ExplicitOnly {
			types = append(types, a.Type)
		}
	}
	return types
}

// collectTypes returns the scanner types (no pipeline stage, no
// explicit-only agent) that keep accepts, in registry order.
func collectTypes(keep func(AgentRegistryEntry) bool) []string {
	types := make([]string, 0, len(AllAgents))
	for _, a := range AllAgents {
		if isScanner(a) && keep(a) {
			types = append(types, a.Type)
		}
	}
	return types
}

// isScanner reports whether a belongs in a scan set: not a pipeline stage
// (prove/discover) and not explicit-only.
func isScanner(a AgentRegistryEntry) bool {
	return !isStage(a.Type) && !a.ExplicitOnly
}

// isStage reports a pipeline stage (prove/discover): an agent that works from
// a target URL, not from a source tree.
func isStage(agentType string) bool {
	return agentType == "prove" || agentType == "discover"
}

// NeedsSource reports whether agentType reads a source tree, so an audit
// naming it needs a source (feature 0110). Every agent does but the pipeline
// stages; an unknown type (a plugin) reads the tree too.
func NeedsSource(agentType string) bool {
	return !isStage(agentType)
}

// IsMapper reports whether agentType is a registered mapper agent. An unknown
// type — a plugin, say — is a scanner, which is the reading that keeps its
// lineage exactly as it was.
func IsMapper(agentType string) bool {
	a, ok := find(agentType)
	return ok && a.Kind == KindMapper
}

// IsInTree reports whether agentType names a registered in-tree agent. The
// match is exact: "CWE" and "cwe " are not "cwe".
func IsInTree(agentType string) bool {
	_, ok := find(agentType)
	return ok
}

// find returns the registry entry for agentType.
func find(agentType string) (AgentRegistryEntry, bool) {
	for _, a := range AllAgents {
		if a.Type == agentType {
			return a, true
		}
	}
	return AgentRegistryEntry{}, false
}

// EnvPortKey returns the env var name for the agent's port, e.g. "VULTURE_AGENT_CHAOS_PORT".
func (e AgentRegistryEntry) EnvPortKey() string {
	return "VULTURE_AGENT_" + strings.ToUpper(e.Type) + "_PORT"
}

// EnvURLKey returns the env var name for the agent's URL, e.g. "VULTURE_AGENT_CHAOS_URL".
func (e AgentRegistryEntry) EnvURLKey() string {
	return "VULTURE_AGENT_" + strings.ToUpper(e.Type) + "_URL"
}

// DefaultHost returns the docker-compose service hostname, e.g. "agent-chaos".
func (e AgentRegistryEntry) DefaultHost() string {
	return "agent-" + e.Type
}
