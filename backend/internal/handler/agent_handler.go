package handler

import (
	"net/http"
	"sync"
	"time"

	"github.com/vulture/backend/internal/config"
	"github.com/vulture/backend/internal/model"
	"github.com/vulture/backend/pkg/agentregistry"
	"github.com/vulture/backend/pkg/pluginregistry"
)

type AgentHandler struct {
	agents   map[string]config.AgentConfig
	readOnly bool
	// G1: when wired, enabled registry plugins (e.g. opengrep) are surfaced in
	// /api/agents alongside the built-in agents. nil-safe — when unset the
	// handler behaves exactly as before (built-ins only).
	reg       pluginregistry.Registry
	pluginURL func(pluginregistry.Plugin) string
}

func NewAgentHandler(agents map[string]config.AgentConfig) *AgentHandler {
	return &AgentHandler{agents: agents}
}

// SetReadOnly enables read-only mode. When true, List returns an empty
// agent list without probing agent health endpoints.
func (h *AgentHandler) SetReadOnly(v bool) { h.readOnly = v }

// SetPluginRegistry makes /api/agents registry-aware (G1): enabled plugins not
// already present as a built-in agent are appended to the listing. urlFor
// resolves a plugin's base URL for the health probe (typically
// stagerouter.NewURLResolver(cfg.Agents).Resolve).
func (h *AgentHandler) SetPluginRegistry(reg pluginregistry.Registry, urlFor func(pluginregistry.Plugin) string) {
	h.reg = reg
	h.pluginURL = urlFor
}

func (h *AgentHandler) List(w http.ResponseWriter, _ *http.Request) {
	if h.readOnly {
		writeJSON(w, http.StatusOK, []model.AgentInfo{})
		return
	}
	// Every probe target — built-in agents PLUS enabled registry plugins (G1)
	// that aren't already built-ins — is health-checked in ONE concurrent wave
	// so /api/agents latency stays ~one 2s timeout, not N.
	targets, builtinTypes := h.builtinTargets()
	targets = append(targets, h.pluginTargets(builtinTypes)...)
	writeJSON(w, http.StatusOK, probeTargets(targets))
}

// agentTarget is one /api/agents row and the base URL its health probe hits.
type agentTarget struct {
	url  string
	info model.AgentInfo
}

// registryFlags indexes the registry by type, so each built-in row reads its
// opt-in flags (Optional, ExplicitOnly) with one lookup.
func registryFlags() map[string]agentregistry.AgentRegistryEntry {
	flags := make(map[string]agentregistry.AgentRegistryEntry, len(agentregistry.AllAgents))
	for _, e := range agentregistry.AllAgents {
		flags[e.Type] = e
	}
	return flags
}

// builtinTargets lists the configured built-in agents. Optional flags opt-in
// agents (the UI badges them); ExplicitOnly flags the agents that run only
// when named (feature 0110), which the UI never preselects.
func (h *AgentHandler) builtinTargets() ([]agentTarget, map[string]bool) {
	flags := registryFlags()
	targets := make([]agentTarget, 0, len(h.agents)+4)
	builtinTypes := make(map[string]bool, len(h.agents))
	for key, a := range h.agents {
		builtinTypes[a.Type] = true
		e := flags[a.Type]
		targets = append(targets, agentTarget{
			url: a.URL,
			info: model.AgentInfo{ID: key, Name: a.Name, Type: a.Type,
				Optional: e.Optional, ExplicitOnly: e.ExplicitOnly},
		})
	}
	return targets, builtinTypes
}

// pluginTargets lists the enabled registry plugins that are not built-ins
// (the registry also carries in-tree agents as virtual plugins, so dedupe by
// type). Without a registry it returns nothing.
func (h *AgentHandler) pluginTargets(builtinTypes map[string]bool) []agentTarget {
	var targets []agentTarget
	for _, p := range h.enabledPlugins() {
		name := p.Name()
		if name == "" || builtinTypes[name] {
			continue
		}
		targets = append(targets, agentTarget{url: h.urlFor(p), info: pluginInfo(p)})
	}
	return targets
}

// enabledPlugins is the registry's enabled set, or nil when no registry is wired.
func (h *AgentHandler) enabledPlugins() []pluginregistry.Plugin {
	if h.reg == nil {
		return nil
	}
	return h.reg.Enabled()
}

// urlFor resolves a plugin's base URL for the health probe ("" when no
// resolver is wired, which probes as "unknown").
func (h *AgentHandler) urlFor(p pluginregistry.Plugin) string {
	if h.pluginURL == nil {
		return ""
	}
	return h.pluginURL(p)
}

// pluginInfo is a plugin's /api/agents row: its display name, else its name.
func pluginInfo(p pluginregistry.Plugin) model.AgentInfo {
	name := p.Name()
	display := p.Manifest.Plugin.DisplayName
	if display == "" {
		display = name
	}
	return model.AgentInfo{ID: name, Name: display, Type: name}
}

// probeTargets health-checks every target concurrently (one goroutine each,
// 2s timeout) and returns the rows in target order with their status.
func probeTargets(targets []agentTarget) []model.AgentInfo {
	var wg sync.WaitGroup
	infos := make([]model.AgentInfo, len(targets))
	for i := range targets {
		infos[i] = targets[i].info
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			infos[i].Status = checkAgentHealth(targets[i].url)
		}(i)
	}
	wg.Wait()
	return infos
}

// healthClient is a shared HTTP client for agent health checks, avoiding
// per-call allocation.
var healthClient = &http.Client{Timeout: 2 * time.Second}

// checkAgentHealth probes the agent's /health endpoint.
// Returns "healthy", "unhealthy", or "unknown".
func checkAgentHealth(baseURL string) string {
	if baseURL == "" {
		return "unknown"
	}
	resp, err := healthClient.Get(baseURL + "/health")
	if err != nil {
		return "unhealthy"
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return "healthy"
	}
	return "unhealthy"
}
