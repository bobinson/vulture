package pluginregistry

import "strings"

// parseActivationSpec splits a VULTURE_PLUGINS value into normalized
// (trimmed, lower-cased, non-empty) tokens.
func parseActivationSpec(spec string) []string {
	parts := strings.Split(spec, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.ToLower(strings.TrimSpace(p)); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// applyActivationList applies the VULTURE_PLUGINS allow-list to the discovered
// plugins and returns the adjusted slice plus any list tokens that matched no
// (external) plugin.
//
// Semantics (authoritative, runtime-only):
//   - "all"          -> every EXTERNAL plugin enabled.
//   - ""/"none"      -> every EXTERNAL plugin disabled.
//   - "a,b,c"        -> exactly those EXTERNAL plugins enabled, all others off.
//
// In-tree built-in agents (chaos/owasp/…) are NEVER touched — they're governed
// by state.toml, not by this list. This is the load-bearing safety property:
// VULTURE_PLUGINS=opengrep must not switch off the core agents.
func applyActivationList(plugins []Plugin, spec string) (out []Plugin, unknown []string) {
	tokens := parseActivationSpec(spec)
	sel := classifyActivationTokens(tokens)

	out = make([]Plugin, len(plugins))
	copy(out, plugins)
	matched := make(map[string]bool, len(sel.want))
	for i := range out {
		if out[i].IsInTree() {
			continue // built-in agents are not governed by VULTURE_PLUGINS
		}
		out[i].Enabled = sel.enabled(&out[i], matched)
	}

	if sel.all || sel.none {
		return out, nil // sentinels never produce "unknown" warnings
	}
	return out, unmatchedTokens(tokens, matched)
}

// activationSelection is a parsed VULTURE_PLUGINS list: the "all" and
// "none" sentinels plus the plugin names asked for by name.
type activationSelection struct {
	all, none bool
	want      map[string]bool
}

// classifyActivationTokens sorts the tokens into the two sentinels and
// the set of named plugins.
func classifyActivationTokens(tokens []string) activationSelection {
	sel := activationSelection{want: make(map[string]bool, len(tokens))}
	for _, t := range tokens {
		switch t {
		case "all":
			sel.all = true
		case "none":
			sel.none = true
		default:
			sel.want[t] = true
		}
	}
	return sel
}

// enabled says whether an external plugin is on under this selection.
// "all" wins over "none"; otherwise the plugin must be named. A named
// match is recorded in matched.
func (sel activationSelection) enabled(p *Plugin, matched map[string]bool) bool {
	if sel.all {
		return true
	}
	if sel.none {
		return false
	}
	name := strings.ToLower(p.Name())
	if !sel.want[name] {
		return false
	}
	matched[name] = true
	return true
}

// unmatchedTokens returns, in list order, the tokens that matched no
// plugin (nil when every token matched).
func unmatchedTokens(tokens []string, matched map[string]bool) (unknown []string) {
	for _, t := range tokens {
		if !matched[t] {
			unknown = append(unknown, t)
		}
	}
	return unknown
}
