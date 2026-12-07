package pluginregistry

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"

	"github.com/BurntSushi/toml"
)

// ManifestError wraps a manifest validation failure. The Path field
// is populated by the loader so log lines can identify the offending
// file.
type ManifestError struct {
	Path string
	Err  error
}

func (e *ManifestError) Error() string {
	if e.Path == "" {
		return e.Err.Error()
	}
	return fmt.Sprintf("manifest %s: %v", e.Path, e.Err)
}

func (e *ManifestError) Unwrap() error { return e.Err }

// ParseManifest reads `plugin.toml` from disk and validates it.
func ParseManifest(path string) (Manifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Manifest{}, &ManifestError{Path: path, Err: err}
	}
	return ParseManifestBytes(data, path)
}

// ParseManifestBytes parses TOML bytes (used by tests and the
// virtual-manifest fast path).
func ParseManifestBytes(data []byte, path string) (Manifest, error) {
	var m Manifest
	if _, err := toml.Decode(string(data), &m); err != nil {
		return Manifest{}, &ManifestError{Path: path, Err: fmt.Errorf("toml decode: %w", err)}
	}
	if err := ValidateManifest(&m); err != nil {
		return Manifest{}, &ManifestError{Path: path, Err: err}
	}
	return m, nil
}

var nameRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,63}$`)
var semverRE = regexp.MustCompile(`^\d+\.\d+\.\d+(?:[-+][\w.-]+)?$`)

// CWERe is the canonical CWE-NNN regexp. Exported so external loaders
// (e.g. internal/cwe's mapping_file loader) can validate against the
// same single source of truth.
var CWERe = regexp.MustCompile(`^CWE-\d{1,5}$`)

// cosignRE matches the minimum-shape Sigstore subject. The {2,256}
// quantifier requires the path body (after the mandatory leading
// alphanumeric char) to be at least 2 more chars — so a fully-qualified
// subject like `cosign://a/bc` (14 chars total) is the shortest
// accepted URL. The character class deliberately excludes `:` (rejects
// nested URL schemes like `cosign://file://...`) and `?` (no query
// strings). Mirrors `manifest.schema.json` line 49.
var cosignRE = regexp.MustCompile(`^cosign://[A-Za-z0-9][A-Za-z0-9._~@/-]{2,256}$`)

// Schema-derived length caps. Mirrors `manifest.schema.json` `maxLength`
// declarations on each [plugin] subfield. Enforcing these at load time
// protects the registry from megabyte-sized strings being held in memory
// for every plugin entry.
const (
	maxDisplayNameLen = 100
	maxPublisherLen   = 100
	maxDescriptionLen = 500
	maxLicenseLen     = 50

	// MaxNormalisationEntries caps the cardinality of each per-plugin
	// normalization map (rule_to_cwe / prefix_to_cwe). Prevents a
	// hostile manifest from holding the registry hostage with
	// millions of entries. Feature 0050 BLOCKER #5. Exported so the
	// mapping_file loader in internal/cwe consumes the single source
	// of truth without duplicating the constant.
	MaxNormalisationEntries = 10000
)

// validTiers and validRuntimeTypes are the schema enums we enforce
// at load time. Mistakes here are operator errors, not crash bugs —
// the loader skips the manifest and logs a warning.
var validTiers = map[string]bool{
	TierInTree:          true,
	TierCommunitySigned: true,
	TierUserSupplied:    true,
}

var validRuntimeTypes = map[string]bool{
	RuntimeInTree:     true,
	RuntimeContainer:  true,
	RuntimeHostBinary: true,
}

var validPhases = map[string]bool{
	PhaseScan:     true,
	PhaseDiscover: true,
	PhaseProve:    true,
	PhaseValidate: true,
}

var validAcks = map[string]bool{
	"runs-real-exploits": true,
	"network-egress":     true,
	"host-network":       true,
	"host-fs-write":      true,
	"privileged":         true,
	"commercial-key":     true,
	"gpu-access":         true,
	"kernel-modules":     true,
}

// validNetworks mirrors `runtime.network` enum.
var validNetworks = map[string]bool{
	"none":     true,
	"internal": true,
	"host":     true,
}

// validEmits mirrors the `emits` enum at manifest.schema.json:166–179.
// Each value is a legal event name the plugin protocol can route.
var validEmits = map[string]bool{
	"run_started":       true,
	"run_finished":      true,
	"agent_start":       true,
	"agent_end":         true,
	"thinking":          true,
	"progress":          true,
	"finding":           true,
	"discover_result":   true,
	"proof_phase":       true,
	"proof_plan":        true,
	"proof_review":      true,
	"proof_attempt":     true,
	"proof_reflection":  true,
	"proof_result":      true,
	"proof_summary":     true,
	"validation_update": true,
	"dedup_stats":       true,
	"token_savings":     true,
	"result":            true,
}

// validLanguages mirrors the `languages` enum at manifest.schema.json:156–162.
// Plugins targeting languages outside this set should use "unknown".
var validLanguages = map[string]bool{
	"python": true, "javascript": true, "typescript": true, "go": true,
	"java": true, "kotlin": true, "rust": true, "ruby": true, "csharp": true,
	"php": true, "cpp": true, "c": true, "swift": true, "scala": true,
	"shell": true, "sql": true, "yaml": true, "json": true, "toml": true,
	"html": true, "css": true, "markdown": true, "dockerfile": true,
	"makefile": true, "groovy": true, "lua": true, "r": true, "dart": true,
	"perl": true, "unknown": true,
}

// requiredEmitForPhase encodes the schema's per-phase allOf rules.
// scan→finding, discover→discover_result, validate→validation_update.
// prove has no single required emit (it pairs proof_* events that the
// schema validates individually via the emits enum).
var requiredEmitForPhase = map[string]string{
	PhaseScan:     "finding",
	PhaseDiscover: "discover_result",
	PhaseValidate: "validation_update",
}

// ValidateManifest applies the schema rules that matter at load time.
// JSON Schema is the authority on shape; this is a hand-rolled subset
// covering the rules that would prevent the registry from functioning
// or cause downstream dispatch (feature 0049) to misbehave.
func ValidateManifest(m *Manifest) error {
	if err := validatePluginBlock(&m.Plugin); err != nil {
		return err
	}
	if err := validateTrustBlock(&m.Trust); err != nil {
		return err
	}
	if err := validateRuntimeBlock(&m.Runtime); err != nil {
		return err
	}
	if err := validateRuntimeAckConsistency(&m.Runtime, &m.Trust); err != nil {
		return err
	}
	if len(m.Capabilities) == 0 {
		return errors.New("[[capabilities]]: at least one entry required")
	}
	for i, c := range m.Capabilities {
		if err := validateCapability(&c); err != nil {
			return fmt.Errorf("[[capabilities]][%d]: %w", i, err)
		}
	}
	if err := validateNormalizationBlock(&m.Normalization); err != nil {
		return err
	}
	return nil
}

// validateNormalizationBlock enforces the cardinality cap on
// per-plugin normalisation maps (feature 0050 BLOCKER #5).
func validateNormalizationBlock(n *NormalizationBlock) error {
	if len(n.RuleToCWE) > MaxNormalisationEntries {
		return fmt.Errorf("[normalization].rule_to_cwe: exceeds %d entries (got %d)",
			MaxNormalisationEntries, len(n.RuleToCWE))
	}
	if len(n.PrefixToCWE) > MaxNormalisationEntries {
		return fmt.Errorf("[normalization].prefix_to_cwe: exceeds %d entries (got %d)",
			MaxNormalisationEntries, len(n.PrefixToCWE))
	}
	return nil
}

func validatePluginBlock(p *PluginBlock) error {
	if err := validatePluginName(p); err != nil {
		return err
	}
	if err := validatePluginVersion(p); err != nil {
		return err
	}
	if err := validatePluginRequiredText(p); err != nil {
		return err
	}
	return validatePluginLengths(p)
}

// validatePluginName checks [plugin].name is set and well formed.
func validatePluginName(p *PluginBlock) error {
	if p.Name == "" {
		return errors.New("[plugin].name: required")
	}
	if !nameRE.MatchString(p.Name) {
		return fmt.Errorf("[plugin].name %q: must match %s", p.Name, nameRE)
	}
	return nil
}

// validatePluginVersion checks [plugin].version is semver and the
// api_version is the one we support.
func validatePluginVersion(p *PluginBlock) error {
	if p.Version == "" {
		return errors.New("[plugin].version: required")
	}
	if !semverRE.MatchString(p.Version) {
		return fmt.Errorf("[plugin].version %q: must be semver", p.Version)
	}
	if p.APIVersion != APIVersionV1 {
		return fmt.Errorf("[plugin].api_version %q: only %q is supported", p.APIVersion, APIVersionV1)
	}
	return nil
}

// validatePluginRequiredText checks the text fields that must be set.
func validatePluginRequiredText(p *PluginBlock) error {
	if p.Publisher == "" {
		return errors.New("[plugin].publisher: required")
	}
	if p.Description == "" {
		return errors.New("[plugin].description: required")
	}
	return nil
}

// validatePluginLengths caps the text fields. They are checked in a
// fixed order, so the first field over its limit is the one reported.
func validatePluginLengths(p *PluginBlock) error {
	limits := [...]struct {
		field string
		value string
		max   int
	}{
		{"display_name", p.DisplayName, maxDisplayNameLen},
		{"publisher", p.Publisher, maxPublisherLen},
		{"description", p.Description, maxDescriptionLen},
		{"license", p.License, maxLicenseLen},
	}
	for _, l := range limits {
		if len(l.value) > l.max {
			return fmt.Errorf("[plugin].%s: exceeds %d chars", l.field, l.max)
		}
	}
	return nil
}

func validateTrustBlock(t *TrustBlock) error {
	if !validTiers[t.Tier] {
		return fmt.Errorf("[trust].tier %q: must be one of in-tree, community-signed, user-supplied", t.Tier)
	}
	if err := validateTrustSignature(t); err != nil {
		return err
	}
	if t.Tier == TierUserSupplied && len(t.RequiredAck) == 0 {
		return errors.New("[trust].required_ack: must list at least one ack for tier=user-supplied")
	}
	return validateRequiredAcks(t.RequiredAck)
}

// validateTrustSignature checks a community-signed plugin has a
// signature, and that any signature given is a cosign:// reference.
func validateTrustSignature(t *TrustBlock) error {
	if t.Tier == TierCommunitySigned && t.Signature == "" {
		return errors.New("[trust].signature: required when tier=community-signed")
	}
	if t.Signature != "" && !cosignRE.MatchString(t.Signature) {
		return fmt.Errorf("[trust].signature %q: must match cosign://… pattern", t.Signature)
	}
	return nil
}

// validateRequiredAcks checks each ack is known and listed only once.
func validateRequiredAcks(acks []string) error {
	seen := make(map[string]bool, len(acks))
	for _, ack := range acks {
		if !validAcks[ack] {
			return fmt.Errorf("[trust].required_ack: %q is not a recognised ack", ack)
		}
		if seen[ack] {
			return fmt.Errorf("[trust].required_ack: %q listed more than once", ack)
		}
		seen[ack] = true
	}
	return nil
}

func validateRuntimeBlock(r *RuntimeBlock) error {
	if !validRuntimeTypes[r.Type] {
		return fmt.Errorf("[runtime].type %q: must be one of in-tree, container, host-binary", r.Type)
	}
	if err := validateRuntimeType(r); err != nil {
		return err
	}
	if r.Network != "" && !validNetworks[r.Network] {
		return fmt.Errorf("[runtime].network %q: must be one of none, internal, host", r.Network)
	}
	return validateRuntimeEnvBlock(r)
}

// validateRuntimeType runs the checks that belong to one runtime type.
func validateRuntimeType(r *RuntimeBlock) error {
	switch r.Type {
	case RuntimeInTree:
		return validateInTreeRuntime(r)
	case RuntimeContainer:
		return validateContainerRuntime(r)
	case RuntimeHostBinary:
		return validateHostBinaryRuntime(r)
	}
	return nil
}

func validateInTreeRuntime(r *RuntimeBlock) error {
	if r.ModulePath == "" {
		return errors.New("[runtime].module_path: required for type=in-tree")
	}
	return nil
}

// validateContainerRuntime: a container must name an image and a port.
func validateContainerRuntime(r *RuntimeBlock) error {
	if r.Image == "" {
		return errors.New("[runtime].image: required for type=container")
	}
	if !isPluginPort(r.Port) {
		return fmt.Errorf("[runtime].port %d: must be 1024-65535 for type=container", r.Port)
	}
	return nil
}

// validateHostBinaryRuntime: the port is optional here (0 = not set).
func validateHostBinaryRuntime(r *RuntimeBlock) error {
	if r.Executable == "" {
		return errors.New("[runtime].executable: required for type=host-binary")
	}
	if r.Port != 0 && !isPluginPort(r.Port) {
		return fmt.Errorf("[runtime].port %d: must be 1024-65535 when set", r.Port)
	}
	return nil
}

// isPluginPort reports whether port is in the range a plugin may use.
func isPluginPort(port int) bool {
	return port >= 1024 && port <= 65535
}

// validateRuntimeEnvBlock rejects, at install time, any manifest that
// declares a protected backend secret in runtime.env.required|optional
// (0065 §M7/§M8). Uses the same single-source IsBackendSecret predicate
// the launch-time argv builder enforces, so a secret-declaring manifest
// fails at install rather than only at launch.
func validateRuntimeEnvBlock(r *RuntimeBlock) error {
	for _, key := range []string{"required", "optional"} {
		for _, name := range envNames(r.Env, key) {
			if IsBackendSecret(name) {
				return fmt.Errorf("[runtime].env.%s: %q is a protected backend secret and cannot be forwarded to a plugin", key, name)
			}
		}
	}
	return nil
}

// envNames coerces the interface{}-typed runtime.env.<key> TOML list to
// []string. The TOML decoder lands these as []any (or []string in
// programmatically-built manifests).
func envNames(m map[string]any, key string) []string {
	if m == nil {
		return nil
	}
	raw, ok := m[key]
	if !ok {
		return nil
	}
	switch v := raw.(type) {
	case []string:
		return append([]string(nil), v...)
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// validateRuntimeAckConsistency enforces cross-block rules between
// `[runtime]` and `[trust].required_ack`. Mirrors the Python linter's
// `_check_network_host_requires_egress_ack`.
func validateRuntimeAckConsistency(r *RuntimeBlock, t *TrustBlock) error {
	if r.Network != "host" {
		return nil
	}
	hasEgress := false
	hasHostNet := false
	for _, ack := range t.RequiredAck {
		switch ack {
		case "network-egress":
			hasEgress = true
		case "host-network":
			hasHostNet = true
		}
	}
	if !hasEgress {
		return errors.New("[runtime].network=host requires [trust].required_ack to include \"network-egress\"")
	}
	if !hasHostNet {
		return errors.New("[runtime].network=host requires [trust].required_ack to include \"host-network\" (feature 0052 MAJOR #8)")
	}
	return nil
}

func validateCapability(c *Capability) error {
	if !validPhases[c.Phase] {
		return fmt.Errorf("phase %q: must be one of scan, discover, prove, validate", c.Phase)
	}
	if err := validateEmits(c); err != nil {
		return err
	}
	if err := validateLanguages(c.Languages); err != nil {
		return err
	}
	return validateMatchesCWE(c.MatchesCWE)
}

// validateEmits checks the emits list is not empty, holds only known
// event names, and includes the event the phase requires.
func validateEmits(c *Capability) error {
	if len(c.Emits) == 0 {
		return errors.New("emits: at least one event required")
	}
	for _, e := range c.Emits {
		if !validEmits[e] {
			return fmt.Errorf("emits %q: not a recognised event name", e)
		}
	}
	return checkRequiredEmit(c.Phase, c.Emits)
}

// checkRequiredEmit enforces the schema's per-phase required emit.
func checkRequiredEmit(phase string, emits []string) error {
	required, ok := requiredEmitForPhase[phase]
	if !ok || slices.Contains(emits, required) {
		return nil
	}
	return fmt.Errorf("emits: phase=%s requires %q in emits", phase, required)
}

func validateLanguages(langs []string) error {
	for _, lang := range langs {
		if !validLanguages[lang] {
			return fmt.Errorf("languages %q: not a recognised language", lang)
		}
	}
	return nil
}

func validateMatchesCWE(cwes []string) error {
	for _, cwe := range cwes {
		if !CWERe.MatchString(cwe) {
			return fmt.Errorf("matches_cwe %q: must match CWE-\\d{1,5}", cwe)
		}
	}
	return nil
}
