package pluginsupervisor

import (
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/vulture/backend/internal/pathutil"
	"github.com/vulture/backend/pkg/pluginregistry"
)

// readPathWhitelist enumerates the directory prefixes a plugin may
// declare in runtime.fs.read. Prefix match: `/audit-inputs/foo` is
// allowed under `/audit-inputs`.
var readPathWhitelist = []string{
	"/audit-inputs",
	"/src",
	"/workspace",
}

// writePathStaticWhitelist enumerates directory prefixes a plugin may
// write to. The per-plugin `/<plugin-name>-data` is added dynamically
// because it embeds the manifest name.
var writePathStaticWhitelist = []string{
	"/tmp",
	"/var/cache",
	"/var/run",
}

// Options configures both the Supervisor and the argv builder. Fields
// not relevant to argv generation (e.g. DaemonPingInterval) are
// ignored by BuildDockerRunArgv.
type Options struct {
	DockerBinary string
	Network      string
	AuditsDir    string
	// LocalMode mirrors VULTURE_LOCAL_MODE: when true the backend runs
	// on the host (native launcher), so the supervisor's health probe
	// dials host-network plugins at localhost rather than the compose
	// DNS alias (Feature 0055).
	LocalMode          bool
	Logger             interface{ Printf(string, ...any) }
	DaemonPingInterval time.Duration
	Tunables           *Tunables
	// HostNetworkIsVM is true when docker's "host" network is a VM's rather
	// than the backend host's (see HostNetworkIsVM). A host-network plugin is
	// then run on the default bridge with its port published on loopback, so
	// it is reachable at the localhost:<port> the backend dials.
	HostNetworkIsVM bool
	// RunTokens supplies each plugin's /run token: always the plugin's own
	// derived token (RunTokens.ForPlugin), never the shared agent token. The
	// zero value gives none, so no token flag is emitted.
	RunTokens pluginregistry.RunTokens
	// Owner is this install's owner id (OwnerFor). Every container the
	// supervisor starts carries it as a label, and the supervisor stops or
	// removes only running containers that carry it. "" labels nothing.
	Owner string
}

// HostNetworkIsVM reports whether docker's "host" network on a backend
// running on goos is a virtual machine's network. On macOS docker always runs
// in a Linux VM (Docker Desktop, Colima, OrbStack), so a container on the host
// network shares the VM's localhost, never the Mac's. Derived from the OS the
// backend itself runs on, because that is where it dials localhost: a backend
// in a compose container is linux and keeps host networking.
func HostNetworkIsVM(goos string) bool {
	return goos == "darwin"
}

// bridgedHostNetwork reports whether a host-network plugin is moved onto the
// default bridge because the host network is a VM's.
func bridgedHostNetwork(plug pluginregistry.Plugin, opts Options) bool {
	return plug.Manifest.Runtime.Network == "host" && opts.HostNetworkIsVM
}

// BuildDockerRunArgv generates the docker run argv (sans the leading
// "docker" binary path) for a container-runtime plugin. The contract
// is pinned by the LLD section "Docker argv contract" and AC #14.
//
// The function is intentionally a thin composition of helper builders:
// each builder owns one orthogonal aspect of the argv (network, fs,
// env, resources) so cyclomatic complexity stays well below the limit.
func BuildDockerRunArgv(plug pluginregistry.Plugin, opts Options) ([]string, error) {
	r := plug.Manifest.Runtime
	if r.Type != pluginregistry.RuntimeContainer {
		return nil, fmt.Errorf("plugin %s: runtime.type=%q is not container", plug.Name(), r.Type)
	}
	alias := pluginregistry.SanitiseDNSName(plug.Name())
	argv := []string{"run", "-d", "--name", "vulture-agent-" + alias}
	argv = append(argv, buildOwnerArgs(opts)...)
	if opts.LocalMode {
		// Native launcher: the source is bind-mounted from the host user's
		// tree, often under a 0750 home dir the image's default `nobody`
		// user cannot traverse. Run as the host uid:gid — exactly the
		// access the user already has — so the plugin can read the source.
		// Compose mode keeps the image's hardened default user (the source
		// lives in a shared volume nobody can read). Feature 0055.
		argv = append(argv, "--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()))
	}

	for _, builder := range argvBuilders(plug, opts, alias) {
		fragment, err := builder()
		if err != nil {
			return nil, err
		}
		argv = append(argv, fragment...)
	}
	argv = append(argv, buildPublishArgs(plug, opts)...)
	argv = append(argv, r.Image)
	return argv, nil
}

// argvBuilders returns the per-aspect argv builders in the order they
// must appear in the final argv. Each builder is a closure so it
// shares plug/opts/alias without ceremony at the call site.
func argvBuilders(plug pluginregistry.Plugin, opts Options, alias string) []func() ([]string, error) {
	return []func() ([]string, error){
		func() ([]string, error) { return buildNetworkArgs(plug, opts, alias) },
		func() ([]string, error) { return buildRestartArgs(plug), nil },
		func() ([]string, error) { return buildResourceArgs(plug), nil },
		func() ([]string, error) { return buildFSArgs(plug, opts) },
		func() ([]string, error) { return buildEnvArgs(plug, opts) },
		func() ([]string, error) { return buildRunTokenArgs(opts.RunTokens.ForPlugin(plug.Name())), nil },
	}
}

// buildRunTokenArgs forwards the plugin's run token into the container by NAME
// only, so its value never appears on the docker command line (visible to
// every local user through ps). The value reaches docker through the CLI's
// environment overlay, RunEnv, built from the same token.
func buildRunTokenArgs(tok string) []string {
	if tok == "" {
		return nil
	}
	return []string{"-e", pluginregistry.AgentTokenEnv}
}

// RunEnv is the environment overlay for the `docker run` that launches a
// plugin holding tok: the value the name-only flag from buildRunTokenArgs
// copies into the container. No token, no overlay.
func RunEnv(tok string) []string {
	if tok == "" {
		return nil
	}
	return []string{pluginregistry.AgentTokenEnv + "=" + tok}
}

// buildPublishArgs publishes the plugin port. A bridged host-network plugin is
// published on loopback at the same port number: that keeps it off every other
// interface (the reason it asked for host networking) and puts it where the
// backend dials it.
func buildPublishArgs(plug pluginregistry.Plugin, opts Options) []string {
	port := plug.Manifest.Runtime.Port
	if port <= 0 {
		return nil
	}
	if bridgedHostNetwork(plug, opts) {
		return []string{"-p", fmt.Sprintf("127.0.0.1:%d:%d", port, port)}
	}
	return []string{"-p", fmt.Sprintf("%d", port)}
}

func buildRestartArgs(plug pluginregistry.Plugin) []string {
	return []string{"--restart", mapRestartPolicy(plug.Manifest.Runtime.Restart)}
}

func buildResourceArgs(plug pluginregistry.Plugin) []string {
	out := []string{}
	if res, ok := getStringFromAny(plug.Manifest.Runtime.Resources, "cpu"); ok && res != "" {
		out = append(out, "--cpus", res)
	}
	if res, ok := getStringFromAny(plug.Manifest.Runtime.Resources, "memory"); ok && res != "" {
		out = append(out, "--memory", res)
	}
	return out
}

// mapRestartPolicy converts the manifest restart string to the docker
// `--restart` value (LLD "Restart policy mapping" table).
func mapRestartPolicy(manifest string) string {
	switch manifest {
	case "on-failure":
		return "on-failure:5"
	case "always":
		return "always"
	case "unless-stopped":
		return "unless-stopped"
	default:
		return "no"
	}
}

// buildNetworkArgs handles --network and --network-alias selection.
// network=host is rejected unless the manifest declares the
// host-network ack (MAJOR #8).
func buildNetworkArgs(plug pluginregistry.Plugin, opts Options, alias string) ([]string, error) {
	r := plug.Manifest.Runtime
	switch r.Network {
	case "host":
		if !hasAck(plug, "host-network") {
			return nil, fmt.Errorf("plugin %s: runtime.network=host requires host-network ack", plug.Name())
		}
		if bridgedHostNetwork(plug, opts) {
			// The default bridge always exists; it takes no alias, and none
			// is needed because the plugin is reached through its publish.
			return []string{"--network", "bridge"}, nil
		}
		return []string{"--network", "host"}, nil
	case "none":
		return []string{"--network", "none"}, nil
	default:
		net := opts.Network
		if net == "" {
			net = "vulture"
		}
		return []string{
			"--network", net,
			"--network-alias", pluginregistry.NetworkAliasPrefix + alias,
		}, nil
	}
}

func hasAck(plug pluginregistry.Plugin, want string) bool {
	for _, a := range plug.Manifest.Trust.RequiredAck {
		if a == want {
			return true
		}
	}
	return false
}

// buildFSArgs returns the -v flags for runtime.fs.read (RO) and
// runtime.fs.write (named volumes).
func buildFSArgs(plug pluginregistry.Plugin, opts Options) ([]string, error) {
	r := plug.Manifest.Runtime
	out := []string{}
	readPaths := toStringSlice(r.FS, "read")
	writePaths := toStringSlice(r.FS, "write")
	for _, p := range readPaths {
		if err := validateReadPath(p); err != nil {
			return nil, err
		}
		// Staged contract (Feature 0058, R11/S3): AuditsDir is ALWAYS the
		// mount source — local mode included. The backend stages each
		// audit's source into AuditsDir/<audit-id>/ (internal/staging) and
		// dispatches source_path as /audit-inputs/<audit-id>/…, so the
		// plugin only ever sees the scoped staging dir, never host "/".
		// This restores normalise_source_path's confinement guard.
		out = append(out, "-v", fmt.Sprintf("%s:%s:ro", opts.AuditsDir, p))
	}
	for _, p := range writePaths {
		if err := validateWritePath(p, plug.Name()); err != nil {
			return nil, err
		}
		vol := volumeNameForWritePath(plug.Name(), p)
		out = append(out, "-v", fmt.Sprintf("%s:%s", vol, p))
	}
	return out, nil
}

func validateReadPath(p string) error {
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("runtime.fs.read %q: must be absolute path", p)
	}
	if err := pathutil.RejectTraversal(p); err != nil {
		return fmt.Errorf("runtime.fs.read: %w", err)
	}
	if !prefixMatch(p, readPathWhitelist) {
		return fmt.Errorf("runtime.fs.read %q: not in whitelist %v", p, readPathWhitelist)
	}
	return nil
}

func validateWritePath(p, pluginName string) error {
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("runtime.fs.write %q: must be absolute path", p)
	}
	if err := pathutil.RejectTraversal(p); err != nil {
		return fmt.Errorf("runtime.fs.write: %w", err)
	}
	wl := append([]string(nil), writePathStaticWhitelist...)
	wl = append(wl, "/"+pluginName+"-data")
	if !prefixMatch(p, wl) {
		return fmt.Errorf("runtime.fs.write %q: not in whitelist %v", p, wl)
	}
	return nil
}

// prefixMatch returns true if `p` equals one of the whitelist entries
// or has it as a `/`-terminated prefix. `/tmpfoo` does NOT match `/tmp`
// (no trailing slash). MAJOR #10.
func prefixMatch(p string, whitelist []string) bool {
	for _, w := range whitelist {
		if p == w {
			return true
		}
		if strings.HasPrefix(p, w+"/") {
			return true
		}
	}
	return false
}

// volumeNameForWritePath builds the docker named-volume identifier:
// vulture-plugin-<plugin-name>-<sanitised-path>.
func volumeNameForWritePath(pluginName, p string) string {
	slug := strings.TrimPrefix(p, "/")
	slug = strings.ReplaceAll(slug, "/", "-")
	return fmt.Sprintf("vulture-plugin-%s-%s", pluginName, slug)
}

// buildEnvArgs emits `-e VAR` flags only for declared envs (required +
// optional) present in the host environment. Required envs missing
// from the host cause a hard error.
func buildEnvArgs(plug pluginregistry.Plugin, opts Options) ([]string, error) {
	r := plug.Manifest.Runtime
	required := toStringSlice(r.Env, "required")
	optional := toStringSlice(r.Env, "optional")
	// Container images run as a non-root user (e.g. nobody, uid 65534)
	// with no home directory, so CLI tools that write a per-user config/
	// cache dir — ~/.<tool> → /.<tool> — crash with EACCES.
	// Default HOME to a writable path. A manifest-declared HOME (appended
	// below from the host env) takes precedence via docker's last-wins
	// rule (Feature 0055).
	out := []string{"-e", "HOME=/tmp"}
	// S2 (0058 audit): a host-network plugin shares the host netns, so binding
	// 0.0.0.0 would expose its HTTP API (e.g. opengrep /run) on every host
	// interface — reachable by any LAN peer, unauthenticated. Force the image
	// to bind loopback; the backend reaches host-network plugins via localhost
	// (see buildProbeURL). Non-host (bridge/compose) plugins keep the default
	// 0.0.0.0 so cross-container traffic works. The plugin image must honor
	// VULTURE_BIND_HOST (see plugins/opengrep/Dockerfile); images that ignore it
	// are unaffected. A bridged host-network plugin is the exception: it must
	// listen on its own interface for the loopback publish to reach it, and the
	// publish address is what keeps it off the LAN (see buildPublishArgs).
	if r.Network == "host" && !bridgedHostNetwork(plug, opts) {
		out = append(out, "-e", "VULTURE_BIND_HOST=127.0.0.1")
	}
	out, err := appendRequiredEnv(plug, required, out)
	if err != nil {
		return nil, err
	}
	return appendOptionalEnv(plug, optional, out), nil
}

// appendRequiredEnv adds `-e NAME` for each required env var. It stops at
// the first name that is a protected backend secret or is not set on the
// host.
func appendRequiredEnv(plug pluginregistry.Plugin, names, out []string) ([]string, error) {
	for _, name := range names {
		if err := checkRequiredEnv(plug, name); err != nil {
			return nil, err
		}
		warnIfCredential(plug, name)
		out = append(out, "-e", name)
	}
	return out, nil
}

// checkRequiredEnv refuses a required env var that is a protected backend
// secret or is missing from the host env.
func checkRequiredEnv(plug pluginregistry.Plugin, name string) error {
	if pluginregistry.IsBackendSecret(name) {
		return fmt.Errorf("plugin %s: env %s is a protected backend secret and cannot be forwarded", plug.Name(), name)
	}
	if _, ok := os.LookupEnv(name); !ok {
		return fmt.Errorf("plugin %s: required env %s not set", plug.Name(), name)
	}
	return nil
}

// appendOptionalEnv adds `-e NAME` for each optional env var that is set on
// the host. A protected backend secret is skipped with a warning.
func appendOptionalEnv(plug pluginregistry.Plugin, names, out []string) []string {
	for _, name := range names {
		if pluginregistry.IsBackendSecret(name) {
			log.Printf("WARN plugin %s: refusing to forward protected backend secret %s", plug.Name(), name)
			continue
		}
		if _, ok := os.LookupEnv(name); ok {
			warnIfCredential(plug, name)
			out = append(out, "-e", name)
		}
	}
	return out
}

// warnIfCredential logs a warning when a forwarded env var name looks like
// a credential.
func warnIfCredential(plug pluginregistry.Plugin, name string) {
	if pluginregistry.LooksLikeSecret(name) {
		log.Printf("WARN plugin %s: forwarding credential-shaped env %s", plug.Name(), name)
	}
}

// toStringSlice coerces an `interface{}`-typed TOML list to []string.
// Used for the `fs.read|write` and `env.required|optional` keys which
// the TOML decoder lands as `[]any`.
func toStringSlice(m map[string]any, key string) []string {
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

func getStringFromAny(m map[string]any, key string) (string, bool) {
	if m == nil {
		return "", false
	}
	raw, ok := m[key]
	if !ok {
		return "", false
	}
	s, ok := raw.(string)
	return s, ok
}
