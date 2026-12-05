package localdev

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vulture/backend/internal/config"
)

// Config holds local development launch configuration.
type Config struct {
	ProjectRoot string
	DataDir     string
	// InstallHome is VULTURE_HOME in install mode, empty in dev mode.
	InstallHome  string
	BackendPort  string
	FrontendPort string
	AgentPorts   map[string]string // agent_type -> port
}

// DefaultConfig returns default local development configuration,
// reading port overrides from <projectRoot>/config.ini when present.
func DefaultConfig(projectRoot string) *Config {
	// Install mode keeps data under the install's VULTURE_HOME (so the backend's
	// SQLite DB is created + migrated there); dev keeps the historical
	// $HOME/.vulture location.
	var dataDir, installHome string
	if DetectMode() == ModeInstall {
		dataDir = DataDir(ModeInstall, projectRoot) // $VULTURE_HOME/data
		_ = os.MkdirAll(dataDir, 0o700)
		installHome = ResolveHome()
	} else {
		dataDir, _ = DefaultDataDir()
	}
	ini := loadLocalINI(filepath.Join(projectRoot, "config.ini"))

	port := func(iniKey, fallback string) string {
		if v := ini["ports."+iniKey]; v != "" {
			return v
		}
		return fallback
	}

	agentPorts := make(map[string]string, len(config.AllAgents))
	for _, entry := range config.AllAgents {
		agentPorts[entry.Type] = port(entry.INIKey, entry.DefaultPort)
	}

	return &Config{
		ProjectRoot:  projectRoot,
		DataDir:      dataDir,
		InstallHome:  installHome,
		BackendPort:  port("backend", "28080"),
		FrontendPort: port("frontend_host", "23001"),
		AgentPorts:   agentPorts,
	}
}

// ProcessManager is the seam the launcher spawns through. It exists so the
// agent wiring is observable in a test: feature 0044 shipped a correct env
// builder that was never called for three months, and no unit test could have
// caught it because there was nothing to assert the call site against.
// *Manager is the production implementation.
type ProcessManager interface {
	Start(ctx context.Context, name string, dir string, env []string, args ...string) error
	StartWithEnv(ctx context.Context, name string, dir string, fullEnv []string, args ...string) error
	WaitReady(name string, probe func() bool, timeout time.Duration) error
	WaitAll()
	StopAll()
	Status() []ProcessStatus
}

// Launcher orchestrates all local development processes.
type Launcher struct {
	cfg    *Config
	mgr    ProcessManager
	detect *Detect
}

// NewLauncher creates a launcher with the given config.
func NewLauncher(cfg *Config) *Launcher {
	mgr := NewManager()
	// Feature 0069: persist child output so a start failure is diagnosable
	// after the fact. On the detached path the parent's stdout goes nowhere,
	// which is why a backend that died with `bind: address already in use`
	// left no trace and `vulture logs` had nothing to read.
	if cfg != nil && cfg.DataDir != "" {
		mgr.SetLogDir(filepath.Join(cfg.DataDir, "logs"))
	}
	return &Launcher{
		cfg: cfg,
		mgr: mgr,
	}
}

// startTimeout bounds how long a child gets to answer /health before the
// start is declared failed.
func startTimeout() time.Duration {
	if v := os.Getenv("VULTURE_AGENT_START_TIMEOUT_SEC"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return time.Duration(n) * time.Second
		}
	}
	return 30 * time.Second
}

// Start launches all components and returns the process manager.
func (l *Launcher) Start(ctx context.Context) error {
	// Install mode (Mode E) runs a different stack than the dev tree: a prebuilt
	// backend binary + embedded SPA + bundled-venv agents. The dev flow below
	// (go build, vite, the agents venv built from the project tree) does not
	// apply. See docs/features/0055 §3 correction.
	if DetectMode() == ModeInstall {
		return l.startInstallMode(ctx)
	}

	det, err := CheckPrereqs(l.cfg.ProjectRoot)
	if err != nil {
		return fmt.Errorf("prerequisites: %w", err)
	}
	l.detect = det

	// 0. Set up Ollama if available (auto-pull embedding + LLM models)
	// Must run before printBanner so env vars are set for banner display.
	l.setupOllama(ctx)

	// Dev mode always launches the full stack (backend + agents + vite frontend).
	printBanner(l.cfg, ModeDev, true)

	// 1. Install Python agent dependencies if needed. Fatal: agents can't
	// start without uvicorn, and the previous warn-and-continue behavior
	// produced a flood of cryptic ImportError messages.
	if err := l.installAgentDeps(ctx); err != nil {
		return fmt.Errorf("install agent deps: %w", err)
	}

	// 2. Start Python agents
	if err := l.startAgents(ctx); err != nil {
		return fmt.Errorf("start agents: %w", err)
	}

	// 3. Start Go backend
	if err := l.startBackend(ctx); err != nil {
		return fmt.Errorf("start backend: %w", err)
	}

	// 3.5. Probe LLM health via one agent's /health and print canonical
	// message. Aborts on VULTURE_REQUIRE_LLM=true if degraded. Feature 0039.
	//
	// This runs AFTER the backend, not before it (feature 0073): in broker mode
	// the agent's provider IS the broker, and the broker is served by the
	// backend process. Probing first therefore asked whether a component that
	// had not been started yet was reachable — it never could be, so the banner
	// always claimed "skills-only" and VULTURE_REQUIRE_LLM=true aborted every
	// broker-mode start. The ordering was previously masked because the agent
	// could see OPENAI_BASE_URL and probed the upstream provider directly.
	reportLLMHealthOrAbort(ctx, l.agentURLs())

	// 4. Start frontend dev server
	if err := l.startFrontend(ctx); err != nil {
		return fmt.Errorf("start frontend: %w", err)
	}

	return nil
}

// setupOllama detects Ollama, auto-pulls required models, and configures
// environment variables for local embedding and LLM if no cloud API key is set.
func (l *Launcher) setupOllama(ctx context.Context) {
	if l.detect.OllamaPath == "" {
		return
	}

	if !l.detect.OllamaOK {
		log.Println("Ollama installed but not running. Start it with: ollama serve")
		return
	}

	log.Println("Ollama detected and running")

	// Only auto-configure if no cloud API key is set (don't override user choice)
	hasCloudKey := os.Getenv("OPENAI_API_KEY") != ""
	hasExplicitModel := os.Getenv("VULTURE_LLM_MODEL") != ""
	hasExplicitEmbedding := os.Getenv("VULTURE_EMBEDDING_URL") != ""

	// Auto-pull embedding model (always, even with cloud key — embeddings use Ollama locally)
	if !hasExplicitEmbedding {
		setupOllamaEmbedding(ctx)
	}

	// Auto-pull LLM model for agents if no cloud key
	if !hasCloudKey && !hasExplicitModel {
		setupOllamaLLM(ctx)
	}
}

// setupOllamaEmbedding makes sure the local embedding model is there and,
// only when it is, points the embedding settings at Ollama.
func setupOllamaEmbedding(ctx context.Context) {
	const model = "nomic-embed-text"
	// Only set env vars if model is actually available
	if ollamaModelReady(ctx, model, "embedding") {
		os.Setenv("VULTURE_EMBEDDING_URL", ollamaBaseURL()+"/v1")
		os.Setenv("VULTURE_EMBEDDING_MODEL", model)
	}
}

// setupOllamaLLM makes sure the local LLM model is there and, only when it
// is, turns the LLM phase on with that model.
func setupOllamaLLM(ctx context.Context) {
	const llmModel = "qwen3:1.7b"
	// Only configure LLM if model is actually available
	if ollamaModelReady(ctx, llmModel, "LLM") {
		os.Setenv("VULTURE_LLM_MODEL", llmModel)
		os.Setenv("VULTURE_USE_LLM", "true")
	}
}

// ollamaModelReady reports whether Ollama has the model, pulling it first
// when it is missing. kind ("embedding" or "LLM") only shapes the log lines.
func ollamaModelReady(ctx context.Context, model, kind string) bool {
	if OllamaHasModel(model) {
		log.Printf("  %s %s model available", model, kind)
		return true
	}
	log.Printf("  Pulling %s %s model...", model, kind)
	if err := OllamaPullModel(ctx, model); err != nil {
		log.Printf("  warning: failed to pull %s: %v", model, err)
		return false
	}
	log.Printf("  %s ready", model)
	return true
}

// Manager returns the process manager for status/shutdown.
func (l *Launcher) Manager() ProcessManager {
	return l.mgr
}

// agentRuntime resolves the python interpreter and agents-source root for the
// current mode. Install mode uses the bundled venv (PythonBin) + runtime/agents;
// dev mode uses the detected interpreter + the project tree. (Closes the
// install-mode launcher gap — see docs/features/0055 §3 correction.)
func (l *Launcher) agentRuntime() (pythonBin, agentsDir string) {
	mode := DetectMode()
	agentsDir = AgentsRoot(mode, l.cfg.ProjectRoot)
	pythonBin = PythonBin(mode)
	if pythonBin == "" {
		pythonBin = l.detect.PythonPath
	}
	return
}

// ensureBuiltinPluginsDir defaults VULTURE_BUILTIN_PLUGINS_DIR to the shipped
// $VULTURE_HOME/runtime/plugins (install mode) when the operator hasn't set it
// and the directory exists. This lets plugin discovery + VULTURE_PLUGINS act on
// the manifests shipped in the tarball. Set via os.Setenv so the serve child
// (spawned with os.Environ() as its base) inherits it.
func ensureBuiltinPluginsDir() {
	if os.Getenv("VULTURE_BUILTIN_PLUGINS_DIR") != "" {
		return
	}
	dir := filepath.Join(ResolveHome(), "runtime", "plugins")
	if info, err := os.Stat(dir); err == nil && info.IsDir() {
		_ = os.Setenv("VULTURE_BUILTIN_PLUGINS_DIR", dir)
	}
}

// startInstallMode runs the install-mode local stack: the prebuilt backend
// binary (API + embedded SPA), plus bundled-venv agents when a runtime is
// present. No go build, no vite, no pip-install-editable — the venv is
// pre-provisioned by install.sh (--require-hashes); first-party packages load
// via PYTHONPATH=runtime/agents.
func (l *Launcher) startInstallMode(ctx context.Context) error {
	// Pick up VULTURE_* / provider keys (LLM, embeddings, VULTURE_PLUGINS, …)
	// from $VULTURE_HOME/config/.env before spawning the backend + agents, so
	// they inherit the config. Parsed, not sourced — no code execution.
	LoadInstallEnv()
	// Default plugin discovery to the shipped manifests so VULTURE_PLUGINS can
	// activate them. Inherited by the serve child via os.Environ().
	ensureBuiltinPluginsDir()

	det, err := CheckInstallPrereqs()
	if err != nil {
		return fmt.Errorf("prerequisites: %w", err)
	}
	l.detect = det
	l.setupOllama(ctx)

	agentsStarting := det.PythonPath != "" && det.UvicornOK
	printBanner(l.cfg, ModeInstall, agentsStarting)

	if agentsStarting {
		if err := l.startAgents(ctx); err != nil {
			return fmt.Errorf("start agents: %w", err)
		}
	} else {
		log.Printf("agents unavailable (no bundled Python runtime at %s); "+
			"starting backend + embedded SPA only (no agent runtime; agent scanning needs "+
			"Docker or a system-Python reinstall with VULTURE_USE_SYSTEM_PYTHON=1 and a "+
			"hashed lockfile)", PythonBin(ModeInstall))
	}

	if err := l.startBackend(ctx); err != nil {
		return fmt.Errorf("start backend: %w", err)
	}

	// After the backend, because in broker mode the broker the agents probe is
	// served by the backend process. See the dev-mode path for the full note.
	if agentsStarting {
		reportLLMHealthOrAbort(ctx, l.agentURLs())
	}
	return nil
}

// installAgentDeps makes sure the agents can start. When uvicorn does not import,
// it builds the agents venv with `scripts/build.sh agents`, which installs the
// hashed lockfile and nothing else (see scripts/locked-venv.sh), and switches to
// the venv's interpreter. It never installs into the interpreter it found: a
// system Python would take its packages from the index, unpinned and past the
// lockfile's cooldown and audit.
func (l *Launcher) installAgentDeps(ctx context.Context) error {
	// Skip if the venv (or system Python) already has uvicorn installed —
	// the typical case after a successful `scripts/vulture.sh build`. This
	// also avoids the previous race where pip and uvicorn raced and agents
	// crashed with "No module named uvicorn.__main__".
	if l.detect.UvicornOK {
		return nil
	}

	log.Println("building the agents venv from the hashed lockfile (one-time)...")
	if err := runBuildAgents(ctx, l.cfg.ProjectRoot); err != nil {
		return fmt.Errorf("build the agents venv: %w", err)
	}
	l.detect.PythonPath = findPython(l.cfg.ProjectRoot)

	// Verify uvicorn is importable now. If not, the agents will crash with
	// a cryptic ImportError the moment they start — abort here with a clear
	// message instead.
	if !checkPythonModule(l.detect.PythonPath, "uvicorn") {
		return fmt.Errorf("uvicorn not importable after building the agents venv (python=%s); run: ./scripts/vulture.sh build agents", l.detect.PythonPath)
	}
	l.detect.UvicornOK = true
	return nil
}

// runBuildAgents runs `scripts/build.sh agents` in the project tree.
func runBuildAgents(ctx context.Context, projectRoot string) error {
	cmd := exec.CommandContext(ctx, "bash", filepath.Join(projectRoot, "scripts", "build.sh"), "agents")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// agentURLs returns the http://localhost:<port> URL for every registered
// agent, used by reportLLMHealthOrAbort to query /health.
func (l *Launcher) agentURLs() []string {
	urls := make([]string, 0, len(config.AllAgents))
	for _, entry := range config.AllAgents {
		port, ok := l.cfg.AgentPorts[entry.Type]
		if !ok || port == "" {
			continue
		}
		urls = append(urls, "http://localhost:"+port)
	}
	return urls
}

func (l *Launcher) startAgents(ctx context.Context) error {
	pythonBin, agentsDir := l.agentRuntime()
	started := make([]startedAgent, 0, len(config.AllAgents))

	// Feature 0073. Both of these are loop-invariant, so they are resolved
	// once: agentBrokerEnv reads only the process env, and the filtered base
	// is identical for every agent.
	brokerEnv, withholdKey := agentBrokerEnv(os.Getenv)
	ensureAgentToken() // before spawnBase, which snapshots the environment
	spawnBase := AgentSpawnEnvFromHost(SpawnEnvPolicyFromEnv(withholdKey))

	for _, entry := range config.AllAgents {
		agentDir := filepath.Join(agentsDir, entry.DirName)
		port := l.cfg.AgentPorts[entry.Type]

		if _, err := os.Stat(agentDir); os.IsNotExist(err) {
			log.Printf("skipping agent %s: directory not found", entry.Type)
			continue
		}
		env := l.agentEnv(entry.Type, agentsDir, agentDir, port, withholdKey)
		// Feature 0064: broker on ⇒ point the agent at the backend's broker
		// (empty in Mode A default).
		env = append(env, brokerEnv...)
		// Disable OpenAI Agents SDK tracing (avoids 400 errors from unsupported fields).
		env = append(env, "OPENAI_AGENTS_DISABLE_TRACING=1")

		agent, err := l.spawnAgent(ctx, entry, agentDir, port, pythonBin, spawnBase, env)
		if err != nil {
			return err
		}
		started = append(started, agent)
	}

	return l.awaitAgents(started)
}

// agentEnv builds the entries the launcher adds on top of the filtered base
// for one agent, in a fixed order. The broker entries and the tracing switch
// are added by the caller.
func (l *Launcher) agentEnv(agentType, agentsDir, agentDir, port string, withholdKey bool) []string {
	env := l.agentBaseEnv(agentType, agentsDir, agentDir, port)
	// Feature 0064: in broker mode the agent gets the broker URL (+ a
	// per-run token at dispatch) and NO raw provider key — the backend is
	// the sole key holder (N1). Broker off ⇒ withholdKey=false and keys
	// pass through exactly as before (Mode A default unchanged).
	//
	// Feature 0073: these two conditionals used to be the WHOLE control,
	// and they never worked — declining to append is not withholding while
	// the base is os.Environ(). The removal now happens in spawnBase; these
	// remain as the positive half (adding the key when it is allowed).
	env = appendProviderKeys(env, withholdKey, "OPENAI_API_KEY")
	env = appendBaseURLEnv(env, withholdKey)
	env = appendSetEnv(env, "VULTURE_LLM_MODEL", "VULTURE_USE_LLM")
	env = l.appendOllamaEnv(env)
	// Pass Anthropic API key for Claude models via LiteLLM (withheld in
	// broker mode — N1 key isolation), and the Gemini API key for Google
	// models via LiteLLM.
	env = appendProviderKeys(env, withholdKey, "ANTHROPIC_API_KEY", "GEMINI_API_KEY")
	// Pass token efficiency configuration.
	return appendSetEnv(env,
		"VULTURE_LLM_CTX_SIZE",
		"VULTURE_LLM_MAX_OUTPUT_TOKENS",
		"VULTURE_LOOP_GLOBAL_LIMIT",
	)
}

// agentBaseEnv returns the entries every agent gets: its port, the backend
// URL, its PYTHONPATH and, when known, the discover agent's URL.
func (l *Launcher) agentBaseEnv(agentType, agentsDir, agentDir, port string) []string {
	// Build PYTHONPATH: shared + agent dir + any cross-agent deps
	pythonPath := agentsDir + "/shared:" + agentDir
	pythonPath += extraPythonPath(agentsDir, agentType)

	env := l.l5CacheEnv()
	env = append(env,
		"VULTURE_AGENT_PORT="+port,
		"VULTURE_BACKEND_URL=http://localhost:"+l.cfg.BackendPort,
		"PYTHONPATH="+pythonPath,
		// Hermetic interpreter: ignore the host user-site
		// (~/.local/lib/pythonX/site-packages). Otherwise the bundled
		// PBS runtime (and venvs) pick up conflicting host packages —
		// e.g. a host `griffe` that needs `colorama` shadowed the
		// bundled `griffelib`, crashing agents on startup so only 2/10
		// came up. Mirrors the hermetic build-release pip step (0055).
		"PYTHONNOUSERSITE=1",
	)
	// Cross-agent URL: prove → discover. Defaults to the docker
	// hostname `http://agent-discover:28008` (compose mode), which
	// can't be resolved in bare-metal mode and produced
	//   "Discover agent call failed: Name or service not known"
	// in the prove agent's logs. Override with localhost when the
	// discover port is known.
	if discoverPort, ok := l.cfg.AgentPorts["discover"]; ok && discoverPort != "" {
		env = append(env, "VULTURE_DISCOVER_URL=http://localhost:"+discoverPort)
	}
	return env
}

// l5CacheEnv gives an install's agents their own L5 cache file,
// <home>/l5_cache.db; it also holds the evidence quotes lineage needs to
// close an LLM finding as fixed. The agents' default, ~/.vulture/l5_cache.db,
// is the default install's own path, so that install keeps its file, while
// any other home stops sharing it. Dev mode keeps the default. An explicit
// VULTURE_L5_CACHE_PATH is already in the inherited environment and stays.
func (l *Launcher) l5CacheEnv() []string {
	if l.cfg.InstallHome == "" || os.Getenv("VULTURE_L5_CACHE_PATH") != "" {
		return nil
	}
	return []string{"VULTURE_L5_CACHE_PATH=" + filepath.Join(l.cfg.InstallHome, "l5_cache.db")}
}

// appendSetEnv appends KEY=value for each key that is set to a non-empty
// value in the process environment, in the order given.
func appendSetEnv(env []string, keys ...string) []string {
	for _, key := range keys {
		if v := os.Getenv(key); v != "" {
			env = append(env, key+"="+v)
		}
	}
	return env
}

// appendProviderKeys is appendSetEnv for provider API keys: in broker mode
// (withholdKey) none of them is added.
func appendProviderKeys(env []string, withholdKey bool, keys ...string) []string {
	if withholdKey {
		return env
	}
	return appendSetEnv(env, keys...)
}

// appendBaseURLEnv passes a custom OPENAI_BASE_URL to the agent.
//
// §30: in broker mode the agent talks ONLY to the broker (via
// VULTURE_LLM_BROKER_URL); a custom OPENAI_BASE_URL must NOT leak to the
// agent, or provider.get_model() would litellm-wrap the model and bypass
// the broker's per-run token (→ 401). The broker holds the real gateway
// URL (VULTURE_LLM_BROKER_PROVIDER_BASE_URL). Broker off ⇒ unchanged.
func appendBaseURLEnv(env []string, withholdKey bool) []string {
	baseURL := os.Getenv("OPENAI_BASE_URL")
	if baseURL == "" {
		return env
	}
	if withholdKey {
		// 0073 P2: the agent can no longer SEE the custom endpoint, but it
		// still needs to know it is talking to one — supports_structured_output
		// and the 0070-P5 gateway context clamp both key off that shape.
		// Carry the shape without the URL or the key.
		return append(env, "VULTURE_LLM_ENDPOINT_KIND=openai-compatible")
	}
	return append(env, "OPENAI_BASE_URL="+baseURL)
}

// appendOllamaEnv passes the Ollama host for LiteLLM's Ollama provider when
// Ollama is running. LiteLLM expects OLLAMA_API_BASE, not OLLAMA_HOST.
func (l *Launcher) appendOllamaEnv(env []string) []string {
	ollamaHost := os.Getenv("OLLAMA_HOST")
	if ollamaHost == "" {
		ollamaHost = ollamaBaseURL()
	}
	if l.detect.OllamaOK {
		env = append(env, "OLLAMA_API_BASE="+ollamaHost)
	}
	return env
}

// spawnAgent starts one agent on its port, with the filtered base plus the
// launcher's own entries as its whole environment.
func (l *Launcher) spawnAgent(ctx context.Context, entry config.AgentRegistryEntry, agentDir, port, pythonBin string, spawnBase, env []string) (startedAgent, error) {
	// Feature 0069: a port already in use means someone else's agent will
	// answer our requests. Refuse rather than silently scan with foreign
	// code — the observed failure was a 5-day-old dev-tree agent serving
	// an install-mode audit.
	if err := ensurePortFree(port); err != nil {
		return startedAgent{}, fmt.Errorf("agent %s: %w", entry.Type, err)
	}

	name := "agent-" + entry.Type
	// slices.Concat, never append(spawnBase, env...): append would hand
	// every agent a slice over ONE shared backing array, so the second
	// agent's entries could overwrite the first's in place.
	full := slices.Concat(spawnBase, env)
	// Loopback only: /run scans any path the user can read and streams it
	// back, so no other machine may reach it. The backend dials localhost.
	err := l.mgr.StartWithEnv(ctx, name, agentDir, full,
		pythonBin, "-m", "uvicorn", entry.Module,
		"--host", "127.0.0.1", "--port", port,
	)
	if err != nil {
		return startedAgent{}, fmt.Errorf("start agent %s: %w", entry.Type, err)
	}
	return startedAgent{name: name, agentType: entry.Type, port: port}, nil
}

// startedAgent tracks an agent awaiting its readiness check.
type startedAgent struct {
	name      string
	agentType string
	port      string
}

// awaitAgents waits for every started agent to answer /health, concurrently so
// the wait is bounded by the slowest agent rather than their sum. A single
// agent that fails to come up fails the whole start: a partial stack produces
// an audit that silently omits whichever agent is missing.
func (l *Launcher) awaitAgents(started []startedAgent) error {
	if len(started) == 0 {
		return nil
	}
	timeout := startTimeout()
	errs := make([]error, len(started))
	var wg sync.WaitGroup
	for i, a := range started {
		wg.Add(1)
		go func(i int, a startedAgent) {
			defer wg.Done()
			probe := httpHealthProbe("http://localhost:" + a.port + "/health")
			if err := l.mgr.WaitReady(a.name, probe, timeout); err != nil {
				errs[i] = fmt.Errorf("agent %s (port %s): %w", a.agentType, a.port, err)
				return
			}
			log.Printf("started agent-%s on port %s", a.agentType, a.port)
		}(i, a)
	}
	wg.Wait()

	failed := make([]string, 0, len(errs))
	for _, err := range errs {
		if err != nil {
			failed = append(failed, err.Error())
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("%d of %d agents did not come up:\n  %s",
			len(failed), len(started), strings.Join(failed, "\n  "))
	}
	return nil
}

func (l *Launcher) startBackend(ctx context.Context) error {
	// The backend keys every plugin's run token from this value, so it must
	// hold the same token the agents get, whichever of the two starts first.
	ensureAgentToken()
	dbPath := filepath.Join(l.cfg.DataDir, "vulture.db")
	// If VULTURE_DB_DSN is set (e.g. Neon), use Postgres; otherwise SQLite.
	dbDSN := os.Getenv("VULTURE_DB_DSN")
	env := l.backendEnv(dbPath, dbDSN)

	bin, wd, args, err := l.backendCommand(ctx)
	if err != nil {
		return err
	}

	// Feature 0069: refuse to start onto an occupied port. Previously the
	// child inherited the collision, died with `bind: address already in
	// use`, and the success line below printed anyway — leaving the operator
	// believing this install was serving while a stale binary answered.
	if err := ensurePortFree(l.cfg.BackendPort); err != nil {
		return fmt.Errorf("backend: %w", err)
	}

	cmdline := append([]string{bin}, args...)
	err = l.mgr.Start(ctx, "backend", wd, env, cmdline...)
	if err != nil {
		return fmt.Errorf("start backend: %w", err)
	}

	// A successful fork is not a running server. Confirm it before claiming so.
	probe := httpHealthProbe("http://localhost:" + l.cfg.BackendPort + "/health")
	if err := l.mgr.WaitReady("backend", probe, startTimeout()); err != nil {
		return fmt.Errorf("backend did not come up: %w", err)
	}

	l.logBackendStarted(dbPath, dbDSN)
	return nil
}

// backendEnv builds the env the backend child gets on top of the launcher's
// own environment.
func (l *Launcher) backendEnv(dbPath, dbDSN string) []string {
	env := []string{
		"VULTURE_PORT=" + l.cfg.BackendPort,
		"VULTURE_DB_PATH=" + dbPath,
		"VULTURE_DB_DSN=" + dbDSN,
		"VULTURE_LOCAL_MODE=true",
	}
	// Set agent URL env vars from the registry
	for _, entry := range config.AllAgents {
		env = append(env, entry.EnvURLKey()+"=http://localhost:"+l.cfg.AgentPorts[entry.Type])
	}
	env = appendSetEnv(env, "OPENAI_API_KEY")
	// Pass Ollama embedding configuration to backend
	env = appendSetEnv(env, "VULTURE_EMBEDDING_URL", "VULTURE_EMBEDDING_MODEL")
	// Pass through optional feature flags
	return appendSetEnv(env,
		"VULTURE_JWT_SECRET",
		"VULTURE_API_KEYS_ENABLED",
		"VULTURE_READONLY",
		"VULTURE_WEBHOOK_SECRET",
		"ANTHROPIC_API_KEY",
		"GEMINI_API_KEY",
		"OPENAI_BASE_URL",
	)
}

// backendCommand returns the binary, working directory and arguments the
// backend runs with in the current mode.
func (l *Launcher) backendCommand(ctx context.Context) (bin, wd string, args []string, err error) {
	if DetectMode() == ModeInstall {
		// Install mode: the prebuilt installed binary serves the API + embedded
		// SPA. Run it via `serve` (no go build, no project tree).
		exe, exeErr := os.Executable()
		if exeErr != nil {
			return "", "", nil, fmt.Errorf("locate vulture binary: %w", exeErr)
		}
		return exe, ResolveHome(), []string{"serve"}, nil
	}
	backendDir := filepath.Join(l.cfg.ProjectRoot, "backend")
	bin = filepath.Join(backendDir, "bin", "vulture")
	if err := l.buildBackendIfStale(ctx, bin, backendDir); err != nil {
		return "", "", nil, err
	}
	return bin, backendDir, nil, nil
}

// buildBackendIfStale builds bin if the binary is missing OR older than any
// build input. Existence alone is not enough: it made the first binary ever
// built permanent, so every later source change was invisible at runtime
// while the supervisor still reported a healthy start.
func (l *Launcher) buildBackendIfStale(ctx context.Context, bin, backendDir string) error {
	if !backendNeedsRebuild(bin, backendDir) {
		return nil
	}
	log.Println("building backend binary...")
	buildCmd := fmt.Sprintf("cd %s && %s build -o bin/vulture ./cmd/vulture/", backendDir, l.detect.GoPath)
	buildProc := NewManager()
	if err := buildProc.Start(ctx, "go-build", backendDir, nil, "sh", "-c", buildCmd); err != nil {
		return fmt.Errorf("build backend: %w", err)
	}
	buildProc.WaitAll()
	return nil
}

// logBackendStarted prints the success line, naming the database in use.
func (l *Launcher) logBackendStarted(dbPath, dbDSN string) {
	if dbDSN != "" {
		// Mask the password in the log line for safety.
		masked := maskDSNPassword(dbDSN)
		log.Printf("started backend on port %s (Postgres: %s)", l.cfg.BackendPort, masked)
		return
	}
	log.Printf("started backend on port %s (SQLite: %s)", l.cfg.BackendPort, dbPath)
}

// maskDSNPassword returns the DSN with the password component replaced by
// ***. Best-effort string surgery — handles the postgres://user:pass@host
// form. Returns the input unchanged if the shape doesn't match.
func maskDSNPassword(dsn string) string {
	at := strings.LastIndex(dsn, "@")
	scheme := strings.Index(dsn, "://")
	if at == -1 || scheme == -1 || at <= scheme+3 {
		return dsn
	}
	creds := dsn[scheme+3 : at]
	colon := strings.Index(creds, ":")
	if colon == -1 {
		return dsn
	}
	user := creds[:colon]
	return dsn[:scheme+3] + user + ":***" + dsn[at:]
}

func (l *Launcher) startFrontend(ctx context.Context) error {
	frontendDir := filepath.Join(l.cfg.ProjectRoot, "frontend")

	// Check if vite binary exists (node_modules may be incomplete)
	viteBin := filepath.Join(frontendDir, "node_modules", ".bin", "vite")
	if _, err := os.Stat(viteBin); os.IsNotExist(err) {
		log.Println("installing frontend dependencies...")
		installMgr := NewManager()
		if err := installMgr.Start(ctx, "npm-install", frontendDir, nil, l.detect.NPMPath, "ci"); err != nil {
			return fmt.Errorf("npm install: %w", err)
		}
		installMgr.WaitAll()
	}

	env := []string{
		"VULTURE_PROXY_TARGET=http://localhost:" + l.cfg.BackendPort,
		"VITE_LOCAL_MODE=true",
	}

	err := l.mgr.Start(ctx, "frontend", frontendDir, env,
		l.detect.NPMPath, "run", "dev", "--", "--port", l.cfg.FrontendPort,
	)
	if err != nil {
		return fmt.Errorf("start frontend: %w", err)
	}
	log.Printf("started frontend dev server on port %s", l.cfg.FrontendPort)
	return nil
}

func printBanner(cfg *Config, mode Mode, agentsStarting bool) {
	header := "  LOCAL DEVELOPMENT MODE"
	if mode == ModeInstall {
		header = "  INSTALL MODE"
	}
	fmt.Println(`
 _    __      ____
| |  / /_  __/ / /___  __________
| | / / / / / / __/ / / / ___/ _ \
| |/ / /_/ / / /_/ /_/ / /  /  __/
|___/\__,_/_/\__/\__,_/_/   \___/
` + "\n" + header)
	fmt.Println()
	fmt.Printf("  Backend:   http://localhost:%s\n", cfg.BackendPort)
	// In install mode the backend serves the embedded SPA — the UI is the
	// backend port and there's no separate frontend server. In dev mode the
	// UI is the vite dev server on FrontendPort.
	if mode == ModeInstall {
		fmt.Printf("  UI:        http://localhost:%s\n", UIPort(mode, cfg))
	} else {
		fmt.Printf("  Frontend:  http://localhost:%s\n", cfg.FrontendPort)
	}

	// Agents line only when agents are actually being started (a CLI-only
	// install runs the backend + embedded SPA with no agent runtime).
	if agentsStarting {
		agentParts := make([]string, 0, len(config.AllAgents))
		for _, entry := range config.AllAgents {
			agentParts = append(agentParts, entry.Type+":"+cfg.AgentPorts[entry.Type])
		}
		fmt.Printf("  Agents:    %s\n", strings.Join(agentParts, "  "))
	}

	fmt.Printf("  Data:      %s\n", cfg.DataDir)

	// Show LLM/embedding configuration
	if embURL := os.Getenv("VULTURE_EMBEDDING_URL"); embURL != "" {
		embModel := os.Getenv("VULTURE_EMBEDDING_MODEL")
		if embModel == "" {
			embModel = "text-embedding-3-small"
		}
		fmt.Printf("  Embeddings: %s (%s)\n", embModel, embURL)
	}
	if llmModel := os.Getenv("VULTURE_LLM_MODEL"); llmModel != "" {
		fmt.Printf("  LLM:       %s\n", llmModel)
	}

	fmt.Println()
	fmt.Println("  Press Ctrl+C to stop all services")
	fmt.Println()
}

// extraPythonPath returns additional PYTHONPATH entries for agents that
// depend on other agent packages. For example, the discover agent imports
// prove_agent.plugins, so it needs the prove agent directory on its path.
func extraPythonPath(agentsDir, agentType string) string {
	// Map of agent type → list of other agent directories it depends on
	deps := map[string][]string{
		"discover": {"prove"},
	}
	dirs, ok := deps[agentType]
	if !ok {
		return ""
	}
	var extra string
	for _, dir := range dirs {
		extra += ":" + filepath.Join(agentsDir, dir)
	}
	return extra
}
