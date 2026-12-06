package localdev

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vulture/backend/internal/config"
)

// These tests pin the exact current behaviour of startAgents, startBackend
// and setupOllama: what env each child gets, in which order, what is logged
// and which error comes back. They exist so those functions can be split
// into smaller helpers without changing anything a caller can see.

// charCall is one spawn seen by charManager.
type charCall struct {
	name, dir string
	env       []string
	args      []string
	inherit   bool
}

// charManager records every spawn and can be told to fail.
type charManager struct {
	calls    []charCall
	startErr error
	readyErr error
	readied  []string
}

func (m *charManager) Start(_ context.Context, name, dir string, env []string, args ...string) error {
	m.calls = append(m.calls, charCall{name: name, dir: dir, env: env, args: args, inherit: true})
	return m.startErr
}

func (m *charManager) StartWithEnv(_ context.Context, name, dir string, env []string, args ...string) error {
	m.calls = append(m.calls, charCall{name: name, dir: dir, env: env, args: args})
	return m.startErr
}

func (m *charManager) WaitReady(name string, _ func() bool, _ time.Duration) error {
	m.readied = append(m.readied, name)
	return m.readyErr
}
func (m *charManager) WaitAll()                {}
func (m *charManager) StopAll()                {}
func (m *charManager) Status() []ProcessStatus { return nil }

// captureLog sends the standard logger to a buffer, with no prefix and no
// time stamp, for the rest of the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	oldOut, oldFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(oldOut)
		log.SetFlags(oldFlags)
	})
	return &buf
}

// clearLaunchEnv blanks every variable the launcher reads, so the host
// running the tests cannot change the outcome. t.Setenv restores them.
func clearLaunchEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"OPENAI_API_KEY", "OPENAI_BASE_URL", "ANTHROPIC_API_KEY", "GEMINI_API_KEY",
		"VULTURE_LLM_MODEL", "VULTURE_USE_LLM", "VULTURE_LLM_CTX_SIZE",
		"VULTURE_LLM_MAX_OUTPUT_TOKENS", "VULTURE_LOOP_GLOBAL_LIMIT",
		"OLLAMA_HOST", "VULTURE_LLM_BROKER", "VULTURE_LLM_BROKER_URL",
		"VULTURE_LLM_BROKER_LISTEN", "VULTURE_EMBEDDING_URL", "VULTURE_EMBEDDING_MODEL",
		"VULTURE_DB_DSN", "VULTURE_JWT_SECRET", "VULTURE_API_KEYS_ENABLED",
		"VULTURE_READONLY", "VULTURE_WEBHOOK_SECRET", "VULTURE_REQUIRE_LLM",
	} {
		t.Setenv(k, "")
	}
	t.Setenv("VULTURE_AGENT_TOKEN", "char-token")
	// A home with no VERSION file keeps the launcher in dev mode.
	t.Setenv("VULTURE_HOME", t.TempDir())
}

// charAgentLauncher builds a launcher where only the named agents have a
// directory on disk, every agent has a free port, and python is fixed.
func charAgentLauncher(t *testing.T, mgr ProcessManager, ollamaOK bool, dirs ...string) *Launcher {
	t.Helper()
	root := t.TempDir()
	for _, d := range append([]string{"shared"}, dirs...) {
		if err := os.MkdirAll(filepath.Join(root, "agents", d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cfg := DefaultConfig(root)
	for agentType := range cfg.AgentPorts {
		cfg.AgentPorts[agentType] = freePort(t)
	}
	cfg.BackendPort = "18999"
	return &Launcher{cfg: cfg, mgr: mgr, detect: &Detect{PythonPath: "/char/python", OllamaOK: ollamaOK}}
}

// agentEntry returns the registry entry of the given type.
func agentEntry(t *testing.T, agentType string) config.AgentRegistryEntry {
	t.Helper()
	for _, e := range config.AllAgents {
		if e.Type == agentType {
			return e
		}
	}
	t.Fatalf("no agent %q in the registry", agentType)
	return config.AgentRegistryEntry{}
}

// tailOf returns the last n entries of env.
func tailOf(t *testing.T, env []string, n int) []string {
	t.Helper()
	if len(env) < n {
		t.Fatalf("env has %d entries, want at least %d", len(env), n)
	}
	return env[len(env)-n:]
}

func TestCharStartAgentsEnvBrokerOff(t *testing.T) {
	clearLaunchEnv(t)
	t.Setenv("OPENAI_API_KEY", "k-openai")
	t.Setenv("OPENAI_BASE_URL", "http://gw")
	t.Setenv("ANTHROPIC_API_KEY", "k-anth")
	t.Setenv("GEMINI_API_KEY", "k-gem")
	t.Setenv("VULTURE_LLM_MODEL", "m1")
	t.Setenv("VULTURE_USE_LLM", "true")
	t.Setenv("VULTURE_LLM_BROKER", "off")
	t.Setenv("VULTURE_LLM_CTX_SIZE", "1000")
	t.Setenv("VULTURE_LLM_MAX_OUTPUT_TOKENS", "200")
	t.Setenv("VULTURE_LOOP_GLOBAL_LIMIT", "30")
	t.Setenv("OLLAMA_HOST", "http://oll:1")

	mgr := &charManager{}
	disc := agentEntry(t, "discover")
	l := charAgentLauncher(t, mgr, true, disc.DirName)
	if err := l.startAgents(context.Background()); err != nil {
		t.Fatalf("startAgents: %v", err)
	}
	if len(mgr.calls) != 1 {
		t.Fatalf("got %d spawns, want 1", len(mgr.calls))
	}
	c := mgr.calls[0]
	agentsDir := filepath.Join(l.cfg.ProjectRoot, "agents")
	agentDir := filepath.Join(agentsDir, disc.DirName)
	port := l.cfg.AgentPorts["discover"]
	want := []string{
		"VULTURE_AGENT_PORT=" + port,
		"VULTURE_BACKEND_URL=http://localhost:18999",
		"PYTHONPATH=" + agentsDir + "/shared:" + agentDir + ":" + filepath.Join(agentsDir, "prove"),
		"PYTHONNOUSERSITE=1",
		"VULTURE_DISCOVER_URL=http://localhost:" + port,
		"OPENAI_API_KEY=k-openai",
		"OPENAI_BASE_URL=http://gw",
		"VULTURE_LLM_MODEL=m1",
		"VULTURE_USE_LLM=true",
		"OLLAMA_API_BASE=http://oll:1",
		"ANTHROPIC_API_KEY=k-anth",
		"GEMINI_API_KEY=k-gem",
		"VULTURE_LLM_CTX_SIZE=1000",
		"VULTURE_LLM_MAX_OUTPUT_TOKENS=200",
		"VULTURE_LOOP_GLOBAL_LIMIT=30",
		"OPENAI_AGENTS_DISABLE_TRACING=1",
	}
	if got := tailOf(t, c.env, len(want)); !slices.Equal(got, want) {
		t.Errorf("env tail:\n got %q\nwant %q", got, want)
	}
	wantArgs := []string{"/char/python", "-m", "uvicorn", disc.Module, "--host", "127.0.0.1", "--port", port}
	if c.name != "agent-discover" || c.dir != agentDir || c.inherit || !slices.Equal(c.args, wantArgs) {
		t.Errorf("spawn = %+v", c)
	}
	if !slices.Equal(mgr.readied, []string{"agent-discover"}) {
		t.Errorf("readied = %v", mgr.readied)
	}
}

func TestCharStartAgentsEnvBrokerOn(t *testing.T) {
	clearLaunchEnv(t)
	t.Setenv("OPENAI_API_KEY", "k-openai")
	t.Setenv("OPENAI_BASE_URL", "http://gw")
	t.Setenv("ANTHROPIC_API_KEY", "k-anth")
	t.Setenv("GEMINI_API_KEY", "k-gem")
	t.Setenv("VULTURE_USE_LLM", "true")
	t.Setenv("VULTURE_LLM_BROKER_URL", "http://broker:9")

	mgr := &charManager{}
	first := config.AllAgents[0]
	l := charAgentLauncher(t, mgr, false, first.DirName)
	l.cfg.AgentPorts["discover"] = ""
	if err := l.startAgents(context.Background()); err != nil {
		t.Fatalf("startAgents: %v", err)
	}
	c := mgr.calls[0]
	agentsDir := filepath.Join(l.cfg.ProjectRoot, "agents")
	want := []string{
		"VULTURE_AGENT_PORT=" + l.cfg.AgentPorts[first.Type],
		"VULTURE_BACKEND_URL=http://localhost:18999",
		"PYTHONPATH=" + agentsDir + "/shared:" + filepath.Join(agentsDir, first.DirName) + extraPythonPath(agentsDir, first.Type),
		"PYTHONNOUSERSITE=1",
		"VULTURE_LLM_ENDPOINT_KIND=openai-compatible",
		"VULTURE_USE_LLM=true",
		"VULTURE_LLM_BROKER=on",
		"VULTURE_LLM_BROKER_URL=http://broker:9",
		"OPENAI_AGENTS_DISABLE_TRACING=1",
	}
	if got := tailOf(t, c.env, len(want)); !slices.Equal(got, want) {
		t.Errorf("env tail:\n got %q\nwant %q", got, want)
	}
	for _, kv := range c.env {
		for _, k := range []string{"OPENAI_API_KEY=", "ANTHROPIC_API_KEY=", "GEMINI_API_KEY=", "OPENAI_BASE_URL="} {
			if strings.HasPrefix(kv, k) {
				t.Errorf("broker mode leaked %q", kv)
			}
		}
	}
}

func TestCharStartAgentsOllamaDefaultHost(t *testing.T) {
	clearLaunchEnv(t)
	mgr := &charManager{}
	first := config.AllAgents[0]
	l := charAgentLauncher(t, mgr, true, first.DirName)
	if err := l.startAgents(context.Background()); err != nil {
		t.Fatalf("startAgents: %v", err)
	}
	if v, ok := lastValue(mgr.calls[0].env, "OLLAMA_API_BASE"); !ok || v != "http://localhost:11434" {
		t.Errorf("OLLAMA_API_BASE = %q, %v", v, ok)
	}
}

func TestCharStartAgentsSkipsMissingDirs(t *testing.T) {
	clearLaunchEnv(t)
	buf := captureLog(t)
	mgr := &charManager{}
	l := charAgentLauncher(t, mgr, false)
	if err := l.startAgents(context.Background()); err != nil {
		t.Fatalf("startAgents: %v", err)
	}
	if len(mgr.calls) != 0 || len(mgr.readied) != 0 {
		t.Errorf("spawned %d, readied %d; want none", len(mgr.calls), len(mgr.readied))
	}
	var want strings.Builder
	for _, e := range config.AllAgents {
		want.WriteString("skipping agent " + e.Type + ": directory not found\n")
	}
	if buf.String() != want.String() {
		t.Errorf("log:\n got %q\nwant %q", buf.String(), want.String())
	}
}

func TestCharStartAgentsPortBusy(t *testing.T) {
	clearLaunchEnv(t)
	mgr := &charManager{}
	first := config.AllAgents[0]
	l := charAgentLauncher(t, mgr, false, first.DirName)
	port, release := listenOn(t)
	defer release()
	l.cfg.AgentPorts[first.Type] = port
	err := l.startAgents(context.Background())
	wantPrefix := "agent " + first.Type + ": port " + port + " is already in use"
	if err == nil || !strings.HasPrefix(err.Error(), wantPrefix) {
		t.Fatalf("err = %v, want prefix %q", err, wantPrefix)
	}
	if len(mgr.calls) != 0 {
		t.Errorf("spawned on a busy port")
	}
}

func TestCharStartAgentsSpawnError(t *testing.T) {
	clearLaunchEnv(t)
	boom := errors.New("boom")
	mgr := &charManager{startErr: boom}
	first := config.AllAgents[0]
	l := charAgentLauncher(t, mgr, false, first.DirName)
	err := l.startAgents(context.Background())
	if err == nil || err.Error() != "start agent "+first.Type+": boom" || !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	if len(mgr.readied) != 0 {
		t.Errorf("readied after a failed spawn")
	}
}

// charBackendLauncher builds a launcher for startBackend with a free port.
func charBackendLauncher(t *testing.T, mgr ProcessManager) *Launcher {
	t.Helper()
	root := t.TempDir()
	cfg := DefaultConfig(root)
	cfg.DataDir = filepath.Join(root, "data")
	cfg.BackendPort = freePort(t)
	for agentType := range cfg.AgentPorts {
		cfg.AgentPorts[agentType] = "3" + agentType
	}
	return &Launcher{cfg: cfg, mgr: mgr, detect: &Detect{GoPath: "true"}}
}

// wantBackendEnv is the env startBackend builds before the pass-through keys.
func wantBackendEnv(l *Launcher, dsn string) []string {
	env := []string{
		"VULTURE_PORT=" + l.cfg.BackendPort,
		"VULTURE_DB_PATH=" + filepath.Join(l.cfg.DataDir, "vulture.db"),
		"VULTURE_DB_DSN=" + dsn,
		"VULTURE_LOCAL_MODE=true",
	}
	for _, e := range config.AllAgents {
		env = append(env, e.EnvURLKey()+"=http://localhost:"+l.cfg.AgentPorts[e.Type])
	}
	return env
}

func TestCharStartBackendInstallModeAllEnv(t *testing.T) {
	clearLaunchEnv(t)
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, "VERSION"), []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	mgr := &charManager{}
	l := charBackendLauncher(t, mgr)
	t.Setenv("VULTURE_HOME", home)
	t.Setenv("VULTURE_DB_DSN", "postgres://u:secret@h/db")
	t.Setenv("OPENAI_API_KEY", "k1")
	t.Setenv("VULTURE_EMBEDDING_URL", "http://emb")
	t.Setenv("VULTURE_EMBEDDING_MODEL", "em")
	t.Setenv("VULTURE_JWT_SECRET", "jwt")
	t.Setenv("VULTURE_API_KEYS_ENABLED", "true")
	t.Setenv("VULTURE_READONLY", "ro")
	t.Setenv("VULTURE_WEBHOOK_SECRET", "wh")
	t.Setenv("ANTHROPIC_API_KEY", "ka")
	t.Setenv("GEMINI_API_KEY", "kg")
	t.Setenv("OPENAI_BASE_URL", "http://gw")
	buf := captureLog(t)

	if err := l.startBackend(context.Background()); err != nil {
		t.Fatalf("startBackend: %v", err)
	}
	want := append(wantBackendEnv(l, "postgres://u:secret@h/db"),
		"OPENAI_API_KEY=k1",
		"VULTURE_EMBEDDING_URL=http://emb",
		"VULTURE_EMBEDDING_MODEL=em",
		"VULTURE_JWT_SECRET=jwt",
		"VULTURE_API_KEYS_ENABLED=true",
		"VULTURE_READONLY=ro",
		"VULTURE_WEBHOOK_SECRET=wh",
		"ANTHROPIC_API_KEY=ka",
		"GEMINI_API_KEY=kg",
		"OPENAI_BASE_URL=http://gw",
	)
	if len(mgr.calls) != 1 {
		t.Fatalf("got %d spawns", len(mgr.calls))
	}
	c := mgr.calls[0]
	exe, _ := os.Executable()
	if c.name != "backend" || c.dir != home || !c.inherit || !slices.Equal(c.args, []string{exe, "serve"}) {
		t.Errorf("spawn = %+v", c)
	}
	if !slices.Equal(c.env, want) {
		t.Errorf("env:\n got %q\nwant %q", c.env, want)
	}
	if !slices.Equal(mgr.readied, []string{"backend"}) {
		t.Errorf("readied = %v", mgr.readied)
	}
	wantLog := "started backend on port " + l.cfg.BackendPort + " (Postgres: " + maskDSNPassword("postgres://u:secret@h/db") + ")\n"
	if buf.String() != wantLog {
		t.Errorf("log = %q, want %q", buf.String(), wantLog)
	}
}

func TestCharStartBackendDevModeNoRebuild(t *testing.T) {
	clearLaunchEnv(t)
	mgr := &charManager{}
	l := charBackendLauncher(t, mgr)
	backendDir := filepath.Join(l.cfg.ProjectRoot, "backend")
	bin := filepath.Join(backendDir, "bin", "vulture")
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	buf := captureLog(t)
	if err := l.startBackend(context.Background()); err != nil {
		t.Fatalf("startBackend: %v", err)
	}
	c := mgr.calls[0]
	if c.dir != backendDir || !slices.Equal(c.args, []string{bin}) {
		t.Errorf("spawn = %+v", c)
	}
	if !slices.Equal(c.env, wantBackendEnv(l, "")) {
		t.Errorf("env = %q", c.env)
	}
	wantLog := "started backend on port " + l.cfg.BackendPort + " (SQLite: " + filepath.Join(l.cfg.DataDir, "vulture.db") + ")\n"
	if buf.String() != wantLog {
		t.Errorf("log = %q, want %q", buf.String(), wantLog)
	}
}

func TestCharStartBackendDevModeRebuilds(t *testing.T) {
	clearLaunchEnv(t)
	mgr := &charManager{}
	l := charBackendLauncher(t, mgr)
	if err := os.MkdirAll(filepath.Join(l.cfg.ProjectRoot, "backend"), 0o755); err != nil {
		t.Fatal(err)
	}
	// GoPath "true" makes the build a no-op that succeeds.
	buf := captureLog(t)
	if err := l.startBackend(context.Background()); err != nil {
		t.Fatalf("startBackend: %v", err)
	}
	if !strings.HasPrefix(buf.String(), "building backend binary...\n") {
		t.Errorf("log = %q", buf.String())
	}
	if len(mgr.calls) != 1 || mgr.calls[0].name != "backend" {
		t.Errorf("calls = %+v", mgr.calls)
	}
}

func TestCharStartBackendBuildStartError(t *testing.T) {
	clearLaunchEnv(t)
	mgr := &charManager{}
	// No backend directory: the build child cannot start in it.
	l := charBackendLauncher(t, mgr)
	err := l.startBackend(context.Background())
	if err == nil || !strings.HasPrefix(err.Error(), "build backend: start go-build: ") {
		t.Fatalf("err = %v", err)
	}
	if len(mgr.calls) != 0 {
		t.Errorf("spawned after a failed build")
	}
}

func TestCharStartBackendPortBusy(t *testing.T) {
	clearLaunchEnv(t)
	t.Setenv("VULTURE_HOME", installHome(t))
	mgr := &charManager{}
	l := charBackendLauncher(t, mgr)
	port, release := listenOn(t)
	defer release()
	l.cfg.BackendPort = port
	err := l.startBackend(context.Background())
	if err == nil || !strings.HasPrefix(err.Error(), "backend: port "+port+" is already in use") {
		t.Fatalf("err = %v", err)
	}
	if len(mgr.calls) != 0 {
		t.Errorf("spawned on a busy port")
	}
}

func TestCharStartBackendSpawnError(t *testing.T) {
	clearLaunchEnv(t)
	t.Setenv("VULTURE_HOME", installHome(t))
	boom := errors.New("boom")
	mgr := &charManager{startErr: boom}
	l := charBackendLauncher(t, mgr)
	err := l.startBackend(context.Background())
	if err == nil || err.Error() != "start backend: boom" || !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	if len(mgr.readied) != 0 {
		t.Errorf("waited after a failed spawn")
	}
}

func TestCharStartBackendNotReady(t *testing.T) {
	clearLaunchEnv(t)
	t.Setenv("VULTURE_HOME", installHome(t))
	late := errors.New("late")
	mgr := &charManager{readyErr: late}
	l := charBackendLauncher(t, mgr)
	buf := captureLog(t)
	err := l.startBackend(context.Background())
	if err == nil || err.Error() != "backend did not come up: late" || !errors.Is(err, late) {
		t.Fatalf("err = %v", err)
	}
	if buf.Len() != 0 {
		t.Errorf("logged %q on a failed start", buf.String())
	}
}

// installHome returns a VULTURE_HOME that puts the launcher in install mode.
func installHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, "VERSION"), []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	return home
}

// fakeOllama puts a shell script named ollama first on PATH. `show M`
// succeeds when the file have/M exists; `pull M` succeeds (and creates it)
// unless the file fail/M exists. Every call is appended to calls.log.
func fakeOllama(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, d := range []string{"have", "fail"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	script := `#!/bin/sh
d="` + dir + `"
m=$(echo "$2" | tr ':' '_')
echo "$1 $2" >> "$d/calls.log"
case "$1" in
show) test -f "$d/have/$m" ;;
pull) if [ -f "$d/fail/$m" ]; then exit 3; fi; touch "$d/have/$m" ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "ollama"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return dir
}

func touch(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
}

func readCalls(t *testing.T, dir string) string {
	t.Helper()
	b, _ := os.ReadFile(filepath.Join(dir, "calls.log"))
	return string(b)
}

func TestCharSetupOllamaNotInstalled(t *testing.T) {
	clearLaunchEnv(t)
	buf := captureLog(t)
	l := &Launcher{detect: &Detect{}}
	l.setupOllama(context.Background())
	if buf.Len() != 0 || os.Getenv("VULTURE_EMBEDDING_URL") != "" {
		t.Errorf("acted without ollama: log %q", buf.String())
	}
}

func TestCharSetupOllamaNotRunning(t *testing.T) {
	clearLaunchEnv(t)
	buf := captureLog(t)
	l := &Launcher{detect: &Detect{OllamaPath: "/x/ollama"}}
	l.setupOllama(context.Background())
	if buf.String() != "Ollama installed but not running. Start it with: ollama serve\n" {
		t.Errorf("log = %q", buf.String())
	}
	if os.Getenv("VULTURE_EMBEDDING_URL") != "" || os.Getenv("VULTURE_LLM_MODEL") != "" {
		t.Errorf("env changed")
	}
}

func TestCharSetupOllamaModelsPresent(t *testing.T) {
	clearLaunchEnv(t)
	t.Setenv("OLLAMA_HOST", "http://oll:2")
	dir := fakeOllama(t)
	touch(t, filepath.Join(dir, "have", "nomic-embed-text"))
	touch(t, filepath.Join(dir, "have", "qwen3_1.7b"))
	buf := captureLog(t)
	l := &Launcher{detect: &Detect{OllamaPath: "/x/ollama", OllamaOK: true}}
	l.setupOllama(context.Background())
	wantLog := "Ollama detected and running\n" +
		"  nomic-embed-text embedding model available\n" +
		"  qwen3:1.7b LLM model available\n"
	if buf.String() != wantLog {
		t.Errorf("log = %q", buf.String())
	}
	if got := readCalls(t, dir); got != "show nomic-embed-text\nshow qwen3:1.7b\n" {
		t.Errorf("calls = %q", got)
	}
	assertEnv(t, map[string]string{
		"VULTURE_EMBEDDING_URL":   "http://oll:2/v1",
		"VULTURE_EMBEDDING_MODEL": "nomic-embed-text",
		"VULTURE_LLM_MODEL":       "qwen3:1.7b",
		"VULTURE_USE_LLM":         "true",
	})
}

func TestCharSetupOllamaPullsMissingModels(t *testing.T) {
	clearLaunchEnv(t)
	dir := fakeOllama(t)
	buf := captureLog(t)
	l := &Launcher{detect: &Detect{OllamaPath: "/x/ollama", OllamaOK: true}}
	l.setupOllama(context.Background())
	wantLog := "Ollama detected and running\n" +
		"  Pulling nomic-embed-text embedding model...\n" +
		"  nomic-embed-text ready\n" +
		"  Pulling qwen3:1.7b LLM model...\n" +
		"  qwen3:1.7b ready\n"
	if buf.String() != wantLog {
		t.Errorf("log = %q", buf.String())
	}
	want := "show nomic-embed-text\npull nomic-embed-text\nshow qwen3:1.7b\npull qwen3:1.7b\n"
	if got := readCalls(t, dir); got != want {
		t.Errorf("calls = %q", got)
	}
	assertEnv(t, map[string]string{
		"VULTURE_EMBEDDING_URL":   "http://localhost:11434/v1",
		"VULTURE_EMBEDDING_MODEL": "nomic-embed-text",
		"VULTURE_LLM_MODEL":       "qwen3:1.7b",
		"VULTURE_USE_LLM":         "true",
	})
}

func TestCharSetupOllamaPullFails(t *testing.T) {
	clearLaunchEnv(t)
	dir := fakeOllama(t)
	touch(t, filepath.Join(dir, "fail", "nomic-embed-text"))
	touch(t, filepath.Join(dir, "fail", "qwen3_1.7b"))
	buf := captureLog(t)
	l := &Launcher{detect: &Detect{OllamaPath: "/x/ollama", OllamaOK: true}}
	l.setupOllama(context.Background())
	wantLog := "Ollama detected and running\n" +
		"  Pulling nomic-embed-text embedding model...\n" +
		"  warning: failed to pull nomic-embed-text: exit status 3\n" +
		"  Pulling qwen3:1.7b LLM model...\n" +
		"  warning: failed to pull qwen3:1.7b: exit status 3\n"
	if buf.String() != wantLog {
		t.Errorf("log = %q", buf.String())
	}
	assertEnv(t, map[string]string{
		"VULTURE_EMBEDDING_URL":   "",
		"VULTURE_EMBEDDING_MODEL": "",
		"VULTURE_LLM_MODEL":       "",
		"VULTURE_USE_LLM":         "",
	})
}

func TestCharSetupOllamaRespectsUserChoice(t *testing.T) {
	cases := map[string]map[string]string{
		"cloud key":      {"OPENAI_API_KEY": "k"},
		"explicit model": {"VULTURE_LLM_MODEL": "mine"},
	}
	for name, env := range cases {
		t.Run(name, func(t *testing.T) {
			clearLaunchEnv(t)
			t.Setenv("VULTURE_EMBEDDING_URL", "http://mine")
			for k, v := range env {
				t.Setenv(k, v)
			}
			dir := fakeOllama(t)
			buf := captureLog(t)
			l := &Launcher{detect: &Detect{OllamaPath: "/x/ollama", OllamaOK: true}}
			l.setupOllama(context.Background())
			if buf.String() != "Ollama detected and running\n" {
				t.Errorf("log = %q", buf.String())
			}
			if got := readCalls(t, dir); got != "" {
				t.Errorf("calls = %q", got)
			}
			if os.Getenv("VULTURE_EMBEDDING_URL") != "http://mine" || os.Getenv("VULTURE_USE_LLM") != "" {
				t.Errorf("env changed")
			}
		})
	}
}

func assertEnv(t *testing.T, want map[string]string) {
	t.Helper()
	for k, v := range want {
		if got := os.Getenv(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
}
