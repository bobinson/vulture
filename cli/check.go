package main

// `vulture-ci check`: the offline check (feature 0110 §5.14, D1, D9, D19,
// D29). The Go side parses flags, checks the output targets, finds the
// Python runtime, runs `shared.offline.check.main` with `python -I -c`, maps
// the child's answer to an exit code and renders the outputs. It makes no
// network call and writes no file except its --output targets, with one
// exception (P24): Python writes the --write-baseline file, atomically, after
// a full run with no failed or partial engine (design §4.9).

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/vulture/backend/pkg/agentlimit"
	"github.com/vulture/backend/pkg/agentregistry"
	"github.com/vulture/backend/pkg/pyruntime"
	"github.com/vulture/backend/pkg/report"
)

// Version is set by the release build (-X main.Version=...) and passed to
// the engine as --tool-version.
var Version = "dev"

// Exit codes of `check` (and of the usage errors `scan` now reports).
const (
	exitPass    = 0
	exitBlocked = 1
	exitError   = 2
)

// checkEnv is everything runCheck touches outside its arguments: the two
// streams, this binary's path, the runtime lookup and the child runner.
type checkEnv struct {
	Stdout, Stderr io.Writer
	Exe            string
	Resolve        func(string) (pyruntime.Runtime, error)
	Run            func(argv []string) (stdout []byte, exitCode int, err error)
}

// checkOpts are the parsed `check` flags.
type checkOpts struct {
	types   []string
	pass    []string // flags handed to the engine as given
	files   []string
	outputs []outputSpec
	color   string // --color: auto, always or never; read by Go, never forwarded (feature 0108 §5.3)
}

// errUsage marks a usage error (exit 2, the engine never runs).
var errUsage = errors.New("usage")

// networkFlags are refused: check makes no network call in 0110 (D19).
var networkFlags = map[string]bool{"--server": true, "--api-key": true, "--publish": true}

// runCheck runs `check` with args (after the subcommand) and returns the
// exit code.
func runCheck(args []string, env checkEnv) int {
	opts, err := prepareCheck(args)
	if err != nil {
		fmt.Fprintf(env.Stderr, "vulture check: %v\n", err)
		return exitError
	}
	return launchCheck(opts, env)
}

// prepareCheck parses the flags and checks the output targets, all before
// the engine runs.
func prepareCheck(args []string) (checkOpts, error) {
	opts, err := parseCheckArgs(args)
	if err != nil {
		return opts, err
	}
	return opts, checkTargets(opts.outputs)
}

// launchCheck runs the engine and writes the outputs.
func launchCheck(opts checkOpts, env checkEnv) int {
	rt, err := env.Resolve(env.Exe)
	if err != nil {
		fmt.Fprintf(env.Stderr, "vulture check: %v\n  install the Vulture runtime: the install.sh release, or `make build-agents-dev` in a checkout\n", err)
		return exitError
	}
	out, code, runErr := env.Run(pyruntime.Argv(rt, opts.childArgs()))
	rep, code := judge(env.Stderr, out, code, runErr)
	return finishCheck(env, opts, out, rep, code)
}

// finishCheck writes every output of a parsed report; a failed write turns
// any exit code into 2.
func finishCheck(env checkEnv, opts checkOpts, out []byte, rep *report.Report, code int) int {
	if rep == nil {
		return code
	}
	text := report.TextOptions{Color: colorText(opts.color, env.Stdout)}
	if !writeOutputs(env, opts.outputs, sourceOf(out, *rep, text)) {
		return exitError
	}
	return code
}

// parseCheckArgs reads the flags; every problem is a usage error.
func parseCheckArgs(args []string) (checkOpts, error) {
	var o checkOpts
	for i := 0; i < len(args); i++ {
		n, err := o.take(args, i)
		if err != nil {
			return o, err
		}
		i += n
	}
	return o, o.validate()
}

// argHandler consumes the flag at args[i] and returns how many extra
// arguments it used.
type argHandler func(o *checkOpts, args []string, i int) (int, error)

var checkFlags = map[string]argHandler{
	"--types":          takeTypes,
	"--output":         takeOutput,
	"--exit-on":        takePass,
	"--base":           takePass,
	"--root":           takePass,
	"--changed":        takeBool,
	"--color":          takeColor,
	"--baseline":       takePass,
	"--write-baseline": takeWriteBaseline,
	"--":               takeRest,
}

// take consumes the argument at i: a refused network flag, a known flag, an
// unknown flag (an error) or a file name.
func (o *checkOpts) take(args []string, i int) (int, error) {
	a := args[i]
	if name, _, _ := strings.Cut(a, "="); networkFlags[name] {
		return 0, fmt.Errorf("%w: %s is not part of `check` yet; publishing comes with feature 0111", errUsage, name)
	}
	if h, ok := checkFlags[a]; ok {
		return h(o, args, i)
	}
	if strings.HasPrefix(a, "-") {
		return 0, fmt.Errorf("%w: unknown flag %s (check accepts %s)", errUsage, a, checkFlagList())
	}
	o.files = append(o.files, a)
	return 0, nil
}

func flagValue(args []string, i int) (string, error) {
	if i+1 >= len(args) {
		return "", fmt.Errorf("%w: %s needs a value", errUsage, args[i])
	}
	return args[i+1], nil
}

func takeTypes(o *checkOpts, args []string, i int) (int, error) {
	v, err := flagValue(args, i)
	o.types = splitTypes(v)
	return 1, err
}

func takeOutput(o *checkOpts, args []string, i int) (int, error) {
	v, err := flagValue(args, i)
	if err != nil {
		return 0, err
	}
	spec, err := parseOutputSpec(v)
	o.outputs = append(o.outputs, spec)
	return 1, err
}

func takePass(o *checkOpts, args []string, i int) (int, error) {
	v, err := flagValue(args, i)
	o.pass = append(o.pass, args[i], v)
	return 1, err
}

// takeWriteBaseline forwards --write-baseline FILE after the Lstat check of
// an --output target, so a folder or a symlink stops the run before it starts;
// Python checks the target again just before the write (design §4.9).
func takeWriteBaseline(o *checkOpts, args []string, i int) (int, error) {
	n, err := takePass(o, args, i)
	if err != nil {
		return n, err
	}
	return n, regularTarget(args[i], args[i+1])
}

// checkFlagList is the checkFlags keys except "--", sorted, joined with ", ".
func checkFlagList() string {
	keys := slices.Sorted(maps.Keys(checkFlags))
	return strings.Join(slices.DeleteFunc(keys, func(k string) bool { return k == "--" }), ", ")
}

// colorModes are the values of --color, which Go reads and never forwards.
var colorModes = []string{"auto", "always", "never"}

// takeColor checks and keeps the --color value; colorText reads it for the
// text on stdout. The engine never sees it.
func takeColor(o *checkOpts, args []string, i int) (int, error) {
	v, err := flagValue(args, i)
	if err == nil && !slices.Contains(colorModes, v) {
		err = fmt.Errorf("%w: --color takes %s, not %q", errUsage, orJoin(colorModes), v)
	}
	o.color = v
	return 1, err
}

func takeBool(o *checkOpts, args []string, i int) (int, error) {
	o.pass = append(o.pass, args[i])
	return 0, nil
}

// takeRest makes every argument after "--" a file name.
func takeRest(o *checkOpts, args []string, i int) (int, error) {
	o.files = append(o.files, args[i+1:]...)
	return len(args) - i, nil
}

// validate fills the default output (text on stdout) and applies the
// cross-flag rules.
func (o *checkOpts) validate() error {
	if len(o.outputs) == 0 {
		o.outputs = []outputSpec{{format: "text"}}
	}
	for _, rule := range []func(checkOpts) error{requireTypes, requireOneStdout, requireCBOMForDocuments} {
		if err := rule(*o); err != nil {
			return err
		}
	}
	return nil
}

// requireTypes refuses a run with no type, or with a type that has no
// offline engine, before Python starts.
func requireTypes(o checkOpts) error {
	if len(o.types) == 0 {
		return fmt.Errorf("%w: pass --types (available: %s)", errUsage, checkTypesHelp())
	}
	known := agentregistry.OfflineTypes()
	for _, t := range o.types {
		if !slices.Contains(known, t) {
			return fmt.Errorf("%w: unknown --types '%s' (available: %s)", errUsage, t, checkTypesHelp())
		}
	}
	return nil
}

func requireOneStdout(o checkOpts) error { return oneStdout(o.outputs) }

// requireCBOMForDocuments refuses a document format whose engine is not in
// --types, for every engine in documentEngine (cbom only today; the name is
// kept for the frozen messages_0108_test.go); the message names, for each
// such engine, its formats.
func requireCBOMForDocuments(o checkOpts) error {
	missing := missingDocumentEngines(o)
	if len(missing) == 0 {
		return nil
	}
	needs := make([]string, len(missing))
	for i, e := range missing {
		needs[i] = documentNeed(e)
	}
	return fmt.Errorf("%w: %s", errUsage, strings.Join(needs, "; "))
}

// missingDocumentEngines are the engines of the document outputs that
// --types leaves out, sorted, each once.
func missingDocumentEngines(o checkOpts) []string {
	var missing []string
	for _, s := range o.outputs {
		if e := documentEngine[s.format]; e != "" && !slices.Contains(o.types, e) {
			missing = append(missing, e)
		}
	}
	slices.Sort(missing)
	return slices.Compact(missing)
}

// documentNeed says which formats need engine: those documentEngine maps
// to it, in check-list order, joined with " and ".
func documentNeed(engine string) string {
	var formats []string
	for _, f := range checkFormatList {
		if documentEngine[f] == engine {
			formats = append(formats, f)
		}
	}
	return "--output " + strings.Join(formats, " and ") + " need " + engine + " in --types"
}

// childArgs are the engine's arguments after the launch prefix.
func (o checkOpts) childArgs() []string {
	args := []string{"--types", strings.Join(o.types, ",")}
	args = append(args, o.pass...)
	if needsDocument(o.outputs) {
		args = append(args, "--document")
	}
	args = append(args, "--tool-version", Version)
	if len(o.files) > 0 {
		args = append(append(args, "--"), o.files...)
	}
	return args
}

// judge maps the child's answer to an exit code (§5.14 "Exit mapping"). It
// returns the parsed report, or nil when there is nothing to render.
func judge(stderr io.Writer, out []byte, code int, runErr error) (*report.Report, int) {
	if runErr != nil {
		fmt.Fprintf(stderr, "vulture check: engine failed: %v\n", runErr)
		return nil, exitError
	}
	rep, err := report.FromCheckJSON(out)
	if err != nil {
		noReport(stderr, out, code, err)
		return nil, exitError
	}
	printNotes(stderr, rep.Notes)
	return &rep, verdictExit(stderr, rep, code)
}

// noReport says the engine gave no report, except after a usage error the
// engine found: exit 2 with nothing on stdout, its own "vulture check:
// error:" line already printed (a bad --baseline file, F7, F8, F14).
func noReport(stderr io.Writer, out []byte, code int, err error) {
	if code == exitError && len(out) == 0 {
		return
	}
	fmt.Fprintf(stderr, "vulture check: engine failed (exit %d): no %s report on stdout: %v\n", code, report.CheckSchema, err)
}

// printNotes prints each line the report parser wrote, once, before any
// output; the exit code does not change (feature 0108 §5.2).
func printNotes(stderr io.Writer, notes []string) {
	for _, n := range notes {
		fmt.Fprintf(stderr, "vulture check: note: %s\n", n)
	}
}

func verdictExit(stderr io.Writer, rep report.Report, code int) int {
	if msgs := engineErrors(rep); len(msgs) > 0 {
		fmt.Fprintf(stderr, "vulture check: engine failed: %s\n", strings.Join(msgs, "; "))
		return exitError
	}
	want, ok := report.VerdictExit(rep.Verdict) // the child exits with the code it gives
	if !ok || want != code {
		fmt.Fprintf(stderr, "vulture check: engine failed: verdict %q with exit code %d\n", rep.Verdict, code)
		return exitError
	}
	return want
}

func engineErrors(rep report.Report) []string {
	var msgs []string
	for _, e := range rep.Engines {
		for _, m := range e.Errors {
			msgs = append(msgs, report.CleanText(e.Type+": "+m))
		}
	}
	return msgs
}

// runChild is the real Run: the child's stdin is closed (nil reads
// /dev/null), its stderr passes through, and its stdout is returned. A
// normal non-zero exit is a code, not an error; a signal or a failed start
// is an error. Past the VULTURE_AGENT_MAX_AUDIT_SECONDS limit the child gets
// SIGTERM, then SIGKILL after childGrace, and the answer is the timeout
// error whatever the child's exit code (feature 0108 §5.7).
func runChild(argv []string) ([]byte, int, error) {
	ctx, cancel, limit := childContext()
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = childGrace
	cmd.Stderr = os.Stderr
	var out bytes.Buffer
	cmd.Stdout = &out
	err := cmd.Run()
	if ctx.Err() != nil {
		return out.Bytes(), -1, timeoutErr(limit)
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() >= 0 {
		return out.Bytes(), ee.ExitCode(), nil
	}
	return out.Bytes(), cmd.ProcessState.ExitCode(), err
}

// childGrace is how long a child may run after SIGTERM before Go kills it
// (cmd.WaitDelay; feature 0108 §5.7).
var childGrace = 5 * time.Second

// childLimit reads VULTURE_AGENT_MAX_AUDIT_SECONDS as the agents do
// (agentlimit.Seconds, the twin of _safe_int_env): the limit, and false when
// there is none (0 or less). A value that is not an integer is the agents'
// default with one warning, as the agents log invalid_env_int. A value too
// large for a Duration is cut to the largest one.
func childLimit() (time.Duration, bool) {
	value := os.Getenv(agentlimit.Var)
	n, valid := agentlimit.Seconds(value)
	if !valid {
		fmt.Fprintf(os.Stderr, "vulture check: warning: %s=%q is not an integer; using %ds\n", agentlimit.Var, value, n)
	}
	return time.Duration(min(n, math.MaxInt64/int64(time.Second))) * time.Second, n > 0
}

// childContext is the child's context: with the limit's deadline, or none.
func childContext() (context.Context, context.CancelFunc, time.Duration) {
	limit, ok := childLimit()
	if !ok {
		ctx, cancel := context.WithCancel(context.Background())
		return ctx, cancel, 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	return ctx, cancel, limit
}

// timeoutErr is the error of a child stopped at the limit, in whole seconds.
func timeoutErr(limit time.Duration) error {
	return fmt.Errorf("timed out after %ds (VULTURE_AGENT_MAX_AUDIT_SECONDS; raise it, or 0 for no limit)", int64(limit/time.Second))
}

// checkTypesHelp is the check --types help list: the offline types.
func checkTypesHelp() string { return strings.Join(agentregistry.OfflineTypes(), ", ") }

// helpIndent starts a continuation line of a help option.
const helpIndent = "\n                                "

// checkGateHelp is the check --exit-on help text: each offline type's
// default gate, then how to turn every gate off, one per line.
func checkGateHelp() string {
	var parts []string
	for _, t := range agentregistry.OfflineTypes() {
		parts = append(parts, gateWords(t, agentregistry.DefaultGate(t)))
	}
	return strings.Join(append(parts, "--exit-on none turns every gate off"), ";"+helpIndent)
}

// gateWords names one type's default gate ("" = alert-only).
func gateWords(agentType, gate string) string {
	if gate == "" {
		return agentType + " never blocks unless --exit-on is given"
	}
	return agentType + " blocks at " + gate
}

// scanHelpFormats are the two lists of the scan/prove --output help line:
// the scan formats that need no cbom ("text" marked as the default), and
// the cbom formats, each in scan-list order.
func scanHelpFormats() (plain, docs string) {
	var p, d []string
	for _, f := range scanFormatList {
		switch {
		case cbomFormats[f]:
			d = append(d, f)
		case f == "text":
			p = append(p, f+" (default)")
		default:
			p = append(p, f)
		}
	}
	return strings.Join(p, ", "), strings.Join(d, ", ")
}

// realCheckEnv wires the process's streams, binary and runtime lookup.
func realCheckEnv() checkEnv {
	exe, _ := os.Executable()
	return checkEnv{Stdout: os.Stdout, Stderr: os.Stderr, Exe: exe, Resolve: pyruntime.Resolve, Run: runChild}
}
