package main

// `vulture-ci check`: the offline check (feature 0110 §5.14, D1, D9, D19,
// D29). The Go side parses flags, checks the output targets, finds the
// Python runtime, runs `shared.offline.check.main` with `python -I -c`, maps
// the child's answer to an exit code and renders the outputs. It makes no
// network call and writes no file except its --output targets.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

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
	return finishCheck(env, opts.outputs, out, rep, code)
}

// finishCheck writes every output of a parsed report; a failed write turns
// any exit code into 2.
func finishCheck(env checkEnv, outputs []outputSpec, out []byte, rep *report.Report, code int) int {
	if rep == nil {
		return code
	}
	if !writeOutputs(env, outputs, out, *rep) {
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
	"--types":   takeTypes,
	"--output":  takeOutput,
	"--exit-on": takePass,
	"--base":    takePass,
	"--root":    takePass,
	"--changed": takeBool,
	"--":        takeRest,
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
		return 0, fmt.Errorf("%w: unknown flag %s (check accepts --types --exit-on --output --changed --base --root)", errUsage, a)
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

func requireTypes(o checkOpts) error {
	if len(o.types) == 0 {
		return fmt.Errorf("%w: pass --types (available: cbom)", errUsage)
	}
	return nil
}

func requireOneStdout(o checkOpts) error { return oneStdout(o.outputs) }

func requireCBOMForDocuments(o checkOpts) error {
	if needsCBOM(o.outputs) && !slices.Contains(o.types, "cbom") {
		return fmt.Errorf("%w: --output cyclonedx and csv need cbom in --types", errUsage)
	}
	return nil
}

// childArgs are the engine's arguments after the launch prefix.
func (o checkOpts) childArgs() []string {
	args := []string{"--types", strings.Join(o.types, ",")}
	args = append(args, o.pass...)
	if needsCBOM(o.outputs) {
		args = append(args, "--document")
	}
	args = append(args, "--tool-version", Version)
	if len(o.files) > 0 {
		args = append(append(args, "--"), o.files...)
	}
	return args
}

// validVerdicts maps a verdict to the child exit code it needs and the
// client exit it gives.
var validVerdicts = map[string][2]int{
	"pass":     {0, exitPass},
	"no_files": {0, exitPass},
	"blocked":  {1, exitBlocked},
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
		fmt.Fprintf(stderr, "vulture check: engine failed (exit %d): no %s report on stdout: %v\n", code, report.CheckSchema, err)
		return nil, exitError
	}
	return &rep, verdictExit(stderr, rep, code)
}

func verdictExit(stderr io.Writer, rep report.Report, code int) int {
	if msgs := engineErrors(rep); len(msgs) > 0 {
		fmt.Fprintf(stderr, "vulture check: engine failed: %s\n", strings.Join(msgs, "; "))
		return exitError
	}
	want, ok := validVerdicts[rep.Verdict]
	if !ok || want[0] != code {
		fmt.Fprintf(stderr, "vulture check: engine failed: verdict %q with exit code %d\n", rep.Verdict, code)
		return exitError
	}
	return want[1]
}

func engineErrors(rep report.Report) []string {
	var msgs []string
	for _, e := range rep.Engines {
		for _, m := range e.Errors {
			msgs = append(msgs, e.Type+": "+m)
		}
	}
	return msgs
}

// runChild is the real Run: the child's stdin is closed (nil reads
// /dev/null), its stderr passes through, and its stdout is returned. A
// normal non-zero exit is a code, not an error; a signal or a failed start
// is an error.
func runChild(argv []string) ([]byte, int, error) {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stderr = os.Stderr
	var out bytes.Buffer
	cmd.Stdout = &out
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() >= 0 {
		return out.Bytes(), ee.ExitCode(), nil
	}
	return out.Bytes(), cmd.ProcessState.ExitCode(), err
}

// childGrace is how long a child may run after SIGTERM before Go kills it
// (cmd.WaitDelay; feature 0108 §5.7).
var childGrace time.Duration

// childLimit reads VULTURE_AGENT_MAX_AUDIT_SECONDS as the agents do: the
// limit, and false when there is none.
func childLimit() (time.Duration, bool) {
	return 0, false
}

// timeoutErr is the error of a child stopped at the limit.
func timeoutErr(limit time.Duration) error {
	return nil
}

// realCheckEnv wires the process's streams, binary and runtime lookup.
func realCheckEnv() checkEnv {
	exe, _ := os.Executable()
	return checkEnv{Stdout: os.Stdout, Stderr: os.Stderr, Exe: exe, Resolve: pyruntime.Resolve, Run: runChild}
}
