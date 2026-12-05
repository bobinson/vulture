package pluginsupervisor

// Characterization tests for buildEnvArgs. They pin the exact argv, error
// text and log lines it gives today, so splitting the function into helpers
// cannot change what it does.

import (
	"bytes"
	"log"
	"reflect"
	"strings"
	"testing"

	"github.com/vulture/backend/pkg/pluginregistry"
)

// envTestPlugin returns a plugin that declares the given env lists.
func envTestPlugin(network string, required, optional []any) pluginregistry.Plugin {
	return pluginregistry.Plugin{
		Manifest: pluginregistry.Manifest{
			Plugin: pluginregistry.PluginBlock{Name: "envp"},
			Runtime: pluginregistry.RuntimeBlock{
				Type:    pluginregistry.RuntimeContainer,
				Network: network,
				Env:     map[string]any{"required": required, "optional": optional},
			},
		},
	}
}

// captureLog sends the standard logger to a buffer for one test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	})
	return &buf
}

func TestBuildEnvArgs_FullOrderAndLogs_Complexity(t *testing.T) {
	t.Setenv("ENVP_PLAIN", "1")
	t.Setenv("ENVP_API_TOKEN", "x")
	t.Setenv("ENVP_OPT", "1")
	t.Setenv("ENVP_OPT_SECRET", "x")
	t.Setenv("VULTURE_JWT_SECRET", "x")
	buf := captureLog(t)

	p := envTestPlugin("internal",
		[]any{"ENVP_PLAIN", "ENVP_API_TOKEN"},
		[]any{"VULTURE_JWT_SECRET", "ENVP_UNSET_OPTIONAL_XYZ", "ENVP_OPT", "ENVP_OPT_SECRET"})
	got, err := buildEnvArgs(p, Options{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{
		"-e", "HOME=/tmp",
		"-e", "ENVP_PLAIN",
		"-e", "ENVP_API_TOKEN",
		"-e", "ENVP_OPT",
		"-e", "ENVP_OPT_SECRET",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("argv = %v; want %v", got, want)
	}
	wantLog := "WARN plugin envp: forwarding credential-shaped env ENVP_API_TOKEN\n" +
		"WARN plugin envp: refusing to forward protected backend secret VULTURE_JWT_SECRET\n" +
		"WARN plugin envp: forwarding credential-shaped env ENVP_OPT_SECRET\n"
	if buf.String() != wantLog {
		t.Fatalf("log = %q; want %q", buf.String(), wantLog)
	}
}

func TestBuildEnvArgs_HostNetwork_Complexity(t *testing.T) {
	cases := []struct {
		name    string
		network string
		vm      bool
		want    []string
	}{
		{"host", "host", false, []string{"-e", "HOME=/tmp", "-e", "VULTURE_BIND_HOST=127.0.0.1"}},
		{"host bridged on VM", "host", true, []string{"-e", "HOME=/tmp"}},
		{"internal on VM", "internal", true, []string{"-e", "HOME=/tmp"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := buildEnvArgs(envTestPlugin(tc.network, nil, nil), Options{HostNetworkIsVM: tc.vm})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("argv = %v; want %v", got, tc.want)
			}
		})
	}
}

func TestBuildEnvArgs_Errors_Complexity(t *testing.T) {
	t.Setenv("VULTURE_JWT_SECRET", "x")
	t.Setenv("ENVP_API_TOKEN", "x")
	cases := []struct {
		name     string
		required []any
		wantErr  string
		wantLog  string
	}{
		{"backend secret", []any{"VULTURE_JWT_SECRET"},
			"plugin envp: env VULTURE_JWT_SECRET is a protected backend secret and cannot be forwarded", ""},
		{"unset", []any{"ENVP_UNSET_REQUIRED_XYZ"},
			"plugin envp: required env ENVP_UNSET_REQUIRED_XYZ not set", ""},
		{"stops at first error", []any{"ENVP_API_TOKEN", "ENVP_UNSET_REQUIRED_XYZ", "VULTURE_JWT_SECRET"},
			"plugin envp: required env ENVP_UNSET_REQUIRED_XYZ not set",
			"WARN plugin envp: forwarding credential-shaped env ENVP_API_TOKEN\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			buf := captureLog(t)
			got, err := buildEnvArgs(envTestPlugin("host", tc.required, []any{"ENVP_API_TOKEN"}), Options{})
			if err == nil || err.Error() != tc.wantErr {
				t.Fatalf("err = %v; want %q", err, tc.wantErr)
			}
			if got != nil {
				t.Fatalf("argv = %v; want nil", got)
			}
			if buf.String() != tc.wantLog {
				t.Fatalf("log = %q; want %q", buf.String(), tc.wantLog)
			}
		})
	}
}

func TestBuildEnvArgs_NoEnvBlock_Complexity(t *testing.T) {
	p := envTestPlugin("internal", nil, nil)
	p.Manifest.Runtime.Env = nil
	got, err := buildEnvArgs(p, Options{})
	if err != nil || strings.Join(got, " ") != "-e HOME=/tmp" {
		t.Fatalf("got %v, %v; want [-e HOME=/tmp], nil", got, err)
	}
}
