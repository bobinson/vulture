package localdev

// 0110 live LLM check: the agents keep their L5 cache, and the evidence quotes
// lineage needs to close an LLM finding as fixed, in VULTURE_L5_CACHE_PATH, by
// default ~/.vulture/l5_cache.db. The launcher never set it, so every native
// install, whatever its VULTURE_HOME, shared one file (a scratch install opened
// the real install's). An install now passes its own <home>/l5_cache.db: the
// default install (home ~/.vulture) keeps the file it has, so no quote is
// lost; any other home gets its own. Dev mode is unchanged, and an operator's
// explicit value still wins.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const l5Key = "VULTURE_L5_CACHE_PATH"

// l5PathsOf returns the VULTURE_L5_CACHE_PATH entries of env.
func l5PathsOf(env []string) []string {
	var got []string
	for _, kv := range env {
		if strings.HasPrefix(kv, l5Key+"=") {
			got = append(got, kv)
		}
	}
	return got
}

// unsetL5Path removes the variable (an empty value is not the same state as
// an absent one) and restores it afterwards.
func unsetL5Path(t *testing.T) {
	t.Helper()
	prev, had := os.LookupEnv(l5Key)
	_ = os.Unsetenv(l5Key)
	t.Cleanup(func() {
		if had {
			_ = os.Setenv(l5Key, prev)
		}
	})
}

// spawnWithHome starts one agent with the given install home ("" = dev mode)
// and returns its environment.
func spawnWithHome(t *testing.T, home string) []string {
	t.Helper()
	mgr := &charManager{}
	l := charAgentLauncher(t, mgr, false, agentEntry(t, "cwe").DirName)
	l.cfg.InstallHome = home
	if err := l.startAgents(context.Background()); err != nil {
		t.Fatalf("startAgents: %v", err)
	}
	if len(mgr.calls) != 1 {
		t.Fatalf("got %d spawns, want 1", len(mgr.calls))
	}
	return mgr.calls[0].env
}

func TestAnInstallsAgentsUseItsOwnL5Cache_0110(t *testing.T) {
	clearLaunchEnv(t)
	unsetL5Path(t)
	home := t.TempDir()
	want := l5Key + "=" + filepath.Join(home, "l5_cache.db")
	if got := l5PathsOf(spawnWithHome(t, home)); len(got) != 1 || got[0] != want {
		t.Fatalf("agent env L5 cache = %q, want exactly [%q]", got, want)
	}
}

func TestDevModeLeavesTheL5CacheAlone_0110(t *testing.T) {
	clearLaunchEnv(t)
	unsetL5Path(t)
	if got := l5PathsOf(spawnWithHome(t, "")); len(got) != 0 {
		t.Fatalf("dev mode set %q, want nothing (the agents' default stands)", got)
	}
}

func TestAnExplicitL5CachePathWins_0110(t *testing.T) {
	clearLaunchEnv(t)
	t.Setenv(l5Key, "/operator/l5.db")
	got := l5PathsOf(spawnWithHome(t, t.TempDir()))
	if len(got) == 0 || got[len(got)-1] != l5Key+"=/operator/l5.db" {
		t.Fatalf("agent env L5 cache = %q, want the operator's value in force", got)
	}
}

func TestDefaultConfigRecordsTheInstallHome_0110(t *testing.T) {
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, "VERSION"), []byte("v0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VULTURE_HOME", home)
	if got := DefaultConfig(t.TempDir()).InstallHome; got != home {
		t.Fatalf("install mode InstallHome = %q, want %q", got, home)
	}
	t.Setenv("VULTURE_HOME", t.TempDir()) // no VERSION: dev mode
	if got := DefaultConfig(t.TempDir()).InstallHome; got != "" {
		t.Fatalf("dev mode InstallHome = %q, want empty", got)
	}
}
