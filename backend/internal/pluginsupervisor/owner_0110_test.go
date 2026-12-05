package pluginsupervisor_test

// Two Vulture installs on one machine share one docker daemon and the same
// container names (vulture-agent-<plugin>). A supervisor must act only on the
// containers its own install started, which it marks with the label
// vulture.owner=<OwnerFor(...)>. A container without the label, or with another
// install's, is never stopped or removed while it runs: an older build starts
// containers without the label, and that is exactly the container one install's
// first reconcile stopped for another (found in 0110's manual test).

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/vulture/backend/internal/pluginsupervisor"
	"github.com/vulture/backend/pkg/pluginregistry"
)

const mine = "v1-owner-mine"

func ownedSupervisor(t *testing.T, reg *fakeRegistry, dk *fakeDocker) *pluginsupervisor.Supervisor {
	t.Helper()
	return pluginsupervisor.NewForTest(reg, dk, &fakeProber{}, pluginsupervisor.Options{
		DockerBinary: "docker", Network: "vulture", AuditsDir: "/host/audits", Owner: mine,
	})
}

func running(name, owner string) pluginsupervisor.RunningContainer {
	return pluginsupervisor.RunningContainer{Name: name, Image: "img", Status: "Up", Owner: owner}
}

func stoppedNames(dk *fakeDocker) []string {
	out := make([]string, 0, len(dk.stops))
	for _, s := range dk.stops {
		out = append(out, s.name)
	}
	return out
}

func TestOwner_ReconcileLeavesAnUnlabelledContainerRunning(t *testing.T) {
	dk := &fakeDocker{psResult: []pluginsupervisor.RunningContainer{running("vulture-agent-opengrep", "")}}
	sup := ownedSupervisor(t, &fakeRegistry{enabled: []pluginregistry.Plugin{}}, dk)
	if _, err := sup.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(dk.stops) != 0 {
		t.Fatalf("stopped a container this install did not start: %v", stoppedNames(dk))
	}
}

func TestOwner_ReconcileLeavesAnotherInstallsContainerRunning(t *testing.T) {
	dk := &fakeDocker{psResult: []pluginsupervisor.RunningContainer{running("vulture-agent-opengrep", "v1-other")}}
	sup := ownedSupervisor(t, &fakeRegistry{enabled: []pluginregistry.Plugin{}}, dk)
	if _, err := sup.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(dk.stops) != 0 {
		t.Fatalf("stopped another install's container: %v", stoppedNames(dk))
	}
}

func TestOwner_ReconcileStopsItsOwnStaleContainer(t *testing.T) {
	dk := &fakeDocker{psResult: []pluginsupervisor.RunningContainer{running("vulture-agent-opengrep", mine)}}
	sup := ownedSupervisor(t, &fakeRegistry{enabled: []pluginregistry.Plugin{}}, dk)
	if _, err := sup.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(stoppedNames(dk), []string{"vulture-agent-opengrep"}) {
		t.Fatalf("own stale container not stopped: %v", stoppedNames(dk))
	}
}

func TestOwner_LaunchRefusesANameAnotherInstallIsRunning(t *testing.T) {
	plug := newPlugin("opengrep", "on-failure")
	for _, owner := range []string{"", "v1-other"} {
		dk := &fakeDocker{psResult: []pluginsupervisor.RunningContainer{running("vulture-agent-opengrep", owner)}}
		sup := ownedSupervisor(t, &fakeRegistry{enabled: []pluginregistry.Plugin{plug}}, dk)
		acts, err := sup.Reconcile(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(dk.removes) != 0 || len(dk.runs) != 0 {
			t.Fatalf("owner %q: removed %v / ran %d over another install's container", owner, dk.removes, len(dk.runs))
		}
		var detail string
		for _, a := range acts {
			if a.Kind == "fail" && a.Plugin == "opengrep" {
				detail = a.Detail
			}
		}
		if !strings.Contains(detail, "another") || !strings.Contains(detail, "docker rm -f vulture-agent-opengrep") {
			t.Fatalf("owner %q: the failure must say the name is held and how to free it; got %q", owner, detail)
		}
	}
}

func TestOwner_LaunchReplacesItsOwnContainerAndLabelsTheNewOne(t *testing.T) {
	plug := newPlugin("opengrep", "on-failure")
	for _, ps := range [][]pluginsupervisor.RunningContainer{nil, {running("vulture-agent-opengrep", mine)}} {
		dk := &fakeDocker{psResult: ps}
		sup := ownedSupervisor(t, &fakeRegistry{enabled: []pluginregistry.Plugin{plug}}, dk)
		if _, err := sup.Reconcile(context.Background()); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(dk.removes, []string{"vulture-agent-opengrep"}) || len(dk.runs) != 1 {
			t.Fatalf("ps %v: removes=%v runs=%d", ps, dk.removes, len(dk.runs))
		}
		argv := strings.Join(dk.runs[0], " ")
		if !strings.Contains(argv, "--label vulture.owner="+mine) {
			t.Fatalf("docker run does not label the container with its owner: %s", argv)
		}
	}
}

func TestOwner_StopAllLeavesAnotherInstallsContainerRunning(t *testing.T) {
	a, b, c := newPlugin("opengrep", "on-failure"), newPlugin("semgrep", "on-failure"), newPlugin("trivy", "on-failure")
	dk := &fakeDocker{psResult: []pluginsupervisor.RunningContainer{
		running("vulture-agent-opengrep", "v1-other"), running("vulture-agent-semgrep", mine),
	}}
	sup := ownedSupervisor(t, &fakeRegistry{enabled: []pluginregistry.Plugin{a, b, c}}, dk)
	if err := sup.StopAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := stoppedNames(dk)
	slices.Sort(got)
	if !slices.Equal(got, []string{"vulture-agent-semgrep", "vulture-agent-trivy"}) {
		t.Fatalf("StopAll must stop its own and absent names only: %v", got)
	}
}

func TestOwner_DisableLeavesAnotherInstallsContainerRunning(t *testing.T) {
	plug := newPlugin("opengrep", "on-failure")
	dk := &fakeDocker{psResult: []pluginsupervisor.RunningContainer{running("vulture-agent-opengrep", "")}}
	sup := ownedSupervisor(t, &fakeRegistry{enabled: []pluginregistry.Plugin{plug}}, dk)
	if err := sup.HandleEvent(pluginsupervisor.Event{Kind: pluginsupervisor.EventDisable, Plugin: plug}); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if len(dk.stops) != 0 {
		t.Fatalf("disable stopped another install's container: %v", stoppedNames(dk))
	}
}

func TestOwnerFor_IsStableDistinctAndHidesItsInput(t *testing.T) {
	a := pluginsupervisor.OwnerFor("", "/home/a/.vulture/data/vulture.db")
	if a != pluginsupervisor.OwnerFor("", "/home/a/.vulture/data/vulture.db") {
		t.Fatal("owner changes between calls for one install")
	}
	b := pluginsupervisor.OwnerFor("", "/home/b/.vulture/data/vulture.db")
	dsn := pluginsupervisor.OwnerFor("postgres://u:secret@db/v", "/data/vulture.db")
	if a == b || a == dsn || b == dsn {
		t.Fatalf("two installs share an owner: %q %q %q", a, b, dsn)
	}
	if dsn != pluginsupervisor.OwnerFor("postgres://u:secret@db/v", "/other.db") {
		t.Fatal("a Postgres install's owner must follow its DSN, not the SQLite path")
	}
	for _, o := range []string{a, b, dsn} {
		if strings.Contains(o, "vulture") || strings.Contains(o, "secret") || strings.ContainsAny(o, " =/:,") {
			t.Fatalf("owner %q reveals its input or is not label-safe", o)
		}
	}
	if pluginsupervisor.OwnerFor("", "") != "" {
		t.Fatal("no database location (in-memory) gives no owner")
	}
}
