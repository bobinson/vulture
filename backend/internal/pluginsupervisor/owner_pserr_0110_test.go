package pluginsupervisor_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/vulture/backend/pkg/pluginregistry"
)

// When `docker ps` fails, ownership cannot be read, and StopAll keeps the
// behaviour from before ownership: it stops each enabled plugin by name.
func TestOwner_StopAllStopsByNameWhenPSFails(t *testing.T) {
	plug := newPlugin("opengrep", "on-failure")
	dk := &fakeDocker{psErr: errors.New("docker down")}
	sup := ownedSupervisor(t, &fakeRegistry{enabled: []pluginregistry.Plugin{plug}}, dk)
	if err := sup.StopAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(stoppedNames(dk), []string{"vulture-agent-opengrep"}) {
		t.Fatalf("stops = %v", stoppedNames(dk))
	}
}
