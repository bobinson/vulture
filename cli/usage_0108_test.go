package main

// Feature 0108 S6 RED tests: the check lines of the help are built from the
// registry (design §5.1, L9, audit #12): the --types line from OfflineTypes(),
// the --exit-on line from each type's DefaultGate ("" = alert-only). No type
// list or gate is written in this test.

import (
	"strings"
	"testing"

	"github.com/vulture/backend/pkg/agentregistry"
)

// gateWords0108 is how the --exit-on help line names one type's default.
func gateWords0108(agentType string) string {
	if gate := agentregistry.DefaultGate(agentType); gate != "" {
		return agentType + " blocks at " + gate
	}
	return agentType + " never blocks unless --exit-on is given"
}

func TestUsageNamesEachOfflineTypeWithItsGate_0108(t *testing.T) {
	types := offline0108(t)
	help := checkHelp0108(t)
	exitOn := between0108(t, help, "--exit-on <severity>", "--output")
	for _, typ := range types {
		if want := gateWords0108(typ); !strings.Contains(exitOn, want) {
			t.Errorf("the check --exit-on help line does not say %q:\n%s", want, exitOn)
		}
	}
	if want := "--exit-on none turns every gate off"; !strings.Contains(exitOn, want) {
		t.Errorf("the check --exit-on help line does not say %q:\n%s", want, exitOn)
	}
}

func TestUsageCheckTypesLineFromTheRegistry_0108(t *testing.T) {
	want := "available: " + strings.Join(offline0108(t), ", ") + ")"
	line := between0108(t, checkHelp0108(t), "--types <list>", "--exit-on")
	if !strings.Contains(line, want) {
		t.Fatalf("the check --types help line = %q, want it to hold %q", line, want)
	}
}

// At least one offline type has a gate and the gate words are the registry's:
// a type with a gate is never called alert-only, and the reverse.
func TestUsageGateWordsFollowDefaultGate_0108(t *testing.T) {
	help := checkHelp0108(t)
	for _, typ := range offline0108(t) {
		gated := agentregistry.DefaultGate(typ) != ""
		if gated && strings.Contains(help, typ+" never blocks") {
			t.Errorf("%s has gate %q but the help calls it alert-only", typ, agentregistry.DefaultGate(typ))
		}
		if !gated && strings.Contains(help, typ+" blocks at") {
			t.Errorf("%s is alert-only but the help gives it a gate", typ)
		}
	}
}
