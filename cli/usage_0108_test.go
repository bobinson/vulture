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

// Each offline type is named with its own gate words, and never with the
// other kind: a type with a gate is never called alert-only, and the reverse.
func TestUsageNamesEachOfflineTypeWithItsGate_0108(t *testing.T) {
	types := offline0108(t)
	help := checkHelp0108(t)
	exitOn := between0108(t, help, "--exit-on <severity>", "--output")
	for _, typ := range types {
		if want := gateWords0108(typ); !strings.Contains(exitOn, want) {
			t.Errorf("the check --exit-on help line does not say %q:\n%s", want, exitOn)
		}
		gated := agentregistry.DefaultGate(typ) != ""
		if gated && strings.Contains(help, typ+" never blocks") {
			t.Errorf("%s has gate %q but the help calls it alert-only", typ, agentregistry.DefaultGate(typ))
		}
		if !gated && strings.Contains(help, typ+" blocks at") {
			t.Errorf("%s is alert-only but the help gives it a gate", typ)
		}
	}
	if want := "--exit-on none turns every gate off"; !strings.Contains(exitOn, want) {
		t.Errorf("the check --exit-on help line does not say %q:\n%s", want, exitOn)
	}
}

func TestUsageCheckTypesLineFromTheRegistry_0108(t *testing.T) {
	want := available0108(t)
	line := between0108(t, checkHelp0108(t), "--types <list>", "--exit-on")
	if !strings.Contains(line, want) {
		t.Fatalf("the check --types help line = %q, want it to hold %q", line, want)
	}
}
