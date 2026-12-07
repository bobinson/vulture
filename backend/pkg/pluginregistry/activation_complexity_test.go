package pluginregistry

import (
	"reflect"
	"testing"
)

// These tests pin edge cases of applyActivationList so that splitting it
// into helpers cannot change its result.

func TestApplyActivationList_AllWinsOverNone(t *testing.T) {
	in := []Plugin{extPlugin("semgrep", false), extPlugin("trivy", true)}
	out, unknown := applyActivationList(in, "none,all,ghost")
	if unknown != nil {
		t.Fatalf("sentinels must give nil unknown, got %#v", unknown)
	}
	want := map[string]bool{"semgrep": true, "trivy": true}
	if got := enabledByName(out); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestApplyActivationList_NamedListKeepsOrderAndDoesNotMutateInput(t *testing.T) {
	in := []Plugin{inTreePlugin("chaos", false), extPlugin("Semgrep", false), extPlugin("trivy", true)}
	out, unknown := applyActivationList(in, "zeta,semgrep,alpha,zeta")
	if !reflect.DeepEqual(unknown, []string{"zeta", "alpha", "zeta"}) {
		t.Fatalf("unknown = %#v", unknown)
	}
	want := map[string]bool{"chaos": false, "Semgrep": true, "trivy": false}
	if got := enabledByName(out); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if in[1].Enabled || !in[2].Enabled {
		t.Fatal("input slice was changed")
	}
}

func TestApplyActivationList_AllMatchedGivesNilUnknown(t *testing.T) {
	_, unknown := applyActivationList([]Plugin{extPlugin("trivy", false)}, "trivy")
	if unknown != nil {
		t.Fatalf("want nil unknown, got %#v", unknown)
	}
}
