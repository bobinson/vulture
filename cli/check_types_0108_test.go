package main

// Feature 0108 S6 RED tests: `check` validates --types in Go against the
// registry (design §5.1 `requireTypes`), passes `--exit-on none` through,
// keeps `--color` to itself, and derives cbomFormats from documentEngine.
// Each type comes from OfflineTypes(), never a literal list.

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

// No --types: one usage line naming every offline type, exit 2, no child.
func TestCheckNoTypesNamesTheOfflineTypes_0108(t *testing.T) {
	want := "usage: pass --types (available: " + strings.Join(offline0108(t), ", ") + ")"
	h := &chk0110Harness{child: passChild0108(t, firstOffline0108(t))}
	if got := h.run(); got != exitError {
		t.Fatalf("exit = %d, want 2", got)
	}
	if len(h.runCalls) != 0 {
		t.Fatalf("the child ran %d time(s); a usage error never starts it", len(h.runCalls))
	}
	if !strings.Contains(h.stderr.String(), want) {
		t.Fatalf("stderr = %q, want %q", h.stderr.String(), want)
	}
}

// An unknown type is refused in Go: one line naming it and the offline
// types, exit 2, no child. A known type beside it does not hide it.
func TestCheckUnknownTypeRefusedInGo_0108(t *testing.T) {
	available := "(available: " + strings.Join(offline0108(t), ", ") + ")"
	for _, types := range []string{"bogus", firstOffline0108(t) + ",bogus"} {
		t.Run(types, func(t *testing.T) {
			h := &chk0110Harness{child: passChild0108(t, firstOffline0108(t))}
			if got := h.run("--types", types); got != exitError {
				t.Fatalf("exit = %d, want 2 (stderr %q)", got, h.stderr.String())
			}
			if len(h.runCalls) != 0 {
				t.Fatalf("the child ran %d time(s); an unknown type never starts it", len(h.runCalls))
			}
			errText := h.stderr.String()
			if want := "unknown --types 'bogus' " + available; !strings.Contains(errText, want) {
				t.Fatalf("stderr = %q, want %q", errText, want)
			}
			if strings.Count(strings.TrimRight(errText, "\n"), "\n") != 0 {
				t.Fatalf("stderr is not one line: %q", errText)
			}
		})
	}
}

// Every offline type, alone and all together, reaches the child.
func TestCheckOfflineTypesAccepted_0108(t *testing.T) {
	types := offline0108(t)
	for _, v := range append(slices.Clone(types), strings.Join(types, ",")) {
		t.Run(v, func(t *testing.T) {
			h := &chk0110Harness{child: passChild0108(t, types[0])}
			if got := h.run("--types", v); got != exitPass {
				t.Fatalf("exit = %d, want 0 (stderr %q)", got, h.stderr.String())
			}
			if got, _ := chk0110Value(h.childArgs(t), "--types"); got != v {
				t.Fatalf("child --types = %q, want %q", got, v)
			}
		})
	}
}

// `--exit-on none` is handed to the engine as given. takePass forwards any
// value today (green at RED, guard); the runCheck half needs an offline type.
func TestCheckExitOnNoneForwarded_0108(t *testing.T) {
	t.Run("takePass", func(t *testing.T) {
		var o checkOpts
		if _, err := takePass(&o, []string{"--exit-on", "none"}, 0); err != nil {
			t.Fatal(err)
		}
		if v, ok := chk0110Value(o.childArgs(), "--exit-on"); !ok || v != "none" {
			t.Fatalf("child args = %q, want --exit-on none", o.childArgs())
		}
	})
	t.Run("runCheck", func(t *testing.T) {
		h := &chk0110Harness{child: passChild0108(t, firstOffline0108(t))}
		if got := h.run("--types", firstOffline0108(t), "--exit-on", "none"); got != exitPass {
			t.Fatalf("exit = %d, want 0 (stderr %q)", got, h.stderr.String())
		}
		if v, ok := chk0110Value(h.childArgs(t), "--exit-on"); !ok || v != "none" {
			t.Fatalf("child args = %q, want --exit-on none", h.childArgs(t))
		}
	})
}

// --color is read by Go and never forwarded: neither the flag nor its value
// reaches the engine, and the run behaves as without it.
func TestCheckColorNotForwarded_0108(t *testing.T) {
	for _, args := range [][]string{
		{"--color", "never"},
		{"--color", "always"},
		{"--color", "auto"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			h := &chk0110Harness{child: passChild0108(t, firstOffline0108(t))}
			all := append([]string{"--types", firstOffline0108(t)}, args...)
			if got := h.run(all...); got != exitPass {
				t.Fatalf("exit = %d, want 0 (stderr %q)", got, h.stderr.String())
			}
			child := h.childArgs(t)
			if chk0110Has(child, "--color") || chk0110Has(child, args[1]) {
				t.Fatalf("child args = %q: --color and its value must stay in Go", child)
			}
		})
	}
}

// --color takes auto, always or never; anything else, or no value, is a
// usage error that names the flag, before the engine starts.
func TestCheckColorValueChecked_0108(t *testing.T) {
	typ := firstOffline0108(t)
	for _, args := range [][]string{
		{"--types", typ, "--color", "purple"},
		{"--types", typ, "--color"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			h := &chk0110Harness{child: passChild0108(t, typ)}
			if got := h.run(args...); got != exitError {
				t.Fatalf("exit = %d, want 2", got)
			}
			if len(h.runCalls) != 0 {
				t.Fatalf("the child ran; a bad --color never starts it")
			}
			if errText := h.stderr.String(); !strings.Contains(errText, "--color") || strings.Contains(errText, "unknown flag") {
				t.Fatalf("stderr = %q, want a --color usage error (not an unknown flag)", errText)
			}
		})
	}
}

// cbomFormats is derived from documentEngine: the formats it maps to cbom
// (a case about cbom's own document formats, so it names cbom).
func TestCBOMFormatsFromDocumentEngine_0108(t *testing.T) {
	derived := map[string]bool{}
	for format, engine := range documentEngine {
		if engine == "cbom" {
			derived[format] = true
		}
	}
	if !cbomFormats["cyclonedx"] || !cbomFormats["csv"] {
		t.Fatalf("cbomFormats = %v lost cyclonedx or csv", cbomFormats)
	}
	if !maps.Equal(derived, cbomFormats) {
		t.Fatalf("cbomFormats = %v, want the documentEngine keys mapped to cbom %v", cbomFormats, derived)
	}
}
