package main

// Feature 0108 S8, written with the code: a run prepares its report on the
// first output that needs it, so a run that writes only the engine's own
// JSON never masks the findings (G7: masking is most of a render).

import (
	"path/filepath"
	"testing"
)

func TestCheckPreparesOnlyWhenAnOutputNeedsIt_0108(t *testing.T) {
	typ := firstOffline0108(t)
	dir := t.TempDir()
	cases := []struct {
		name  string
		args  []string
		calls int
	}{
		{"json only", []string{"--output", "json"}, 0},
		{"json and two reports", []string{"--output", "json", "--output", "sarif=" + filepath.Join(dir, "a.sarif"),
			"--output", "junit=" + filepath.Join(dir, "b.xml")}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls, _ := countPrepare0108(t)
			h := &chk0110Harness{child: chk0110Child{stdout: oneFinding0108(t, typ)}}
			if code := h.run(append([]string{"--types", typ}, tc.args...)...); code != exitPass {
				t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
			}
			if *calls != tc.calls {
				t.Errorf("prepareReport called %d times, want %d", *calls, tc.calls)
			}
		})
	}
}
