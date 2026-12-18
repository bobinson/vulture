package report

import "testing"

// Feature 0108 final review (dry-9): every check-only format has a renderer.
func TestCheckOnlyFormatsHaveRenderers_0108(t *testing.T) {
	for _, f := range CheckOnlyFormats {
		if renderers[f] == nil {
			t.Errorf("check-only format %q has no renderer", f)
		}
	}
}
