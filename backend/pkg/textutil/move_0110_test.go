package textutil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Feature 0110 §5.13 "Masking": the whole backend/internal/textutil package
// moves to backend/pkg/textutil so the renderers the CI client imports can
// re-mask every snippet and message. Same exported names, same behaviour.
// Expected values were measured from internal/textutil before the move.
func TestRedactSecretTextMovedUnchanged_0110(t *testing.T) {
	cases := []struct{ in, want string }{
		{"first line\napi_key = \"AKIA123\"\npassword: hunter2",
			"first line\napi_key = \"***REDACTED***\"\npassword: ***REDACTED***"},
		{"Found password: hunter2 in settings.py", "Found password: ***REDACTED*** in settings.py"},
		{"no secret on this line", "no secret on this line"},
	}
	for _, c := range cases {
		if got := RedactSecretText(c.in); got != c.want {
			t.Errorf("RedactSecretText(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestMaskTokenShapesMovedUnchanged_0110(t *testing.T) {
	cases := []struct{ in, want string }{
		{"token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJl here", "token ***REDACTED*** here"},
		{"connects with postgres://admin:S3cr3tPassw0rdX9@db.internal:5432/app",
			"connects with ***REDACTED***db.internal:5432/app"},
		{"RSA-2048 key generation", "RSA-2048 key generation"},
	}
	for _, c := range cases {
		if got := MaskTokenShapes(c.in); got != c.want {
			t.Errorf("MaskTokenShapes(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if RedactionPlaceholder != "***REDACTED***" {
		t.Errorf("RedactionPlaceholder = %q", RedactionPlaceholder)
	}
}

// A move, not a copy: the old package is gone, its tests and testdata came
// along, and no backend file still imports the old path.
func TestTextutilIsMovedNotCopied_0110(t *testing.T) {
	if _, err := os.Stat("../../internal/textutil"); !os.IsNotExist(err) {
		t.Errorf("backend/internal/textutil still exists (err=%v): the package must move, not be copied", err)
	}
	// §5.13: "their tests and testdata/" move too, so the moved package keeps
	// the coverage it had.
	for _, f := range []string{"testdata/secret_line_cases_0074.json", "testdata/token_shapes_0074.json",
		"textutil_test.go", "tokenshapes_0074_test.go", "logcut_test.go"} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("%s did not move with the package: %v", f, err)
		}
	}
	err := filepath.WalkDir("../..", func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") {
			return nil
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		if strings.Contains(string(b), "\"github.com/vulture/backend/internal/textutil\"") {
			t.Errorf("%s still imports backend/internal/textutil", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
