package cbomcsv_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/vulture/backend/pkg/cbomcsv"
)

func TestNonCycloneDXIsAnError_cov(t *testing.T) {
	err := cbomcsv.Write(&bytes.Buffer{}, []byte(`{"bomFormat":"SPDX","components":[]}`))
	if !errors.Is(err, cbomcsv.ErrNotCycloneDX) {
		t.Fatalf("err = %v, want ErrNotCycloneDX", err)
	}
}

// An occurrence without a line gives an empty line cell; a dependency entry
// for an unknown library links nothing.
func TestOccurrenceWithoutLine_cov(t *testing.T) {
	doc := `{"bomFormat":"CycloneDX","components":[{"type":"cryptographic-asset","bom-ref":"a","name":"RSA",` +
		`"evidence":{"occurrences":[{"location":"x.py"}]}}],"dependencies":[{"ref":"pkg:none","provides":["a"]}]}`
	var buf bytes.Buffer
	if err := cbomcsv.Write(&buf, []byte(doc)); err != nil {
		t.Fatal(err)
	}
	if got := strings.Split(strings.TrimSpace(buf.String()), "\n")[1]; got != "RSA,,,,,x.py,,,," {
		t.Fatalf("row = %q", got)
	}
}

func TestGuard_cov(t *testing.T) {
	for in, want := range map[string]string{"": "", "=1": "'=1", "a": "a"} {
		if got := cbomcsv.Guard(in); got != want {
			t.Errorf("Guard(%q) = %q, want %q", in, got, want)
		}
	}
}
