package report_test

// Feature 0108 S8 (design §5.2, P14): every new block and field is written
// only for a check report (Kind "check"), so `vulture scan --output
// sarif|html|md` stays byte-identical. The expected outputs in
// testdata/scan_0108 were recorded at the S0 commit from audit.json.
// Green at RED (guard): it pins scan output through S8.

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/vulture/backend/pkg/report"
)

func TestScanOutputUnchanged_0108(t *testing.T) {
	in, err := os.ReadFile(filepath.Join("testdata", "scan_0108", "audit.json"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := report.FromAuditJSON(in)
	if err != nil {
		t.Fatalf("FromAuditJSON: %v", err)
	}
	for _, format := range []string{"sarif", "html", "md"} {
		t.Run(format, func(t *testing.T) {
			want, err := os.ReadFile(filepath.Join("testdata", "scan_0108", "audit."+format))
			if err != nil {
				t.Fatal(err)
			}
			if got := renderOK(t, format, r); got != string(want) {
				t.Errorf("scan %s output changed since S0:\n%s\nwant:\n%s", format, got, want)
			}
		})
	}
}
