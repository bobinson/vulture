//go:build integration

package repository

// Feature 0110 D37: the Postgres UpdateSeverity reports a failed write with
// context. An id that is not a UUID is refused by the column type.

import (
	"strings"
	"testing"
)

func TestPGUpdateSeverity_ReportsWriteError(t *testing.T) {
	c := pgSevCase(t)
	err := asSeverityWriter(t, c.repo).UpdateSeverity("not-a-uuid", "high")
	if err == nil || !strings.Contains(err.Error(), "update lineage severity") {
		t.Fatalf("UpdateSeverity with a malformed id: err %v, want a wrapped write error", err)
	}
}
