package repository

// Feature 0110 D37: UpdateSeverity reports a failed write with context.

import (
	"strings"
	"testing"
)

func TestSQLiteUpdateSeverity_ReportsWriteError(t *testing.T) {
	c := sqliteSevCase(t)
	if err := c.db.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	err := asSeverityWriter(t, c.repo).UpdateSeverity("any", "high")
	if err == nil || !strings.Contains(err.Error(), "update lineage severity") {
		t.Fatalf("UpdateSeverity on a closed database: err %v, want a wrapped write error", err)
	}
}
