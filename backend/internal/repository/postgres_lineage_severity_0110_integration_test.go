//go:build integration

// Feature 0110 D37 on Postgres: UpdateSeverity(id, severity), the upsert's
// update branches (ON CONFLICT and the target-identity recovery) keeping the
// stored severity, and the `severity_changed` event admitted by the
// event_type CHECK (migration 033). The checks are shared with the SQLite
// cases in lineage_severity_0110_test.go; the fixture is
// postgres_lineage_integration_test.go's.
package repository

import (
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// pgSevCase: audit names map onto real audits (finding_lineage's audit columns
// are foreign keys here), statements take numbered placeholders, and an
// unknown id is a well-formed UUID, so the no-row case is not a type error.
func pgSevCase(t *testing.T) sevCase {
	t.Helper()
	repo, owner, fx := newPGLineageRepo(t)
	return sevCase{
		repo:        repo,
		db:          repo.db,
		sql:         numberPlaceholders,
		audit:       func(name string) string { return fx.audit(t, owner, name) },
		backdatedAt: sevBackdated,
		unknownID:   uuid.NewString(),
	}
}

// numberPlaceholders rewrites each `?` as $1, $2, ... in order.
func numberPlaceholders(q string) string {
	var b strings.Builder
	n := 0
	for _, r := range q {
		if r != '?' {
			b.WriteRune(r)
			continue
		}
		n++
		b.WriteString("$" + strconv.Itoa(n))
	}
	return b.String()
}

func TestPGUpdateSeverity0110_WritesSeverityAndNothingElse(t *testing.T) {
	checkUpdateSeverityWritesOnlySeverity(t, pgSevCase(t))
}

func TestPGUpdateSeverity0110_UnknownIDIsANoOp(t *testing.T) {
	checkUpdateSeverityUnknownID(t, pgSevCase(t))
}

// GUARD (passes before D37).
func TestPGUpsert0110_UpdateBranchesKeepSeverity(t *testing.T) {
	checkUpdateBranchesKeepSeverity(t, pgSevCase(t))
}

// Before migration 033 the event_type CHECK rejects the event.
func TestPGAddEvent0110_SeverityChangedIsStored(t *testing.T) {
	checkSeverityChangedStored(t, pgSevCase(t))
}
