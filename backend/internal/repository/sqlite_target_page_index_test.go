package repository

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/vulture/backend/internal/model"
)

// One page of a target's findings, every status (the finding report's
// `status=all`), is read in index order on SQLite too (parity with Postgres
// migration 034): the plan names idx_lineage_target_page and needs no sort
// step of its own, so a page stops after LIMIT + OFFSET rows.
func TestSQLiteTargetPageUsesIndex(t *testing.T) {
	repo, err := NewSQLiteRepo(filepath.Join(t.TempDir(), "v.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()

	q := model.AggregateQuery{TargetKey: "marker:app", IncludeTerminal: true, Page: 1, PageSize: 50}
	d := &sqlDialect{}
	query := `EXPLAIN QUERY PLAN SELECT ` + aggregateRowCols + ` FROM finding_lineage WHERE ` +
		reportFilterSQL(d, []string{q.TargetKey}, q) + aggregateOrderSQL +
		` LIMIT ` + d.ph(q.PageSize) + ` OFFSET ` + d.ph(q.Offset())
	rows, err := repo.DB().Query(query, d.args...)
	if err != nil {
		t.Fatalf("explain: %v", err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, detail)
	}
	text := strings.Join(plan, "\n")
	if !strings.Contains(text, "idx_lineage_target_page") {
		t.Errorf("the page query does not use idx_lineage_target_page:\n%s", text)
	}
	if strings.Contains(text, "TEMP B-TREE FOR ORDER BY") {
		t.Errorf("the page query sorts instead of reading in index order:\n%s", text)
	}
}
