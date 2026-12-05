//go:build integration

// Migration 034 on Postgres: one page of a target's findings, every status (the
// finding report's `status=all`), is read through idx_lineage_target_page in
// the page's own order, so Postgres stops after LIMIT + OFFSET rows instead of
// fetching every row of the target and sorting them. TestPGAggregatePlanAtScale
// only refuses a sequential scan, which another index plus a sort also avoids;
// this test is the one that shows the page index is what serves the page.
//
// Gated by the `integration` tag and POSTGRES_TEST_DSN.
package repository

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/vulture/backend/internal/model"
)

// sortNode matches a Sort or Incremental Sort step in an EXPLAIN plan.
var sortNode = regexp.MustCompile(`(?m)->\s+(Incremental )?Sort\s|^\s*(Incremental )?Sort\s`)

func TestPGTargetPageUsesIndex(t *testing.T) {
	f := newPGTargetFixture(t)
	statuses := []model.LineageStatus{
		model.LineageStatusOpen, model.LineageStatusFixed, model.LineageStatusResolved,
		model.LineageStatusFalsePositive, model.LineageStatusInProgress,
	}
	severities := []string{"critical", "high", "medium", "low", "info"}

	var biggest string
	ref := 1
	for n := range 12 {
		key := f.target(fmt.Sprintf("page-index-%02d", n), 5)
		if n == 0 {
			biggest = key
		}
		seeds := make([]pgLineageSeed, 0, 3000)
		for j := range 3000 {
			seeds = append(seeds, pgLineageSeed{
				status:   statuses[j%len(statuses)],
				severity: severities[j%len(severities)],
				auditIdx: j % 5,
			})
		}
		f.bulkSeed(key, seeds, ref)
		ref += len(seeds)
	}
	if _, err := f.owner.DB().Exec(`ANALYZE finding_lineage`); err != nil {
		t.Fatalf("analyze: %v", err)
	}

	for _, page := range []int{1, 20} {
		q := model.AggregateQuery{TargetKey: biggest, IncludeTerminal: true, Page: page, PageSize: 50}
		d := &sqlDialect{pg: true}
		query := `SELECT ` + aggregateRowCols + ` FROM finding_lineage WHERE ` +
			reportFilterSQL(d, keysOf(biggest), q) + aggregateOrderSQL +
			` LIMIT ` + d.ph(q.PageSize) + ` OFFSET ` + d.ph(q.Offset())
		plan := explain(t, f, query, d.args)
		if !strings.Contains(plan, "idx_lineage_target_page") {
			t.Errorf("status=all page %d does not use idx_lineage_target_page:\n%s", page, plan)
		}
		if sortNode.MatchString(plan) {
			t.Errorf("status=all page %d sorts instead of reading in index order:\n%s", page, plan)
		}
	}
}
