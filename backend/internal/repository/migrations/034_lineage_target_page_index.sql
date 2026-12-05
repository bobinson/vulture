-- Migration 034: an index that serves one page of a target's findings.
--
-- The finding report (`/api/targets/{key}/findings`, feature 0091) pages over
-- one target's unmerged lineage rows in a fixed order: severity rank, then the
-- newest sighting, then id. With `status=all` no index covered both the target
-- and that order: `idx_lineage_active_target` holds active rows only, and
-- `uq_lineage_target` is not in page order. Postgres therefore read the whole
-- table and sorted it to return 50 rows, a cost that grows with every target's
-- history. TestPGTargetPageUsesIndex fails without this index (the page is
-- served by another index plus a sort of the whole target) and passes with it.
--
-- This index matches the query exactly: the equality on target_key, the
-- `merged_into IS NULL` scope as its predicate, and the ORDER BY expressions in
-- order (the CASE is the same text as severityRankSQL in target_repo.go; an
-- expression index is used only when the query's expression is identical), so
-- a page is read in index order and the scan stops after LIMIT + OFFSET rows.
CREATE INDEX IF NOT EXISTS idx_lineage_target_page
    ON finding_lineage (
        target_key,
        (CASE LOWER(COALESCE(severity,''))
            WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
            WHEN 'low' THEN 3 WHEN 'info' THEN 4 ELSE 5 END),
        (COALESCE(latest_found_at, first_found_at)) DESC,
        id
    )
    WHERE merged_into IS NULL;
