-- Migration 033 (feature 0110 D37): admit the `severity_changed` lineage event.
--
-- A lineage row kept the severity of the scan that first raised it for ever:
-- the upsert's update branches never wrote `severity`, so a finding accepted
-- at medium that later rose to high still showed medium on its row, and the
-- person who accepted the risk was never told. The lineage service now gives
-- every row a scan touched ONE severity per scan (the worst of that scan's
-- findings on the row, by the tier rule in D37) and, when a row that existed
-- before the scan changes, records one `severity_changed` event whose notes
-- are the token "<old>-><new>".
--
-- This file lets the database accept that event: `lineage_events.event_type`
-- is bounded by a CHECK written in 004 and widened in 027 and 029, and a value
-- outside it is a rejected INSERT on every severity change.
--
-- Same shape as 029: drop-if-exists then add-if-absent, both probes scoped
-- with `conrelid = 'lineage_events'::regclass` so a same-named constraint in
-- another schema cannot satisfy the guard and leave the table with no CHECK at
-- all. SQLite needs nothing here — its inline schema never constrained
-- event_type.
DO $$ BEGIN
    ALTER TABLE lineage_events DROP CONSTRAINT IF EXISTS lineage_events_event_type_check;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
         WHERE conname = 'lineage_events_event_type_check'
           AND conrelid = 'lineage_events'::regclass
    ) THEN
        ALTER TABLE lineage_events ADD CONSTRAINT lineage_events_event_type_check
            CHECK (event_type IN (
                'detected','status_change','fixed','regression','note_added',
                'confirmed_by_evidence','evidence_gone','unconfirmable',
                'skipped_degraded','out_of_scope','absent_in_result',
                'scope_unknown','memory_synced','merged','reported',
                'severity_changed'
            ));
    END IF;
END $$;
