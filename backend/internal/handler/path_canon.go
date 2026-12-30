package handler

import (
	"github.com/vulture/backend/internal/model"
	"github.com/vulture/backend/internal/pathutil"
	"github.com/vulture/backend/pkg/findingkey"
)

// Feature 0079 A1 + A4: one dedup identity for both finding tiers.
//
// The two tiers emit systematically different file_path forms. Measured on
// juice-shop, on BOTH backends: all 838 deterministic rows carry an ABSOLUTE
// path, all LLM rows a RELATIVE one, zero exceptions either way. Because
// crossAgentKey interpolates f.FilePath raw, an LLM row can never collide with a
// deterministic one — 0 such collisions today, 24 once the path is normalised.
//
// So the deterministic-first preference, documented as 0076 re-anchoring's hard
// prerequisite, was VACUOUS: the collision it arbitrates could not occur.
//
// SCOPE: the KEY is canonicalised, never the stored value. `file_path` does two
// incompatible jobs — display/resolution (llm_judge._file_signature does a bare
// os.stat and works only for absolute) and identity (must be deployment-
// invariant). No single string satisfies both, and git ingest writes to
// /tmp/vulture-sources/<sha+time.Now()>/run-<id>/ — a fresh directory on EVERY
// ingest — so absolute paths are not invariant even on one machine.
//
// Key-only also leaves generateFingerprint untouched, which is what dissolves
// the A1<->A3 coupling: no stored fingerprint moves, so no finding_lineage row
// is orphaned and no triage state is lost.

// canonicalFindingPath maps a finding path to its source-root-relative form.
//
// An empty root is identity, which is how the replay path and every existing
// test keep byte-identical behaviour.
//
// Feature 0091 moved the body to pathutil.RelToRoot without changing a byte of
// its behaviour: target identity has to strip the same kind of prefix from the
// same kind of path, and two copies of "what does it mean to be under this
// root" is how the two answers start disagreeing. Only path_canon_test.go
// calls it now: since feature 0108 findingkey.Site makes the path relative.
func canonicalFindingPath(filePath, root string) string {
	return pathutil.RelToRoot(filePath, root)
}

// isFineGrainedCategory reports whether a category names a single weakness
// (findingkey.FineGrained). Only path_canon_test.go calls it; the key itself
// calls findingkey.FineGrained.
func isFineGrainedCategory(category string) bool {
	return findingkey.FineGrained(category)
}

// crossAgentKeyWithRoot is crossAgentKey with the path canonicalised against
// root, plus the A4 coarse-category veto. Feature 0108 moved the key to
// findingkey.Site, so the server and `vulture check` fold the same sites.
//
// root == "" reproduces crossAgentKey byte for byte, so every existing call site
// and test is unaffected.
func crossAgentKeyWithRoot(f model.Finding, root string) string {
	return findingkey.Site(siteFields(f), root)
}

// siteFields is the part of f its site key is built from.
func siteFields(f model.Finding) findingkey.Fields {
	return findingkey.Fields{Title: f.Title, Category: f.Category, FilePath: f.FilePath, LineStart: f.LineStart}
}
