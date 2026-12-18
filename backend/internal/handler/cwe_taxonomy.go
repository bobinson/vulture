package handler

import "github.com/vulture/backend/internal/cwe"

// canonicalCWEGroup delegates to the cwe package — the single source of
// truth for CWE semantics (feature 0050 normalization + 0058 R5b family
// reconciliation). Only the 0058 dedup tests of this package call it: since
// feature 0108 the dedup key is findingkey.Site, which calls the cwe package
// itself.
func canonicalCWEGroup(category string) string {
	return cwe.CanonicalGroup(category)
}
