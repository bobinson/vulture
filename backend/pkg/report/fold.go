package report

// EngineHit is one row folded into a shown row: the engine that reported it
// and the row's own identity (feature 0108 §5.6).
type EngineHit struct {
	Engine        string
	CheckID       string
	Severity      string
	Title         string
	FingerprintV2 string
}

// Fold shows once the rows that engines of one findingkey.OfflineFoldGroups
// group report at one site (feature 0108 §5.6). gated reports whether an
// engine's gate applies in this run; the row of a gated engine is shown first.
func Fold(rows []Finding, gated func(engine string) bool) []Finding {
	return nil
}
