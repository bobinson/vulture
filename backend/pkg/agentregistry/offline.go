package agentregistry

// The offline engines of `vulture check` (feature 0108 §5.1). Every list of
// types and every gate in a help or usage line is built from these two
// helpers, never written by hand.

// OfflineTypes returns the types that run offline in `vulture check`, in
// registry order.
func OfflineTypes() []string {
	return nil
}

// DefaultGate returns the OfflineGate of an offline type ("" = alert-only),
// and "" for any other type.
func DefaultGate(agentType string) string {
	return ""
}
