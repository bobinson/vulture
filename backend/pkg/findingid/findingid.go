// Package findingid holds the stable finding identity (fingerprint v2,
// feature 0079 A3). It is public so the backend and the CI client's SARIF
// renderer share one definition (feature 0110 §5.13).
package findingid

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/vulture/backend/internal/pathutil"
)

// V2 returns the 32-hex-character v2 fingerprint of a finding.
//
// check_id leads when present (a rephrased title keeps its identity); the
// title is the fallback discriminant only. The path is made relative to
// sourceRoot so a fresh ingest directory does not move the identity. A rollup
// parent uses the literal "rollup-parent" instead of its agent type. The line
// is deliberately not hashed (see handler/fingerprint_v2.go).
func V2(checkID, title, filePath, sourceRoot, category, agentType string, isRollup bool) string {
	sum := V2Sum(checkID, title, filePath, sourceRoot, category, agentType, isRollup)
	return hex.EncodeToString(sum[:])
}

// V2Sum is the 16-byte digest V2 writes in hex, for a caller that keeps it
// and writes it later (the CI client's report keeps one per row).
func V2Sum(checkID, title, filePath, sourceRoot, category, agentType string, isRollup bool) [16]byte {
	norm := "v2|" + identity(checkID, title) + "|" +
		pathutil.RelToRoot(strings.TrimSpace(filePath), sourceRoot) + "|" +
		strings.ToLower(strings.TrimSpace(category)) + "|" +
		agentKey(agentType, isRollup)
	h := sha256.Sum256([]byte(norm))
	return [16]byte(h[:16])
}

func identity(checkID, title string) string {
	if id := strings.TrimSpace(checkID); id != "" {
		return id
	}
	return "title:" + strings.ToLower(strings.TrimSpace(title))
}

func agentKey(agentType string, isRollup bool) string {
	if isRollup {
		return "rollup-parent"
	}
	return strings.ToLower(strings.TrimSpace(agentType))
}
