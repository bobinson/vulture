package repository

import (
	"testing"

	"github.com/vulture/backend/internal/model"
)

// Feature 0110: a store failure reaches the caller as an error, on write and
// on read.
func TestSQLiteAuditDocuments_StoreErrors_0110(t *testing.T) {
	repo := newTestRepo(t)
	_ = repo.DB().Close()
	if err := repo.UpsertAuditDocument(&model.AuditDocument{AuditID: "a", AgentType: "cbom", Kind: "cbom"}); err == nil {
		t.Error("UpsertAuditDocument on a closed store: want an error")
	}
	if d, err := repo.GetAuditDocument("a", "cbom", "cbom"); err == nil || d != nil {
		t.Errorf("GetAuditDocument on a closed store = (%v, %v), want an error", d, err)
	}
}
