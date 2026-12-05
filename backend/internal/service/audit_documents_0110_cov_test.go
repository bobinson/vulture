package service

import (
	"errors"
	"testing"

	"github.com/vulture/backend/internal/model"
	"github.com/vulture/backend/internal/repository"
)

// noDocStore0110 is an AuditRepository that is not a document store.
type noDocStore0110 struct{ repository.AuditRepository }

func TestAuditServiceWithoutDocumentStore_0110(t *testing.T) {
	svc := NewAuditService(noDocStore0110{})
	if err := svc.SaveDocument(&model.AuditDocument{AuditID: "a"}); !errors.Is(err, errNoDocumentStore) {
		t.Errorf("SaveDocument = %v, want errNoDocumentStore", err)
	}
	if _, err := svc.GetDocument("a", "cbom", "cbom"); !errors.Is(err, errNoDocumentStore) || errors.Is(err, ErrNotFound) {
		t.Errorf("GetDocument = %v, want errNoDocumentStore (a 500, not a 404)", err)
	}
}
