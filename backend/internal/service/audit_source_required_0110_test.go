package service

import (
	"errors"
	"testing"

	"github.com/vulture/backend/internal/model"
	"github.com/vulture/backend/internal/repository"
)

// Feature 0110: an audit with no source is refused unless every type it names
// works from a URL (discover, prove). An empty type list means the default
// scanners, which read the tree.
func TestCreateRefusesAnAuditWithoutSourceForScanners(t *testing.T) {
	repo := &repository.MockAuditRepository{CreateAuditFn: func(*model.Audit) error { return nil }}
	svc := NewAuditService(repo)
	for _, types := range [][]string{{"cbom"}, nil, {}, {"discover", "cwe"}} {
		_, err := svc.Create(&model.AuditRequest{Types: types})
		if !errors.Is(err, ErrInvalidInput) {
			t.Errorf("types %v: want an invalid-input refusal, got %v", types, err)
		}
	}
}

func TestCreateAcceptsAnAuditWithoutSourceForURLAgents(t *testing.T) {
	repo := &repository.MockAuditRepository{CreateAuditFn: func(*model.Audit) error { return nil }}
	svc := NewAuditService(repo)
	for _, types := range [][]string{{"discover"}, {"prove"}, {"discover", "prove"}} {
		if _, err := svc.Create(&model.AuditRequest{Types: types}); err != nil {
			t.Errorf("types %v: %v", types, err)
		}
	}
}
