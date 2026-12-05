package service

import (
	"errors"
	"fmt"

	"github.com/vulture/backend/internal/model"
)

// errNoDocumentStore is returned when the audit store cannot hold documents.
var errNoDocumentStore = errors.New("audit store keeps no documents")

// SaveDocument stores doc, replacing the row with its key (feature 0110 §5.12).
func (s *auditService) SaveDocument(doc *model.AuditDocument) error {
	if s.docs == nil {
		return errNoDocumentStore
	}
	if err := s.docs.UpsertAuditDocument(doc); err != nil {
		return fmt.Errorf("save document: %w", err)
	}
	return nil
}

// GetDocument returns the stored document with the key: ErrNotFound when
// there is none, a wrapped error when the store fails.
func (s *auditService) GetDocument(auditID, agentType, kind string) (*model.AuditDocument, error) {
	if s.docs == nil {
		return nil, errNoDocumentStore
	}
	doc, err := s.docs.GetAuditDocument(auditID, agentType, kind)
	if err != nil {
		return nil, fmt.Errorf("get document: %w", err)
	}
	if doc == nil {
		return nil, ErrNotFound
	}
	return doc, nil
}
