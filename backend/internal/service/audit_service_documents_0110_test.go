package service

// Feature 0110 §5.12: AuditService gains SaveDocument / GetDocument over the
// new AuditDocumentRepository, so handlers keep taking service interfaces.
//
// [V] Calls made where the design names no shape:
//   - NewAuditService(repo) keeps its signature; the three AuditRepository
//     implementations also implement AuditDocumentRepository, so the service
//     reaches documents through the same repo value.
//   - SaveDocument(doc *model.AuditDocument) error;
//     GetDocument(auditID, agentType, kind string) (*model.AuditDocument, error),
//     returning ErrNotFound when no row exists (as Get does for no audit) and
//     a wrapped error for a repository failure.

import (
	"bytes"
	"errors"
	"testing"

	"github.com/vulture/backend/internal/model"
	"github.com/vulture/backend/internal/repository"
)

// mockPipelineAuditSvc (pipeline_orchestration_test.go) implements
// AuditService; these keep it compiling once the interface grows.
func (m *mockPipelineAuditSvc) SaveDocument(*model.AuditDocument) error { return nil }
func (m *mockPipelineAuditSvc) GetDocument(string, string, string) (*model.AuditDocument, error) {
	return nil, ErrNotFound
}

func TestAuditServiceSaveDocumentForwardsToRepo_0110(t *testing.T) {
	var got *model.AuditDocument
	repo := &repository.MockAuditRepository{
		UpsertAuditDocumentFn: func(d *model.AuditDocument) error { got = d; return nil },
	}
	doc := &model.AuditDocument{
		AuditID: "a-1", AgentType: "cbom", Kind: "cbom",
		ContentType: "application/vnd.cyclonedx+json", Body: []byte(`{"bomFormat":"CycloneDX"}`),
	}
	if err := NewAuditService(repo).SaveDocument(doc); err != nil {
		t.Fatalf("SaveDocument: %v", err)
	}
	if got == nil || got.AuditID != doc.AuditID || got.AgentType != doc.AgentType || got.Kind != doc.Kind ||
		got.ContentType != doc.ContentType || !bytes.Equal(got.Body, doc.Body) {
		t.Fatalf("repository received %+v, want the document as given", got)
	}
}

func TestAuditServiceSaveDocumentReturnsRepoError_0110(t *testing.T) {
	boom := errors.New("disk full")
	repo := &repository.MockAuditRepository{
		UpsertAuditDocumentFn: func(*model.AuditDocument) error { return boom },
	}
	err := NewAuditService(repo).SaveDocument(&model.AuditDocument{AuditID: "a-1", AgentType: "cbom", Kind: "cbom"})
	if !errors.Is(err, boom) {
		t.Fatalf("SaveDocument error = %v, want it to wrap the repository error", err)
	}
}

func TestAuditServiceGetDocumentByKey_0110(t *testing.T) {
	var key [3]string
	body := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6"}`)
	repo := &repository.MockAuditRepository{
		GetAuditDocumentFn: func(a, ty, k string) (*model.AuditDocument, error) {
			key = [3]string{a, ty, k}
			return &model.AuditDocument{AuditID: a, AgentType: ty, Kind: k, Body: body}, nil
		},
	}
	got, err := NewAuditService(repo).GetDocument("a-1", "cbom", "cbom")
	if err != nil {
		t.Fatalf("GetDocument: %v", err)
	}
	if key != [3]string{"a-1", "cbom", "cbom"} {
		t.Errorf("repository asked for %v, want (a-1, cbom, cbom)", key)
	}
	if got == nil || !bytes.Equal(got.Body, body) {
		t.Fatalf("GetDocument = %+v, want the stored body", got)
	}
}

func TestAuditServiceGetDocumentAbsentIsNotFound_0110(t *testing.T) {
	repo := &repository.MockAuditRepository{
		GetAuditDocumentFn: func(string, string, string) (*model.AuditDocument, error) { return nil, nil },
	}
	got, err := NewAuditService(repo).GetDocument("a-1", "cbom", "cbom")
	if !errors.Is(err, ErrNotFound) || got != nil {
		t.Fatalf("GetDocument with no row = (%v, %v), want (nil, ErrNotFound)", got, err)
	}
}

func TestAuditServiceGetDocumentRepoErrorIsNotNotFound_0110(t *testing.T) {
	boom := errors.New("connection reset")
	repo := &repository.MockAuditRepository{
		GetAuditDocumentFn: func(string, string, string) (*model.AuditDocument, error) { return nil, boom },
	}
	_, err := NewAuditService(repo).GetDocument("a-1", "cbom", "cbom")
	if !errors.Is(err, boom) || errors.Is(err, ErrNotFound) {
		t.Fatalf("GetDocument error = %v, want the repository error, not ErrNotFound", err)
	}
}

// The service over a real SQLite store: what is saved is read back as stored.
func TestAuditServiceDocumentsOverSQLite_0110(t *testing.T) {
	repo, err := repository.NewSQLiteRepo(t.TempDir() + "/svc.db")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = repo.Close() })
	svc := NewAuditService(repo)
	if err := repo.CreateSource(&model.Source{ID: "s-0110", Type: model.SourceTypeLocal, Path: "/tmp"}); err != nil {
		t.Fatalf("create source: %v", err)
	}
	if err := repo.CreateAudit(&model.Audit{ID: "a-0110", SourceID: "s-0110", Types: []string{"cbom"}, Status: model.AuditStatusRunning}); err != nil {
		t.Fatalf("create audit: %v", err)
	}
	body := []byte("{ \"bomFormat\" : \"CycloneDX\",\n \"specVersion\":\"1.6\" }")
	if err := svc.SaveDocument(&model.AuditDocument{
		AuditID: "a-0110", AgentType: "cbom", Kind: "cbom",
		ContentType: "application/vnd.cyclonedx+json", Body: body,
	}); err != nil {
		t.Fatalf("SaveDocument: %v", err)
	}
	got, err := svc.GetDocument("a-0110", "cbom", "cbom")
	if err != nil || got == nil || !bytes.Equal(got.Body, body) {
		t.Fatalf("GetDocument = (%v, %v), want the stored bytes", got, err)
	}
	if _, err := svc.GetDocument("a-0110", "cwe", "cbom"); !errors.Is(err, ErrNotFound) {
		t.Errorf("another agent type's document: err = %v, want ErrNotFound", err)
	}
}
