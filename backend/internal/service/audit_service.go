package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/vulture/backend/internal/config"
	"github.com/vulture/backend/internal/model"
	"github.com/vulture/backend/internal/repository"
	"github.com/vulture/backend/pkg/agentregistry"
	"github.com/vulture/backend/pkg/gitutil"
)

// auditLLMModel reports the LLM this audit runs against, captured from the
// backend env (which mirrors the agents, both spawned from the same launcher
// config): the configured VULTURE_LLM_MODEL when VULTURE_USE_LLM is truthy, else
// "skills-only". Recorded into the audit config so /api/audits/<id> shows which
// LLM each scan used. Note: it reflects the backend's configured model — in the
// normal flow identical to the agents'; it is not a per-agent runtime readback.
func auditLLMModel() string {
	if !config.EnvFlag("VULTURE_USE_LLM", false) {
		return "skills-only"
	}
	if m := strings.TrimSpace(os.Getenv("VULTURE_LLM_MODEL")); m != "" {
		return m
	}
	return "(default)"
}

type AuditService interface {
	Create(req *model.AuditRequest) (*model.Audit, error)
	Get(id string) (*model.Audit, error)
	Update(audit *model.Audit) error
	SaveFindings(auditID string, findings []model.Finding) error
	List(limit, offset int) ([]model.Audit, error)
	Stats() (*model.DashboardStats, error)
	GetCachedAudit(sourceID string, types []string) (*model.Audit, error)
	FindSourceByPath(path string) (*model.Source, error)
	GetPreviousCompletedAudit(sourceID string, types []string, excludeAuditID string) (*model.Audit, error)
	ListAuditsBySourcePath(sourcePath string, limit, offset int) ([]model.Audit, error)
	// SaveDocument stores a document an agent produced for an audit,
	// replacing the one with the same (audit, agent type, kind) key
	// (feature 0110 §5.12).
	SaveDocument(doc *model.AuditDocument) error
	// GetDocument returns the stored document with the key, or ErrNotFound.
	GetDocument(auditID, agentType, kind string) (*model.AuditDocument, error)
}

type auditService struct {
	repo repository.AuditRepository
	// docs is repo seen as a document store. The three AuditRepository
	// implementations all are one; nil only for a store that is not.
	docs repository.AuditDocumentRepository
}

func NewAuditService(repo repository.AuditRepository) AuditService {
	docs, _ := repo.(repository.AuditDocumentRepository)
	return &auditService{repo: repo, docs: docs}
}

func (s *auditService) Create(req *model.AuditRequest) (*model.Audit, error) {
	if err := s.checkSource(req); err != nil {
		return nil, err
	}
	if err := checkWebhook(req.WebhookURL); err != nil {
		return nil, err
	}
	audit := &model.Audit{
		ID:             generateID(req.SourceID),
		SourceID:       req.SourceID,
		Types:          req.Types,
		Config:         configOrEmpty(req.Config),
		LLMModel:       auditLLMModel(),
		Status:         model.AuditStatusPending,
		Scores:         map[string]int{},
		WebhookURL:     req.WebhookURL,
		DegradedReason: req.DegradedReason,
		CreatedAt:      time.Now().UTC(),
	}
	if err := s.repo.CreateAudit(audit); err != nil {
		return nil, fmt.Errorf("create audit: %w", err)
	}
	return audit, nil
}

// configOrEmpty is the audit's config, `{}` when none was sent.
func configOrEmpty(cfg json.RawMessage) json.RawMessage {
	if cfg == nil {
		return json.RawMessage("{}")
	}
	return cfg
}

// checkWebhook is the 0036 Phase 3 webhook SSRF guard. Reject at audit
// creation so the caller gets a 400 with a clear message instead of a silent
// failure at delivery time. Delivery layer re-validates to defend against DNS
// rebinding between create + deliver.
func checkWebhook(url string) error {
	if url == "" {
		return nil
	}
	if err := ValidateWebhookURL(context.Background(), url); err != nil {
		return classifyWebhookErr(err)
	}
	return nil
}

// errSourceRequired is the fixed refusal of an audit that names a
// tree-reading agent but no source.
var errSourceRequired = errors.New("source_id is required: only discover and prove run without a source")

// checkSource validates the audit's source (feature 0110). With none, every
// requested type must work from a URL (discover, prove); an empty type list
// means the default scanners, which read the tree. Without this an empty path
// reached the agents, each scanned its own working directory and the run was
// stored as completed. With a source, it must exist; its git info is refreshed
// from the live repository.
func (s *auditService) checkSource(req *model.AuditRequest) error {
	if req.SourceID == "" {
		return sourceFreeTypes(req.Types)
	}
	return s.refreshSource(req.SourceID)
}

func sourceFreeTypes(types []string) error {
	if len(types) == 0 || slices.ContainsFunc(types, agentregistry.NeedsSource) {
		return InvalidInput(errSourceRequired)
	}
	return nil
}

func (s *auditService) refreshSource(id string) error {
	src, err := s.repo.GetSource(id)
	if err != nil {
		return fmt.Errorf("get source: %w", err)
	}
	if src == nil {
		return ErrNotFound
	}
	if gi, _ := gitutil.GetInfo(src.Path); gi != nil {
		_ = s.repo.UpdateSourceGitInfo(src.ID, gi.Branch, gi.CommitHash, gi.CommitShort, gi.RemoteURL)
	}
	return nil
}

func (s *auditService) Get(id string) (*model.Audit, error) {
	audit, err := s.repo.GetAudit(id)
	if err != nil {
		return nil, fmt.Errorf("get audit: %w", err)
	}
	if audit == nil {
		return nil, ErrNotFound
	}
	return audit, nil
}

func (s *auditService) Update(audit *model.Audit) error {
	return s.repo.UpdateAudit(audit)
}

func (s *auditService) SaveFindings(auditID string, findings []model.Finding) error {
	return s.repo.SaveFindings(auditID, findings)
}

func (s *auditService) List(limit, offset int) ([]model.Audit, error) {
	return s.repo.ListAudits(limit, offset)
}

func (s *auditService) Stats() (*model.DashboardStats, error) {
	return s.repo.GetStats()
}

// GetCachedAudit returns the newest completed audit of the source with exactly
// these types, or nil for a miss.
//
// Feature 0096 §7.7: an audit holding rows written by a MAPPER agent (OWASP)
// is the pre-0096 shape — a mapper now labels other agents' findings and
// persists none of its own — so it is a miss, and the scan the miss triggers
// produces the new shape. There is no fallback to an older audit: the newest
// is the only candidate, and anything older is staler than a fresh run. The
// check reads the findings the repository already loaded, so it costs no
// query; an audit whose types exclude every mapper cannot hold mapper rows and
// is unaffected. The repository returns an ERROR when that findings load
// fails (never the audit with no findings), so a legacy audit cannot pass
// this check by failing to load its rows.
func (s *auditService) GetCachedAudit(sourceID string, types []string) (*model.Audit, error) {
	audit, err := s.repo.GetLatestCompletedAudit(sourceID, types)
	if err != nil || audit == nil {
		return audit, err
	}
	if holdsMapperRows(audit.Findings) {
		return nil, nil
	}
	return audit, nil
}

// holdsMapperRows reports whether any finding was persisted by a mapper agent.
func holdsMapperRows(findings []model.Finding) bool {
	for i := range findings {
		if agentregistry.IsMapper(findings[i].AgentType) {
			return true
		}
	}
	return false
}

func (s *auditService) FindSourceByPath(path string) (*model.Source, error) {
	return s.repo.FindSourceByPath(path)
}

func (s *auditService) GetPreviousCompletedAudit(sourceID string, types []string, excludeAuditID string) (*model.Audit, error) {
	return s.repo.GetPreviousCompletedAudit(sourceID, types, excludeAuditID)
}

func (s *auditService) ListAuditsBySourcePath(sourcePath string, limit, offset int) ([]model.Audit, error) {
	return s.repo.ListAuditsBySourcePath(sourcePath, limit, offset)
}
