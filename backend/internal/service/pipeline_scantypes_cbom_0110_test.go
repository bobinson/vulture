package service

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/vulture/backend/internal/model"
	"github.com/vulture/backend/internal/repository"
)

// Feature 0110 §5.1: no default runs cbom, including "the pipeline default
// (pipeline_service.go:309)". Named in the pipeline's `types`, it runs.

func pipelineScanTypes0110(t *testing.T, provider func() []string, cfg string) []string {
	t.Helper()
	var seen []string
	auditSvc := &mockPipelineAuditSvc{
		createFn: func(req *model.AuditRequest) (*model.Audit, error) {
			seen = append([]string(nil), req.Types...)
			return &model.Audit{ID: "audit-0110"}, nil
		},
	}
	repo := &repository.MockPipelineRepo{
		CreatePipelineFn: func(*model.Pipeline) error { return nil },
		UpdatePipelineFn: func(*model.Pipeline) error { return nil },
	}
	svc := NewPipelineServiceWithScanTypes(repo, auditSvc, nil, provider)
	req := &model.PipelineRequest{SourceID: "src-0110", Stages: []string{"scan"}, Config: json.RawMessage(cfg)}
	if _, err := svc.CreatePipeline(req); err != nil {
		t.Fatalf("CreatePipeline: %v", err)
	}
	if len(seen) == 0 {
		t.Fatal("the scan stage asked for no agents")
	}
	return seen
}

func TestPipelineDefaultScanExcludesCBOM_0110(t *testing.T) {
	got := pipelineScanTypes0110(t, nil, `{}`)
	if slices.Contains(got, "cbom") {
		t.Errorf("pipeline default scan types = %v; must not contain cbom", got)
	}
}

func TestPipelineExplicitCBOMRuns_0110(t *testing.T) {
	got := pipelineScanTypes0110(t, nil, `{"types":["cbom"]}`)
	if !slices.Equal(got, []string{"cbom"}) {
		t.Errorf("pipeline types for an explicit cbom = %v, want [cbom]", got)
	}
}
