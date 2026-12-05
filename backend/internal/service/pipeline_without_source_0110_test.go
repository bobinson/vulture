package service

import (
	"errors"
	"slices"
	"testing"

	"github.com/vulture/backend/internal/model"
	"github.com/vulture/backend/internal/repository"
)

// Feature 0110: a pipeline with only a target URL. Without a source there is
// nothing to scan, so prove's prerequisite is discover alone: discover maps
// the live target, then prove probes what it found. Before, prove always added
// a scan stage; with no source that scan read the agents' own folder.

func TestExpandStages_ProveWithoutSourceIsDiscoverThenProve(t *testing.T) {
	got := expandStages([]string{"prove"}, false)
	if want := []string{"discover", "prove"}; !slices.Equal(got, want) {
		t.Errorf("expandStages([prove], no source) = %v, want %v", got, want)
	}
}

func TestCreatePipeline_WithoutSourceStartsWithDiscover(t *testing.T) {
	var created *model.Pipeline
	var first *model.AuditRequest
	repo := &repository.MockPipelineRepo{
		CreatePipelineFn: func(p *model.Pipeline) error { created = p; return nil },
		UpdatePipelineFn: func(*model.Pipeline) error { return nil },
	}
	audits := &mockPipelineAuditSvc{createFn: func(req *model.AuditRequest) (*model.Audit, error) {
		first = req
		return &model.Audit{ID: "a-discover"}, nil
	}}
	p, err := NewPipelineService(repo, audits, nil).CreatePipeline(&model.PipelineRequest{
		TargetURL: "https://staging.example.com", Stages: []string{"prove"},
	})
	if err != nil {
		t.Fatalf("CreatePipeline: %v", err)
	}
	if !slices.Equal(created.Stages, []string{"discover", "prove"}) {
		t.Errorf("stages = %v, want [discover prove]", created.Stages)
	}
	if first == nil || !slices.Equal(first.Types, []string{"discover"}) || first.SourceID != "" {
		t.Errorf("first audit = %+v, want a source-less discover audit", first)
	}
	if p.Status != model.PipelineStatusDiscoverRunning {
		t.Errorf("status = %s, want discover_running", p.Status)
	}
}

func TestCreatePipeline_ScanWithoutSourceIsRefused(t *testing.T) {
	for _, stages := range [][]string{{"scan"}, {"scan", "prove"}} {
		repo := &repository.MockPipelineRepo{CreatePipelineFn: func(*model.Pipeline) error {
			t.Errorf("stages %v: nothing may be stored", stages)
			return nil
		}}
		_, err := NewPipelineService(repo, &mockPipelineAuditSvc{}, nil).CreatePipeline(
			&model.PipelineRequest{TargetURL: "https://staging.example.com", Stages: stages})
		if !errors.Is(err, ErrInvalidInput) {
			t.Errorf("stages %v: want an invalid-input refusal, got %v", stages, err)
		}
	}
}
