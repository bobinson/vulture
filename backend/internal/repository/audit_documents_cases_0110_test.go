package repository

// Feature 0110 §5.12 / §10.6 (D17, D22): the storage cases every
// AuditDocumentRepository and the audits.pqc_readiness column must pass. One
// table, run on SQLite here and on Postgres by
// postgres_audit_documents_integration_test.go, so the two stores cannot be
// tested for different things.
//
// [V] Calls made where the design names no shape:
//   - model.AuditDocument{AuditID, AgentType, Kind, ContentType string;
//     Body []byte; CreatedAt time.Time}.
//   - UpsertAuditDocument(doc *model.AuditDocument) error.
//   - GetAuditDocument(auditID, agentType, kind) returns (nil, nil) for no row,
//     as GetAudit does for no audit.
//   - Audit.PQCReadiness is json.RawMessage (`pqc_readiness`), like
//     OwaspCoverage; an absent block reads back empty, never "".

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vulture/backend/internal/model"
)

const (
	cdxMediaType0110 = "application/vnd.cyclonedx+json"
	cbomKind0110     = "cbom"
	cbomAgent0110    = "cbom"
)

// docStore0110 is what a store under test must offer: the audit repository
// (to create the audit the document hangs off) and the new document repository.
type docStore0110 interface {
	AuditRepository
	AuditDocumentRepository
}

// docBody0110 is a document with bytes a store could easily disturb: odd
// spacing, a newline, escapes and non-ASCII text.
func docBody0110(marker string) []byte {
	return []byte(`{ "bomFormat":"CycloneDX","specVersion":"1.6",
  "serialNumber":"urn:uuid:` + marker + `", "note":"a\/b é é \"q\"", "components":[] }`)
}

// newAudit0110 creates a source and an audit with UUID ids (Postgres needs
// them) and returns the audit id.
func newAudit0110(t *testing.T, repo AuditRepository, types ...string) string {
	t.Helper()
	srcID, auditID := uuid.NewString(), uuid.NewString()
	if err := repo.CreateSource(&model.Source{
		ID: srcID, Type: model.SourceTypeLocal, Path: "/tmp/" + srcID, FileCount: 1,
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("create source: %v", err)
	}
	if len(types) == 0 {
		types = []string{"cbom"}
	}
	if err := repo.CreateAudit(&model.Audit{
		ID: auditID, SourceID: srcID, Types: types, Config: json.RawMessage("{}"),
		Status: model.AuditStatusRunning, Scores: map[string]int{}, CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("create audit: %v", err)
	}
	return auditID
}

func cbomDoc0110(auditID string, body []byte) *model.AuditDocument {
	return &model.AuditDocument{
		AuditID: auditID, AgentType: cbomAgent0110, Kind: cbomKind0110,
		ContentType: cdxMediaType0110, Body: body,
	}
}

func mustGetDoc0110(t *testing.T, s AuditDocumentRepository, auditID, agentType, kind string) *model.AuditDocument {
	t.Helper()
	got, err := s.GetAuditDocument(auditID, agentType, kind)
	if err != nil {
		t.Fatalf("GetAuditDocument(%s, %s, %s): %v", auditID, agentType, kind, err)
	}
	return got
}

// runAuditDocumentCases0110 runs every storage case against a fresh store.
func runAuditDocumentCases0110(t *testing.T, newStore func(t *testing.T) docStore0110) {
	cases := []struct {
		name string
		fn   func(t *testing.T, s docStore0110)
	}{
		{"absent document reads nil without error", caseAbsentDoc0110},
		{"store and get keeps every field and the bytes", caseStoreAndGet0110},
		{"upsert on the same key overwrites", caseOverwrite0110},
		{"key is audit, agent type and kind", caseKeyTriple0110},
		{"a large document round-trips", caseLargeDoc0110},
		{"pqc_readiness round-trips through update and get", casePQCReadinessRoundTrip0110},
		{"absent pqc_readiness stays empty", casePQCReadinessAbsent0110},
		{"pqc_readiness and owasp_coverage are separate columns", casePQCReadinessBesideOwasp0110},
		{"pqc_readiness is listed with the audit", casePQCReadinessListed0110},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { tc.fn(t, newStore(t)) })
	}
}

func caseAbsentDoc0110(t *testing.T, s docStore0110) {
	auditID := newAudit0110(t, s)
	if got := mustGetDoc0110(t, s, auditID, cbomAgent0110, cbomKind0110); got != nil {
		t.Fatalf("no document stored, got %+v", got)
	}
	if got := mustGetDoc0110(t, s, uuid.NewString(), cbomAgent0110, cbomKind0110); got != nil {
		t.Fatalf("unknown audit, got %+v", got)
	}
}

func caseStoreAndGet0110(t *testing.T, s docStore0110) {
	auditID := newAudit0110(t, s)
	body := docBody0110("store-and-get")
	before := time.Now().Add(-time.Minute)
	if err := s.UpsertAuditDocument(cbomDoc0110(auditID, body)); err != nil {
		t.Fatalf("UpsertAuditDocument: %v", err)
	}
	got := mustGetDoc0110(t, s, auditID, cbomAgent0110, cbomKind0110)
	if got == nil {
		t.Fatal("stored document not found")
	}
	if !bytes.Equal(got.Body, body) {
		t.Errorf("body changed in storage:\n got %q\nwant %q", got.Body, body)
	}
	if got.AuditID != auditID || got.AgentType != cbomAgent0110 || got.Kind != cbomKind0110 {
		t.Errorf("key = (%s, %s, %s), want (%s, cbom, cbom)", got.AuditID, got.AgentType, got.Kind, auditID)
	}
	if got.ContentType != cdxMediaType0110 {
		t.Errorf("content type = %q, want %q", got.ContentType, cdxMediaType0110)
	}
	if got.CreatedAt.IsZero() || got.CreatedAt.Before(before) {
		t.Errorf("created_at = %v, want set by the store at insert", got.CreatedAt)
	}
}

func caseOverwrite0110(t *testing.T, s docStore0110) {
	auditID := newAudit0110(t, s)
	first, second := docBody0110("first-run"), docBody0110("second-run-longer-body")
	if err := s.UpsertAuditDocument(cbomDoc0110(auditID, first)); err != nil {
		t.Fatalf("first upsert: %v", err)
	}
	if err := s.UpsertAuditDocument(cbomDoc0110(auditID, second)); err != nil {
		t.Fatalf("second upsert on the same key must overwrite, got: %v", err)
	}
	got := mustGetDoc0110(t, s, auditID, cbomAgent0110, cbomKind0110)
	if got == nil || !bytes.Equal(got.Body, second) {
		t.Fatalf("after a re-run the stored body is %q, want the second %q", bodyOf0110(got), second)
	}
}

func caseKeyTriple0110(t *testing.T, s docStore0110) {
	a1, a2 := newAudit0110(t, s), newAudit0110(t, s)
	rows := []*model.AuditDocument{
		cbomDoc0110(a1, docBody0110("a1-cbom-cbom")),
		{AuditID: a1, AgentType: cbomAgent0110, Kind: "other-kind", ContentType: "application/json", Body: []byte(`{"k":"a1-cbom-other"}`)},
		{AuditID: a1, AgentType: "cwe", Kind: cbomKind0110, ContentType: cdxMediaType0110, Body: []byte(`{"k":"a1-cwe-cbom"}`)},
		cbomDoc0110(a2, docBody0110("a2-cbom-cbom")),
	}
	for _, d := range rows {
		if err := s.UpsertAuditDocument(d); err != nil {
			t.Fatalf("upsert (%s, %s, %s): %v", d.AuditID, d.AgentType, d.Kind, err)
		}
	}
	for _, d := range rows {
		got := mustGetDoc0110(t, s, d.AuditID, d.AgentType, d.Kind)
		if got == nil || !bytes.Equal(got.Body, d.Body) || got.ContentType != d.ContentType {
			t.Errorf("(%s, %s, %s) = %q, want its own row %q", d.AuditID, d.AgentType, d.Kind, bodyOf0110(got), d.Body)
		}
	}
}

func caseLargeDoc0110(t *testing.T, s docStore0110) {
	auditID := newAudit0110(t, s)
	big := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","pad":"` + strings.Repeat("x", 4<<20) + `"}`)
	if err := s.UpsertAuditDocument(cbomDoc0110(auditID, big)); err != nil {
		t.Fatalf("upsert 4 MB document: %v", err)
	}
	got := mustGetDoc0110(t, s, auditID, cbomAgent0110, cbomKind0110)
	if got == nil || !bytes.Equal(got.Body, big) {
		t.Fatalf("4 MB document did not round-trip (got %d bytes, want %d)", len(bodyOf0110(got)), len(big))
	}
}

const readiness0110 = `{"status":"partial","scope":"full","ready":1,"not_ready":2,"document":"not_stored","incomplete_sources":[{"path":"a.jar","reason":"too_large"}]}`

func updateWithReadiness0110(t *testing.T, s docStore0110, auditID string, readiness, owasp json.RawMessage) *model.Audit {
	t.Helper()
	a, err := s.GetAudit(auditID)
	if err != nil || a == nil {
		t.Fatalf("get audit %s: %v", auditID, err)
	}
	now := time.Now().UTC()
	a.Status, a.CompletedAt = model.AuditStatusCompleted, &now
	a.PQCReadiness, a.OwaspCoverage = readiness, owasp
	if err := s.UpdateAudit(a); err != nil {
		t.Fatalf("update audit: %v", err)
	}
	got, err := s.GetAudit(auditID)
	if err != nil || got == nil {
		t.Fatalf("re-read audit: %v", err)
	}
	return got
}

func casePQCReadinessRoundTrip0110(t *testing.T, s docStore0110) {
	auditID := newAudit0110(t, s)
	got := updateWithReadiness0110(t, s, auditID, json.RawMessage(readiness0110), nil)
	if !jsonSame0110(t, got.PQCReadiness, []byte(readiness0110)) {
		t.Fatalf("pqc_readiness = %s, want %s", got.PQCReadiness, readiness0110)
	}
	if got.Status != model.AuditStatusCompleted {
		t.Errorf("status = %s, want completed saved in the same update", got.Status)
	}
}

func casePQCReadinessAbsent0110(t *testing.T, s docStore0110) {
	auditID := newAudit0110(t, s, "cwe")
	got := updateWithReadiness0110(t, s, auditID, nil, nil)
	if len(got.PQCReadiness) != 0 {
		t.Fatalf("an audit without cbom reads pqc_readiness %q, want empty", got.PQCReadiness)
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal audit: %v", err)
	}
	if bytes.Contains(raw, []byte(`"pqc_readiness"`)) {
		t.Errorf("audit JSON names pqc_readiness when there is none: %s", raw)
	}
}

func casePQCReadinessBesideOwasp0110(t *testing.T, s docStore0110) {
	auditID := newAudit0110(t, s, "cwe", "owasp", "cbom")
	owasp := json.RawMessage(`{"edition":"2025","categories":[]}`)
	got := updateWithReadiness0110(t, s, auditID, json.RawMessage(readiness0110), owasp)
	if !jsonSame0110(t, got.PQCReadiness, []byte(readiness0110)) {
		t.Errorf("pqc_readiness = %s, want %s", got.PQCReadiness, readiness0110)
	}
	if !jsonSame0110(t, got.OwaspCoverage, owasp) {
		t.Errorf("owasp_coverage = %s, want %s", got.OwaspCoverage, owasp)
	}
	raw, _ := json.Marshal(got)
	var wire map[string]json.RawMessage
	_ = json.Unmarshal(raw, &wire)
	if !jsonSame0110(t, wire["pqc_readiness"], []byte(readiness0110)) {
		t.Errorf(`audit JSON "pqc_readiness" = %s, want the stored block`, wire["pqc_readiness"])
	}
}

// [V] The design names the select and update statements; the list query is
// not named, so this case only requires the list not to fail once the
// column exists (it is not required to carry the block).
func casePQCReadinessListed0110(t *testing.T, s docStore0110) {
	auditID := newAudit0110(t, s)
	updateWithReadiness0110(t, s, auditID, json.RawMessage(readiness0110), nil)
	list, err := s.ListAudits(100, 0)
	if err != nil {
		t.Fatalf("ListAudits after a pqc_readiness update: %v", err)
	}
	for _, a := range list {
		if a.ID == auditID {
			return
		}
	}
	t.Fatalf("audit %s missing from ListAudits", auditID)
}

func bodyOf0110(d *model.AuditDocument) []byte {
	if d == nil {
		return nil
	}
	return d.Body
}

func jsonSame0110(t *testing.T, a, b []byte) bool {
	t.Helper()
	if len(a) == 0 || len(b) == 0 {
		return len(a) == len(b)
	}
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	return reflect.DeepEqual(x, y)
}
