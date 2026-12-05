package repository

import (
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vulture/backend/internal/model"
)

// These tests pin the current behaviour of functions that were split into
// smaller helpers to lower their cyclomatic complexity. They cover the paths
// the older tests did not reach, so the split cannot change what they do.

// ---- labelEditionsOf ----

func TestLabelEditionsOfFoldsAndSorts(t *testing.T) {
	sets := []string{
		`{"owasp:2025": ["A07", "A01"], "owasp:2021": ["A02"]}`,
		`{"owasp:2025": ["A01", "A03"], "asvs:5.0": ["V2"]}`,
		`not json`,
		`["a", "b"]`,
		`{"nocolon": ["X"], ":2025": ["Y"], "owasp:": ["Z"]}`,
		``,
	}
	got := labelEditionsOf(sets)
	want := []model.LabelEdition{
		{Framework: "asvs", Edition: "5.0", Categories: []string{"V2"}},
		{Framework: "owasp", Edition: "2025", Categories: []string{"A01", "A03", "A07"}},
		{Framework: "owasp", Edition: "2021", Categories: []string{"A02"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("labelEditionsOf:\n got %#v\nwant %#v", got, want)
	}
}

func TestLabelEditionsOfEmptyInputIsEmptyNotNil(t *testing.T) {
	for _, sets := range [][]string{nil, {`{}`}, {`{"bad": ["A"]}`}} {
		got := labelEditionsOf(sets)
		if got == nil || len(got) != 0 {
			t.Fatalf("labelEditionsOf(%q) = %#v, want empty non-nil slice", sets, got)
		}
	}
}

func TestLabelEditionsOfKeyWithEmptyCategoryList(t *testing.T) {
	got := labelEditionsOf([]string{`{"owasp:2025": []}`})
	want := []model.LabelEdition{{Framework: "owasp", Edition: "2025", Categories: []string{}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v want %#v", got, want)
	}
}

// ---- aggregateRelPath ----

func TestAggregateRelPathCharacterization(t *testing.T) {
	cases := []struct {
		name, file, source, root, want string
	}{
		{"empty file", "", "/src", "/src", ""},
		{"under target root", "/repo/server/app.js", "/repo/server", "/repo", "server/app.js"},
		{"relative under sub-path scan", "tasks.json", "/repo/.vscode", "/repo", ".vscode/tasks.json"},
		{"relative, source equals root", "a.go", "/repo", "/repo", "./a.go"},
		{"relative, source outside root", "a.go", "/other", "/repo", "a.go"},
		{"relative, no source", "a.go", "", "/repo", "a.go"},
		{"absolute outside root, under source", "/mnt/x/a.go", "/mnt/x", "/repo", "a.go"},
		{"no root, under source", "/mnt/x/b/a.go", "/mnt/x", "", "b/a.go"},
		{"no root no source, plain", "/elsewhere/a.go", "", "", "/elsewhere/a.go"},
		{"run-mode mount prefix", "/mnt/source/pkg/a.go", "", "", "pkg/a.go"},
		{"unplaceable kept", "/zzz/a.go", "/yyy", "/xxx", "/zzz/a.go"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := aggregateRelPath(c.file, c.source, c.root); got != c.want {
				t.Fatalf("aggregateRelPath(%q,%q,%q) = %q, want %q", c.file, c.source, c.root, got, c.want)
			}
		})
	}
}

// ---- (*SQLiteLineageRepo).UpsertLineage ----

func TestSQLiteUpsertLineageInsertStoresFixedAt(t *testing.T) {
	repo := setupSQLiteLineageRepo(t)
	l := makeTestLineage("fp-fixed", "/src", "cwe")
	fixed := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	latest := time.Date(2026, 3, 5, 5, 6, 7, 0, time.UTC)
	l.FixedAt = &fixed
	l.LatestFoundAt = &latest
	if err := repo.UpsertLineage(l); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if l.ID == "" || l.RefNumber != 1 || l.Ref == "" {
		t.Fatalf("insert did not stamp id/ref: id=%q ref=%d %q", l.ID, l.RefNumber, l.Ref)
	}
	var fixedAt, latestAt sql.NullString
	if err := repo.db.QueryRow(`SELECT fixed_at, latest_found_at FROM finding_lineage WHERE id = ?`,
		l.ID).Scan(&fixedAt, &latestAt); err != nil {
		t.Fatalf("read: %v", err)
	}
	if fixedAt.String != "2026-03-04T05:06:07Z" || latestAt.String != "2026-03-05T05:06:07Z" {
		t.Fatalf("fixed_at=%q latest_found_at=%q", fixedAt.String, latestAt.String)
	}
}

func TestSQLiteUpsertLineageKeepsGivenIDAndTimes(t *testing.T) {
	repo := setupSQLiteLineageRepo(t)
	l := makeTestLineage("fp-keep", "/src", "cwe")
	l.ID = "given-id"
	created := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	l.CreatedAt = created
	l.UpdatedAt = created
	if err := repo.UpsertLineage(l); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if l.ID != "given-id" || !l.CreatedAt.Equal(created) || !l.UpdatedAt.Equal(created) {
		t.Fatalf("given fields overwritten: %q %v %v", l.ID, l.CreatedAt, l.UpdatedAt)
	}
}

func TestSQLiteUpsertLineageCheckErrorOnClosedDB(t *testing.T) {
	repo := setupSQLiteLineageRepo(t)
	_ = repo.db.Close()
	l := makeTestLineage("fp-closed", "/src", "cwe")
	err := repo.UpsertLineage(l)
	if err == nil || !strings.HasPrefix(err.Error(), "upsert lineage check: ") {
		t.Fatalf("closed db: %v", err)
	}
	if l.ID == "" || l.CreatedAt.IsZero() || l.UpdatedAt.IsZero() {
		t.Fatalf("defaults must be stamped before the check: %+v", l)
	}
}

func TestSQLiteUpsertLineageInsertErrorIsWrapped(t *testing.T) {
	repo := setupSQLiteLineageRepo(t)
	if _, err := repo.db.Exec(`CREATE TRIGGER boom BEFORE INSERT ON finding_lineage
		BEGIN SELECT RAISE(ABORT, 'boom'); END`); err != nil {
		t.Fatalf("trigger: %v", err)
	}
	l := makeTestLineage("fp-boom", "/src", "cwe")
	err := repo.UpsertLineage(l)
	if err == nil || !strings.HasPrefix(err.Error(), "insert lineage: ") || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("insert error: %v", err)
	}
	if l.RefNumber != 1 {
		t.Fatalf("ref number is assigned before the insert: %d", l.RefNumber)
	}
	var n int
	_ = repo.db.QueryRow(`SELECT COUNT(*) FROM finding_lineage`).Scan(&n)
	if n != 0 {
		t.Fatalf("failed insert left %d rows", n)
	}
}

// ---- migrateRetireOwaspLineage ----

func TestSQLiteOwaspRetirementClosedDBFailsAtMarkerTable(t *testing.T) {
	db := openPre0096(t, nil)
	_ = db.Close()
	err := migrateRetireOwaspLineage(db)
	if err == nil || !strings.HasPrefix(err.Error(), "create data_migrations: ") {
		t.Fatalf("closed db: %v", err)
	}
}

func TestSQLiteOwaspRetirementPendingCheckErrorIsReturned(t *testing.T) {
	db := openPre0096(t, nil)
	if _, err := db.Exec(`ALTER TABLE sources RENAME TO sources_gone`); err != nil {
		t.Fatalf("hide sources: %v", err)
	}
	err := migrateRetireOwaspLineage(db)
	if err == nil || !strings.HasPrefix(err.Error(), "owasp retirement: check target-identity state: ") {
		t.Fatalf("pending check error: %v", err)
	}
	var marker int
	_ = db.QueryRow(`SELECT COUNT(*) FROM data_migrations`).Scan(&marker)
	if marker != 0 {
		t.Fatalf("marker written on error: %d", marker)
	}
}

func TestSQLiteOwaspRetirementCleanRunWritesMarkerOnce(t *testing.T) {
	db := openPre0096(t, nil)
	for i := 0; i < 2; i++ {
		if err := migrateRetireOwaspLineage(db); err != nil {
			t.Fatalf("run %d: %v", i, err)
		}
	}
	var marker int
	_ = db.QueryRow(`SELECT COUNT(*) FROM data_migrations WHERE name = ?`,
		owaspRetirementMigration).Scan(&marker)
	if marker != 1 {
		t.Fatalf("marker rows = %d, want 1", marker)
	}
}

// ---- (*PostgresRepo).saveFindingsChunk ----
//
// A small recording driver stands in for Postgres so the exact statement and
// bound values can be pinned without a database.

type recordedExec struct {
	query string
	args  []driver.Value
}

type recordDriver struct {
	mu    sync.Mutex
	execs []recordedExec
	fail  error
}

type recordConn struct{ d *recordDriver }

type recordStmt struct {
	d     *recordDriver
	query string
}

func (d *recordDriver) Open(string) (driver.Conn, error) { return recordConn{d: d}, nil }

func (c recordConn) Prepare(q string) (driver.Stmt, error) { return recordStmt{d: c.d, query: q}, nil }
func (c recordConn) Close() error                          { return nil }
func (c recordConn) Begin() (driver.Tx, error)             { return nil, errors.New("no tx") }

func (s recordStmt) Close() error  { return nil }
func (s recordStmt) NumInput() int { return -1 }
func (s recordStmt) Query([]driver.Value) (driver.Rows, error) {
	return nil, errors.New("no query")
}
func (s recordStmt) Exec(args []driver.Value) (driver.Result, error) {
	s.d.mu.Lock()
	defer s.d.mu.Unlock()
	s.d.execs = append(s.d.execs, recordedExec{query: s.query, args: args})
	if s.d.fail != nil {
		return nil, s.d.fail
	}
	return driver.RowsAffected(1), nil
}

var (
	recordDriverSeq int
	recordDriverMu  sync.Mutex
)

func newRecordingPostgresRepo(t *testing.T) (*PostgresRepo, *recordDriver) {
	t.Helper()
	recordDriverMu.Lock()
	recordDriverSeq++
	name := fmt.Sprintf("record-complexity-%d", recordDriverSeq)
	recordDriverMu.Unlock()
	d := &recordDriver{}
	sql.Register(name, d)
	db, err := sql.Open(name, "")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return &PostgresRepo{db: db}, d
}

func expectedFindingsInsert(rows int) string {
	vals := make([]string, 0, rows)
	for i := 0; i < rows; i++ {
		ph := make([]string, 24)
		for c := 0; c < 24; c++ {
			ph[c] = fmt.Sprintf("$%d", i*24+c+1)
		}
		vals = append(vals, "("+strings.Join(ph, ", ")+")")
	}
	return fmt.Sprintf(
		`INSERT INTO findings (
			id, audit_id, agent_type, severity, category, title, description,
			file_path, line_start, line_end, recommendation, refs, fingerprint,
			validation_status, validation_confidence, validation,
			is_rollup, rolled_up_into, instance_count, provenance, code_snippet,
			check_id, fingerprint_v2, compliance_labels
		) VALUES %s ON CONFLICT DO NOTHING`,
		strings.Join(vals, ","),
	)
}

func TestPostgresSaveFindingsChunkStatementAndArgs(t *testing.T) {
	repo, d := newRecordingPostgresRepo(t)
	full := model.Finding{
		ID: "f1", AgentType: "cwe", Severity: "high",
		Category: "CWE-89", Title: "SQL\x00 injection", Description: "desc",
		FilePath: "a.go", LineStart: 3, LineEnd: 4, Recommendation: "fix",
		References: []string{"r1"}, Fingerprint: "fp1",
		ValidationStatus: "confirmed", ValidationConfidence: 0.75,
		Validation: map[string]interface{}{"k": "v"},
		IsRollup:   true, RolledUpInto: "parent", InstanceCount: 2,
		Provenance: "llm", CodeSnippet: "x := 1",
		CheckID: "chk", FingerprintV2: "fp2",
		ComplianceLabels: []model.ComplianceLabel{{Framework: "owasp", Edition: "2025",
			CategoryID: "A03", CategoryName: "Injection", CWE: "89"}},
	}
	empty := model.Finding{ID: "f2", AgentType: "soc2", Severity: "low"}
	if err := repo.saveFindingsChunk("audit-1", []model.Finding{full, empty}); err != nil {
		t.Fatalf("save: %v", err)
	}
	if len(d.execs) != 1 {
		t.Fatalf("execs = %d, want 1", len(d.execs))
	}
	got := d.execs[0]
	if got.query != expectedFindingsInsert(2) {
		t.Fatalf("statement drifted:\n%s", got.query)
	}
	labels, _ := findingLabelsColumn(full.ComplianceLabels).(string)
	wantFull := []driver.Value{
		"f1", "audit-1", "cwe", "high",
		"CWE-89", dbSafeText("SQL\x00 injection"), "desc",
		"a.go",
		int64(3), int64(4), "fix",
		`["r1"]`, "fp1",
		"confirmed", 0.75, `{"k":"v"}`,
		true, "parent", int64(2), "llm",
		clampSnippet("x := 1"),
		"chk", "fp2",
		labels,
	}
	emptyLabels := findingLabelsColumn(nil)
	var emptyLabelsVal driver.Value
	if emptyLabels != nil {
		emptyLabelsVal = emptyLabels
	}
	wantEmpty := []driver.Value{
		"f2", "audit-1", "soc2", "low",
		"", "", "",
		"",
		int64(0), int64(0), "",
		"null", "",
		nil, nil, nil,
		false, nil, int64(0), nil,
		nil,
		"", "",
		emptyLabelsVal,
	}
	want := append(wantFull, wantEmpty...)
	if !reflect.DeepEqual(got.args, want) {
		t.Fatalf("args drifted:\n got %#v\nwant %#v", got.args, want)
	}
}

func TestPostgresSaveFindingsChunkEmptyIsNoop(t *testing.T) {
	repo, d := newRecordingPostgresRepo(t)
	if err := repo.saveFindingsChunk("audit-1", nil); err != nil {
		t.Fatalf("empty: %v", err)
	}
	if len(d.execs) != 0 {
		t.Fatalf("empty chunk executed %d statements", len(d.execs))
	}
}

func TestPostgresSaveFindingsChunkWrapsExecError(t *testing.T) {
	repo, d := newRecordingPostgresRepo(t)
	d.fail = errors.New("pg down")
	err := repo.saveFindingsChunk("audit-1", []model.Finding{{ID: "f"}})
	if err == nil || err.Error() != "insert findings: pg down" {
		t.Fatalf("exec error: %v", err)
	}
}

func TestPostgresSaveFindingsChunksAtTheInsertLimit(t *testing.T) {
	repo, d := newRecordingPostgresRepo(t)
	findings := make([]model.Finding, findingsInsertChunk+1)
	for i := range findings {
		findings[i] = model.Finding{ID: fmt.Sprintf("f%d", i)}
	}
	if err := repo.SaveFindings("audit-1", findings); err != nil {
		t.Fatalf("save: %v", err)
	}
	if len(d.execs) != 2 || len(d.execs[0].args) != findingsInsertChunk*24 || len(d.execs[1].args) != 24 {
		t.Fatalf("chunking drifted: %d execs", len(d.execs))
	}
}

func TestSQLiteUpsertLineageNextRefErrorIsWrapped(t *testing.T) {
	repo := setupSQLiteLineageRepo(t)
	seed := makeTestLineage("fp-max", "/src", "cwe")
	if err := repo.UpsertLineage(seed); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, err := repo.db.Exec(`UPDATE finding_lineage SET ref_number = 9223372036854775807`); err != nil {
		t.Fatalf("max ref: %v", err)
	}
	err := repo.UpsertLineage(makeTestLineage("fp-next", "/src", "cwe"))
	if err == nil || !strings.HasPrefix(err.Error(), "next ref_number: ") {
		t.Fatalf("next ref error: %v", err)
	}
}

func TestSQLiteOwaspRetirementScopeErrorIsWrapped(t *testing.T) {
	db := openPre0096(t, nil)
	if _, err := db.Exec(`ALTER TABLE sources RENAME TO sources_gone`); err != nil {
		t.Fatalf("hide sources: %v", err)
	}
	// The pending check reads only target_key; the scope read also needs path.
	if _, err := db.Exec(`CREATE TABLE sources (target_key TEXT)`); err != nil {
		t.Fatalf("pathless sources: %v", err)
	}
	err := migrateRetireOwaspLineage(db)
	if err == nil || !strings.HasPrefix(err.Error(), "owasp retirement: ") ||
		strings.Contains(err.Error(), "check target-identity state") {
		t.Fatalf("scope error: %v", err)
	}
	var marker int
	_ = db.QueryRow(`SELECT COUNT(*) FROM data_migrations`).Scan(&marker)
	if marker != 0 {
		t.Fatalf("marker written on error: %d", marker)
	}
}
