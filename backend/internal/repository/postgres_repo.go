package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/vulture/backend/internal/model"
	"github.com/vulture/backend/internal/repository/migrations"

	"github.com/lib/pq"
)

type PostgresRepo struct {
	db *sql.DB
}

// NewPostgresRepo opens a connection to Postgres and applies pending
// schema migrations before returning. Use this for read/write backend
// instances (modes A and B). For read-only viewer instances (mode C),
// use NewPostgresRepoReadOnly to skip the migration step (the writer
// instance owns the schema; viewer DB users typically lack DDL perms).
func NewPostgresRepo(dsn string) (*PostgresRepo, error) {
	return newPostgresRepo(dsn, true)
}

// NewPostgresRepoReadOnly opens a Postgres connection without applying
// migrations. Used by the read-only viewer (feature 0030 / mode C),
// which connects to a DB already migrated by the writer instance.
func NewPostgresRepoReadOnly(dsn string) (*PostgresRepo, error) {
	return newPostgresRepo(dsn, false)
}

func newPostgresRepo(dsn string, applyMigrations bool) (*PostgresRepo, error) {
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	db.SetMaxOpenConns(50)
	db.SetMaxIdleConns(25)
	db.SetConnMaxLifetime(10 * time.Minute)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}
	if applyMigrations {
		// Apply pending schema migrations before any application code runs.
		// Concurrent backend starts serialize via a Postgres advisory lock;
		// a failed migration aborts startup with a descriptive error.
		if err := migrations.Apply(context.Background(), db, migrations.Postgres); err != nil {
			db.Close()
			return nil, fmt.Errorf("apply migrations: %w", err)
		}
	}
	return &PostgresRepo{db: db}, nil
}

func (r *PostgresRepo) Close() error {
	return r.db.Close()
}

// DB returns the underlying *sql.DB for reuse by other repositories.
func (r *PostgresRepo) DB() *sql.DB {
	return r.db
}

func (r *PostgresRepo) CreateSource(src *model.Source) error {
	_, err := r.db.Exec(
		`INSERT INTO sources (id, type, url, path, file_count, git_branch, git_commit_hash, git_commit_short, git_remote_url, target_key, created_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		src.ID, string(src.Type), src.URL, src.Path, src.FileCount,
		src.GitBranch, src.GitCommitHash, src.GitCommitShort, src.GitRemoteURL, nullIfEmpty(src.TargetKey),
		src.CreatedAt,
	)
	if err != nil {
		return fmt.Errorf("insert source: %w", err)
	}
	return nil
}

func (r *PostgresRepo) UpdateSourceTargetKey(id, targetKey string) error {
	if targetKey == "" {
		return nil
	}
	if _, err := r.db.Exec(`UPDATE sources SET target_key = $1 WHERE id = $2`, targetKey, id); err != nil {
		return fmt.Errorf("update source target key: %w", err)
	}
	return nil
}

func (r *PostgresRepo) UpdateSourceGitInfo(id string, branch, commitHash, commitShort, remoteURL string) error {
	_, err := r.db.Exec(
		`UPDATE sources SET git_branch = $1, git_commit_hash = $2, git_commit_short = $3, git_remote_url = $4 WHERE id = $5`,
		branch, commitHash, commitShort, remoteURL, id,
	)
	if err != nil {
		return fmt.Errorf("update source git info: %w", err)
	}
	return nil
}

func (r *PostgresRepo) GetSource(id string) (*model.Source, error) {
	row := r.db.QueryRow(
		`SELECT id, type, COALESCE(url, ''), path, file_count,
		        COALESCE(git_branch, ''), COALESCE(git_commit_hash, ''), COALESCE(git_commit_short, ''), COALESCE(git_remote_url, ''),
		        COALESCE(target_key, ''), created_at
		 FROM sources WHERE id = $1`, id)
	var src model.Source
	err := row.Scan(&src.ID, &src.Type, &src.URL, &src.Path, &src.FileCount,
		&src.GitBranch, &src.GitCommitHash, &src.GitCommitShort, &src.GitRemoteURL,
		&src.TargetKey, &src.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("scan source: %w", err)
	}
	return &src, nil
}

func (r *PostgresRepo) FindSourceByPath(path string) (*model.Source, error) {
	row := r.db.QueryRow(
		`SELECT id, type, COALESCE(url, ''), path, file_count,
		        COALESCE(git_branch, ''), COALESCE(git_commit_hash, ''), COALESCE(git_commit_short, ''), COALESCE(git_remote_url, ''),
		        COALESCE(target_key, ''), created_at
		 FROM sources WHERE path = $1 ORDER BY created_at DESC LIMIT 1`, path)
	var src model.Source
	err := row.Scan(&src.ID, &src.Type, &src.URL, &src.Path, &src.FileCount,
		&src.GitBranch, &src.GitCommitHash, &src.GitCommitShort, &src.GitRemoteURL,
		&src.TargetKey, &src.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("find source by path: %w", err)
	}
	return &src, nil
}

func (r *PostgresRepo) CreateAudit(audit *model.Audit) error {
	cfgStr := "{}"
	if audit.Config != nil {
		cfgStr = string(audit.Config)
	}
	scoresJSON, _ := json.Marshal(audit.Scores)
	_, err := r.db.Exec(
		`INSERT INTO audits (id, source_id, types, config, status, scores, webhook_url, degraded_reason, llm_model, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		audit.ID, audit.SourceID, pq.Array(audit.Types), cfgStr, string(audit.Status), string(scoresJSON), audit.WebhookURL, audit.DegradedReason, audit.LLMModel, audit.CreatedAt,
	)
	if err != nil {
		return fmt.Errorf("insert audit: %w", err)
	}
	return nil
}

func (r *PostgresRepo) GetAudit(id string) (*model.Audit, error) {
	row := r.db.QueryRow(
		`SELECT a.id, a.source_id, COALESCE(s.path, ''), COALESCE(s.target_key, ''), a.types, a.config, a.status, COALESCE(a.scores, '{}'), COALESCE(a.webhook_url, ''), COALESCE(a.degraded_reason, ''), COALESCE(a.llm_model, ''), COALESCE(a.owasp_coverage, ''), COALESCE(a.pqc_readiness, ''), COALESCE(a.cancel_reason, ''), a.created_at, a.completed_at
		 FROM audits a LEFT JOIN sources s ON a.source_id = s.id WHERE a.id = $1`, id)
	var audit model.Audit
	var cfgStr, scoresStr, owaspCovStr, readinessStr string
	var completedAt sql.NullTime
	err := row.Scan(&audit.ID, &audit.SourceID, &audit.SourcePath, &audit.TargetKey, pq.Array(&audit.Types), &cfgStr, &audit.Status, &scoresStr, &audit.WebhookURL, &audit.DegradedReason, &audit.LLMModel, &owaspCovStr, &readinessStr, &audit.CancelReason, &audit.CreatedAt, &completedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("scan audit: %w", err)
	}
	audit.Config = json.RawMessage(cfgStr)
	audit.Scores = map[string]int{}
	_ = json.Unmarshal([]byte(scoresStr), &audit.Scores)
	if owaspCovStr != "" {
		audit.OwaspCoverage = json.RawMessage(owaspCovStr)
	}
	audit.PQCReadiness = rawOrNil(readinessStr)
	if completedAt.Valid {
		audit.CompletedAt = &completedAt.Time
	}
	audit.Findings, _ = r.getFindings(audit.ID)
	audit.FindingsCount = len(audit.Findings)
	return &audit, nil
}

func (r *PostgresRepo) UpdateAudit(audit *model.Audit) error {
	scoresJSON, _ := json.Marshal(audit.Scores)
	var completedAt *time.Time
	if audit.CompletedAt != nil {
		completedAt = audit.CompletedAt
	}
	var owaspCov interface{}
	if len(audit.OwaspCoverage) > 0 {
		owaspCov = string(audit.OwaspCoverage)
	}
	_, err := r.db.Exec(
		`UPDATE audits SET status = $1, scores = $2, completed_at = $3, degraded_reason = $4, owasp_coverage = $5, pqc_readiness = $6, cancel_reason = $7 WHERE id = $8`,
		string(audit.Status), string(scoresJSON), completedAt, audit.DegradedReason, owaspCov,
		textOrNull(audit.PQCReadiness), dbSafeText(audit.CancelReason), audit.ID,
	)
	if err != nil {
		return fmt.Errorf("update audit: %w", err)
	}
	return nil
}

func (r *PostgresRepo) SaveFindings(auditID string, findings []model.Finding) error {
	if len(findings) == 0 {
		return nil
	}
	// Chunk so a single INSERT never exceeds Postgres's 65535 bind-parameter
	// limit (21 params/finding → 3120-row ceiling). Before chunking, an audit
	// with more findings than that failed to persist at all (feature 0072).
	for start := 0; start < len(findings); start += findingsInsertChunk {
		end := start + findingsInsertChunk
		if end > len(findings) {
			end = len(findings)
		}
		if err := r.saveFindingsChunk(auditID, findings[start:end]); err != nil {
			return err
		}
	}
	return nil
}

func (r *PostgresRepo) saveFindingsChunk(auditID string, findings []model.Finding) error {
	if len(findings) == 0 {
		return nil
	}
	// +6 columns for validation (feature 0045), +1 provenance (feature 0057),
	// +1 code_snippet (feature 0072 P5 — the column existed since 001_init.sql
	// but was written by no code path), +1 compliance_labels (feature 0096).
	// Must equal findingInsertColumnCount() -- the bound-parameter invariant is
	// checked against it, and a mismatch here silently shifts every $n.
	const cols = 24
	valueStrings := make([]string, 0, len(findings))
	valueArgs := make([]interface{}, 0, len(findings)*cols)
	for i, f := range findings {
		valueStrings = append(valueStrings, pgPlaceholderRow(i*cols, cols))
		valueArgs = appendPGFindingArgs(valueArgs, auditID, f)
	}
	stmt := fmt.Sprintf(
		`INSERT INTO findings (
			id, audit_id, agent_type, severity, category, title, description,
			file_path, line_start, line_end, recommendation, refs, fingerprint,
			validation_status, validation_confidence, validation,
			is_rollup, rolled_up_into, instance_count, provenance, code_snippet,
			check_id, fingerprint_v2, compliance_labels
		) VALUES %s ON CONFLICT DO NOTHING`,
		strings.Join(valueStrings, ","),
	)
	_, err := r.db.Exec(stmt, valueArgs...)
	if err != nil {
		return fmt.Errorf("insert findings: %w", err)
	}
	return nil
}

// pgPlaceholderRow renders one "($n, $n+1, …)" group of cols placeholders,
// numbered from base+1.
//
// Generated, not a hand-written literal. The literal form carried one `$%d`
// per column and a matching positional arg, and adding a column meant editing
// both by hand in step -- which silently produced a 22-placeholder string with
// 23 args the first time feature 0079 added one. Deriving both from `cols`
// makes that class of drift impossible.
func pgPlaceholderRow(base, cols int) string {
	ph := make([]string, cols)
	for c := 0; c < cols; c++ {
		ph[c] = fmt.Sprintf("$%d", base+c+1)
	}
	return "(" + strings.Join(ph, ", ") + ")"
}

// appendPGFindingArgs appends the bound values of one finding row, in column
// order, to args.
func appendPGFindingArgs(args []interface{}, auditID string, f model.Finding) []interface{} {
	refsJSON, _ := json.Marshal(f.References)
	// Route every source-derived text column through dbSafeText: a NUL or
	// invalid-UTF-8 byte in ANY of them (not just code_snippet) makes
	// Postgres reject the row and abort the whole chunk.
	return append(args,
		f.ID, auditID, f.AgentType, string(f.Severity),
		dbSafeText(f.Category), dbSafeText(f.Title), dbSafeText(f.Description),
		dbSafeText(f.FilePath),
		f.LineStart, f.LineEnd, dbSafeText(f.Recommendation),
		string(refsJSON), f.Fingerprint,
		nullableString(f.ValidationStatus), nullableFloat(f.ValidationConfidence),
		pgValidationJSON(f.Validation),
		f.IsRollup, nullableString(f.RolledUpInto), f.InstanceCount, nullableString(f.Provenance),
		pgCodeSnippet(f.CodeSnippet),
		// dbSafeText, never nullableString: migration 008 declared this
		// column NOT NULL DEFAULT '', so a NULL bind violates the
		// constraint and aborts the entire 1000-row statement.
		dbSafeText(f.CheckID),
		dbSafeText(f.FingerprintV2),
		findingLabelsColumn(f.ComplianceLabels),
	)
}

// pgValidationJSON is the validation blob as JSON text, or NULL when the
// finding has none.
func pgValidationJSON(v map[string]interface{}) interface{} {
	if v == nil {
		return nil
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// pgCodeSnippet is the clamped snippet, or NULL when the finding has none.
func pgCodeSnippet(s string) interface{} {
	if s == "" {
		return nil
	}
	return clampSnippet(s)
}

func (r *PostgresRepo) ListAudits(limit, offset int) ([]model.Audit, error) {
	if limit <= 0 {
		limit = 20
	}
	// Pre-limit audits, THEN aggregate counts via index scans on the page.
	// The original GROUP BY over LEFT JOINs of findings + prove_results
	// fully materialized those joins for every audit before the LIMIT
	// kicked in — cost grew with table size, not page size. The CTE form
	// is O(page * log N) on idx_findings_audit + idx_prove_results_audit.
	rows, err := r.db.Query(
		`WITH limited_audits AS (
			SELECT a.id, a.source_id, COALESCE(s.path, '') AS source_path, a.types, a.config, a.status,
			       COALESCE(a.scores, '{}') AS scores, a.created_at, a.completed_at
			FROM audits a
			LEFT JOIN sources s ON a.source_id = s.id
			ORDER BY a.created_at DESC
			LIMIT $1 OFFSET $2
		)
		SELECT la.id, la.source_id, la.source_path, la.types, la.config, la.status, la.scores,
			la.created_at, la.completed_at,
			(SELECT COUNT(*) FROM findings WHERE audit_id = la.id::text) AS findings_count,
			(SELECT COUNT(*) FROM prove_results WHERE audit_id = la.id::text) AS prove_count
		FROM limited_audits la
		ORDER BY la.created_at DESC`,
		limit, offset,
	)
	if err != nil {
		return nil, fmt.Errorf("list audits: %w", err)
	}
	defer rows.Close()
	var audits []model.Audit
	for rows.Next() {
		var a model.Audit
		var cfgStr, scoresStr string
		var completedAt sql.NullTime
		err := rows.Scan(&a.ID, &a.SourceID, &a.SourcePath, pq.Array(&a.Types), &cfgStr, &a.Status, &scoresStr, &a.CreatedAt, &completedAt, &a.FindingsCount, &a.ProveCount)
		if err != nil {
			return nil, fmt.Errorf("scan audit: %w", err)
		}
		a.Config = json.RawMessage(cfgStr)
		a.Scores = map[string]int{}
		_ = json.Unmarshal([]byte(scoresStr), &a.Scores)
		if completedAt.Valid {
			a.CompletedAt = &completedAt.Time
		}
		audits = append(audits, a)
	}
	return audits, rows.Err()
}

func (r *PostgresRepo) GetStats() (*model.DashboardStats, error) {
	stats := &model.DashboardStats{}
	var avgScore sql.NullFloat64
	err := r.db.QueryRow(`
		SELECT
			(SELECT COUNT(*) FROM audits),
			(SELECT COUNT(*) FROM findings),
			(SELECT COUNT(*) FROM findings WHERE severity = 'critical'),
			COALESCE((SELECT AVG(score_val) FROM (
				SELECT (jsonb_each_text(scores)).value::int AS score_val
				FROM audits WHERE status = 'completed' AND scores != '{}'
			) sub), 0)
	`).Scan(&stats.AuditsRun, &stats.TotalFindings, &stats.CriticalIssues, &avgScore)
	if err != nil {
		return nil, fmt.Errorf("get stats: %w", err)
	}
	if avgScore.Valid {
		stats.AverageScore = int(avgScore.Float64)
	}
	if err := scanProveStats(r.db, stats); err != nil {
		return nil, err
	}
	return stats, nil
}

func (r *PostgresRepo) GetLatestCompletedAudit(sourceID string, types []string) (*model.Audit, error) {
	row := r.db.QueryRow(`
		SELECT id, source_id, types, config, status, COALESCE(scores, '{}'), created_at, completed_at
		FROM audits
		WHERE source_id = $1 AND status = 'completed' AND types @> $2 AND types <@ $2
		ORDER BY completed_at DESC
		LIMIT 1`,
		sourceID, pq.Array(types),
	)
	var audit model.Audit
	var cfgStr, scoresStr string
	var completedAt sql.NullTime
	err := row.Scan(&audit.ID, &audit.SourceID, pq.Array(&audit.Types), &cfgStr, &audit.Status, &scoresStr, &audit.CreatedAt, &completedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get latest completed audit: %w", err)
	}
	audit.Config = json.RawMessage(cfgStr)
	audit.Scores = map[string]int{}
	_ = json.Unmarshal([]byte(scoresStr), &audit.Scores)
	if completedAt.Valid {
		audit.CompletedAt = &completedAt.Time
	}
	// Feature 0096 M6: the only caller is the cache probe, which decides
	// hit/miss from these findings — a failed load must not read as "none".
	findings, err := r.getFindings(audit.ID)
	if err != nil {
		return nil, fmt.Errorf("get latest completed audit %s findings: %w", audit.ID, err)
	}
	audit.Findings = findings
	audit.FindingsCount = len(audit.Findings)
	return &audit, nil
}

func (r *PostgresRepo) GetPreviousCompletedAudit(sourceID string, types []string, excludeAuditID string) (*model.Audit, error) {
	row := r.db.QueryRow(`
		SELECT id, source_id, types, config, status, COALESCE(scores, '{}'), created_at, completed_at
		FROM audits
		WHERE source_id = $1 AND status = 'completed' AND id != $2 AND types @> $3 AND types <@ $3
		ORDER BY completed_at DESC
		LIMIT 1`,
		sourceID, excludeAuditID, pq.Array(types),
	)
	var audit model.Audit
	var cfgStr, scoresStr string
	var completedAt sql.NullTime
	err := row.Scan(&audit.ID, &audit.SourceID, pq.Array(&audit.Types), &cfgStr, &audit.Status, &scoresStr, &audit.CreatedAt, &completedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get previous completed audit: %w", err)
	}
	audit.Config = json.RawMessage(cfgStr)
	audit.Scores = map[string]int{}
	_ = json.Unmarshal([]byte(scoresStr), &audit.Scores)
	if completedAt.Valid {
		audit.CompletedAt = &completedAt.Time
	}
	audit.Findings, _ = r.getFindings(audit.ID)
	audit.FindingsCount = len(audit.Findings)
	return &audit, nil
}

func (r *PostgresRepo) ListAuditsBySourcePath(sourcePath string, limit, offset int) ([]model.Audit, error) {
	if limit <= 0 {
		limit = 20
	}
	// CTE pre-limits to the page before per-row count subqueries (same
	// rationale as ListAudits). Also returns prove_count so the handler
	// doesn't need a per-audit enrichProveCount round-trip.
	rows, err := r.db.Query(
		`WITH limited_audits AS (
			SELECT a.id, a.source_id, s.path AS source_path, a.types, a.config, a.status,
			       COALESCE(a.scores, '{}') AS scores, a.created_at, a.completed_at
			FROM audits a
			JOIN sources s ON a.source_id = s.id
			WHERE s.path = $1
			ORDER BY a.created_at DESC
			LIMIT $2 OFFSET $3
		)
		SELECT la.id, la.source_id, la.source_path, la.types, la.config, la.status, la.scores,
			la.created_at, la.completed_at,
			(SELECT COUNT(*) FROM findings WHERE audit_id = la.id::text) AS findings_count,
			(SELECT COUNT(*) FROM prove_results WHERE audit_id = la.id::text) AS prove_count
		FROM limited_audits la
		ORDER BY la.created_at DESC`,
		sourcePath, limit, offset,
	)
	if err != nil {
		return nil, fmt.Errorf("list audits by source path: %w", err)
	}
	defer rows.Close()
	var audits []model.Audit
	for rows.Next() {
		var a model.Audit
		var cfgStr, scoresStr string
		var completedAt sql.NullTime
		err := rows.Scan(&a.ID, &a.SourceID, &a.SourcePath, pq.Array(&a.Types), &cfgStr, &a.Status, &scoresStr, &a.CreatedAt, &completedAt, &a.FindingsCount, &a.ProveCount)
		if err != nil {
			return nil, fmt.Errorf("scan audit: %w", err)
		}
		a.Config = json.RawMessage(cfgStr)
		a.Scores = map[string]int{}
		_ = json.Unmarshal([]byte(scoresStr), &a.Scores)
		if completedAt.Valid {
			a.CompletedAt = &completedAt.Time
		}
		audits = append(audits, a)
	}
	return audits, rows.Err()
}

func (r *PostgresRepo) getFindings(auditID string) ([]model.Finding, error) {
	rows, err := r.db.Query(
		`SELECT id, audit_id, agent_type, severity, category, title, description,
		        file_path, line_start, line_end, recommendation, refs,
		        COALESCE(fingerprint, ''),
		        COALESCE(validation_status, ''),
		        COALESCE(validation_confidence, 0),
		        COALESCE(validation, ''),
		        COALESCE(is_rollup, false),
		        COALESCE(rolled_up_into, ''),
		        COALESCE(instance_count, 1),
		        COALESCE(provenance, ''),
		        COALESCE(code_snippet, ''),
		        COALESCE(check_id, ''),
		        COALESCE(fingerprint_v2, ''),
		        COALESCE(compliance_labels::text, '')
		 FROM findings WHERE audit_id = $1`,
		auditID,
	)
	if err != nil {
		return nil, fmt.Errorf("query findings: %w", err)
	}
	defer rows.Close()
	// Pre-size to a typical audit-page size to avoid log-N reallocations
	// for the common case (most audits produce 10s-100s of findings).
	findings := make([]model.Finding, 0, 64)
	for rows.Next() {
		var f model.Finding
		var refsStr, validationStr, labelsStr string
		err := rows.Scan(&f.ID, &f.AuditID, &f.AgentType, &f.Severity, &f.Category,
			&f.Title, &f.Description, &f.FilePath, &f.LineStart, &f.LineEnd,
			&f.Recommendation, &refsStr, &f.Fingerprint,
			&f.ValidationStatus, &f.ValidationConfidence, &validationStr,
			&f.IsRollup, &f.RolledUpInto, &f.InstanceCount, &f.Provenance,
			&f.CodeSnippet, &f.CheckID, &f.FingerprintV2, &labelsStr)
		if err != nil {
			return nil, fmt.Errorf("scan finding: %w", err)
		}
		_ = json.Unmarshal([]byte(refsStr), &f.References)
		if validationStr != "" {
			_ = json.Unmarshal([]byte(validationStr), &f.Validation)
		}
		decodeLabelsColumn(labelsStr, &f.ComplianceLabels)
		findings = append(findings, f)
	}
	return findings, rows.Err()
}
