//go:build integration

package server

// Postgres branches of NewWithRegistry and registerAuthRoutes, pinned before
// the complexity refactor: the broker and the finding-label route pick the
// Postgres store when one is configured.
//
// Run with POSTGRES_TEST_DSN set, e.g.
// POSTGRES_TEST_DSN=postgres://test:test@localhost:25439/test?sslmode=disable \
//   go test -tags=integration ./internal/server/

import (
	"database/sql"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// cxSchemaDSN makes a throwaway schema and returns a DSN whose search_path
// starts with it, so the migrations never touch the public schema. The
// extensions go to public first, as the other integration tests do, so the
// throwaway schema never owns them.
func cxSchemaDSN(t *testing.T, dsn string) string {
	t.Helper()
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	defer db.Close()
	for _, ext := range []string{`vector`, `"uuid-ossp"`, `pg_trgm`} {
		if _, err := db.Exec(`CREATE EXTENSION IF NOT EXISTS ` + ext + ` WITH SCHEMA public`); err != nil {
			t.Fatalf("create extension %s in public: %v", ext, err)
		}
	}
	schema := fmt.Sprintf("vlt_srv_cx_%d", time.Now().UnixNano())
	if _, err := db.Exec(fmt.Sprintf(`CREATE SCHEMA %q`, schema)); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		cleanup, err := sql.Open("postgres", dsn)
		if err != nil {
			return
		}
		defer cleanup.Close()
		_, _ = cleanup.Exec(fmt.Sprintf(`DROP SCHEMA %q CASCADE`, schema))
	})
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	return dsn + sep + "options=" + url.QueryEscape(fmt.Sprintf("-c search_path=%q,public", schema))
}

func TestNewWithRegistry_Complexity_PostgresBranches(t *testing.T) {
	dsn := os.Getenv("POSTGRES_TEST_DSN")
	if dsn == "" {
		t.Skip("POSTGRES_TEST_DSN not set")
	}
	cfg := cxConfig(t)
	cfg.DBDSN = cxSchemaDSN(t, dsn)
	cfg.Broker.Enabled = true
	srv, err := NewWithRegistry(cfg, nil)
	if err != nil {
		t.Fatalf("NewWithRegistry: %v", err)
	}
	if !srv.Broker().Enabled {
		t.Fatal("broker must be enabled on Postgres")
	}
	if rec := cxServe(t, srv.Handler(), http.MethodPost, "/api/findings/f1/label"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("/api/findings/ got %d, want 401", rec.Code)
	}
}
