package handler

import (
	"go/parser"
	"go/token"
	"strconv"
	"testing"

	"github.com/vulture/backend/internal/model"
	"github.com/vulture/backend/pkg/findingid"
)

// Feature 0110 §5.13 / §10.6: fingerprintV2 calls findingid.V2, so the backend
// and the SARIF renderer share one definition. These are the fixture findings
// of fingerprint_v2_test.go (0079 A3) and cbom findings of the D16 shape.
//
// want is the value the OLD fingerprintV2 (before the move) gave for each
// fixture, measured on this branch. Comparing only fingerprintV2 with
// findingid.V2 would pass for any body once one calls the other; the pinned
// value is what proves "findingid.V2 equals the old fingerprintV2" (§10.6).
type fpFixture0110 struct {
	f    model.Finding
	root string
	want string
}

func fingerprintFixtures0110() []fpFixture0110 {
	rollup := fpF("cwe", "cwe.x.y", "CWE-79", "a.ts", "XSS", 1)
	rollup.IsRollup = true
	return []fpFixture0110{
		{fpF("cwe", "cwe.injection.sql", "CWE-89", "routes/login.ts", "SQL injection via string interpolation", 34), "", "e8f6f7ccc8a4acf6c8f0b9d69bcf1693"},
		{fpF("cwe", "cwe.injection.sql", "CWE-89", "routes/login.ts", "SQL Injection in Login Query", 34), "", "e8f6f7ccc8a4acf6c8f0b9d69bcf1693"},
		{fpF("xss", "xss.stored.db_render", "CWE-79", "h.ts", "Stored XSS", 138), "", "e4c0c69377b31cce5e21e7764d1cbea2"},
		{fpF("xss", "xss.reflected.inner_html", "CWE-79", "h.ts", "Reflected XSS", 138), "", "4e47a27234001910666694830b564a88"},
		{fpF("chaos", "", "retry", "a.go", "Missing retry", 1), "", "fb83db04fc82e6f6bfabcfa650b6d91a"},
		{fpF("chaos", "", "retry", "a.go", "Missing retry entirely", 1), "", "4b6ebda71bd17ac936226f21028f3070"},
		{fpF("cwe", "cwe.injection.sql", "CWE-89", "/tmp/vulture-sources/aaa/run-1/routes/login.ts", "SQL injection", 34), "/tmp/vulture-sources/aaa/run-1", "e8f6f7ccc8a4acf6c8f0b9d69bcf1693"},
		{fpF("cwe", "cwe.injection.sql", "CWE-89", "/tmp/vulture-sources/bbb/run-2/routes/login.ts", "SQL injection", 34), "/tmp/vulture-sources/bbb/run-2", "e8f6f7ccc8a4acf6c8f0b9d69bcf1693"},
		{fpF("cwe", "cwe.x.y", "CWE-79", "a.ts", "XSS", 1), "", "c25893f7d6cc99f4e84fbe8bc09b51d3"},
		{rollup, "", "d43bdf20876d1625cadb06f2d5f51dec"},
		{fpF("cwe", "cwe.injection.sql", "CWE-89", "/root/a.ts", "SQLi", 1), "/root", "06a30fbf3e84f3765f267fe7b87507d9"},
		{fpF("cbom", "cbom.key_establishment.rsa", "CWE-326", "/repo/src/keys.go", "RSA-1024 key generation", 12), "/repo", "0f2de327e48732d7ca18cef24bad74b9"},
		{fpF("cbom", "cbom.certificate.rsa", "pqc.certificate", "/repo/certs/server.pem", "Certificate: RSA-2048 key, sha256WithRSAEncryption", 1), "/repo", "01c2501b20bee56715e39c68e2145ec8"},
		{fpF(" CBOM ", " cbom.protocol.tls ", " CWE-327 ", " /repo/nginx.conf ", " TLS 1.0 enabled ", 3), "/repo", "8f6bd3c7dd670d3894cc23327c8811ed"},
	}
}

func TestFingerprintV2EqualsFindingIDV2_0110(t *testing.T) {
	for i, c := range fingerprintFixtures0110() {
		f := c.f
		v2 := findingid.V2(f.CheckID, f.Title, f.FilePath, c.root, f.Category, f.AgentType, f.IsRollup)
		if v2 != c.want {
			t.Errorf("fixture %d (%s %q): findingid.V2 = %s, the old fingerprintV2 gave %s", i, f.AgentType, f.Title, v2, c.want)
		}
		if got := fingerprintV2(f, c.root); got != c.want {
			t.Errorf("fixture %d (%s %q): fingerprintV2 = %s, the old fingerprintV2 gave %s", i, f.AgentType, f.Title, got, c.want)
		}
	}
}

func TestStampIdentityUsesFindingIDV2_0110(t *testing.T) {
	for i, c := range fingerprintFixtures0110() {
		batch := []model.Finding{c.f}
		stampIdentity(batch, c.root)
		if batch[0].FingerprintV2 != c.want {
			t.Errorf("fixture %d: stamped %s, the old fingerprintV2 gave %s", i, batch[0].FingerprintV2, c.want)
		}
	}
}

// One definition: fingerprint_v2.go delegates to findingid and no longer
// hashes on its own.
func TestFingerprintV2HasOneDefinition_0110(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "fingerprint_v2.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatalf("parse fingerprint_v2.go: %v", err)
	}
	imports := map[string]bool{}
	for _, s := range file.Imports {
		p, _ := strconv.Unquote(s.Path.Value)
		imports[p] = true
	}
	if !imports["github.com/vulture/backend/pkg/findingid"] {
		t.Error("fingerprint_v2.go must call findingid.V2")
	}
	if imports["crypto/sha256"] {
		t.Error("fingerprint_v2.go still hashes itself: the v2 body must live only in pkg/findingid")
	}
	if file.Name.Name != "handler" {
		t.Fatalf("unexpected package %q", file.Name.Name)
	}
}
