package findingid_test

import (
	"regexp"
	"testing"

	"github.com/vulture/backend/pkg/findingid"
)

// Feature 0110 §5.13: the body of the backend's fingerprintV2
// (backend/internal/handler/fingerprint_v2.go) moves to this public package so
// the SARIF renderer (partialFingerprints["vultureFingerprint/v2"]) and the
// backend share ONE definition. The golden values below were measured from
// fingerprintV2 before the move; a different value means every stored lineage
// row keyed on v2 stops matching.

type v2Input struct {
	checkID, title, filePath, sourceRoot, category, agentType string
	isRollup                                                  bool
}

func v2(in v2Input) string {
	return findingid.V2(in.checkID, in.title, in.filePath, in.sourceRoot,
		in.category, in.agentType, in.isRollup)
}

func TestV2GoldenValues_0110(t *testing.T) {
	cases := []struct {
		name string
		in   v2Input
		want string
	}{
		{"check_id leads", v2Input{"cwe.injection.sql", "SQL injection via string interpolation",
			"routes/login.ts", "", "CWE-89", "cwe", false}, "e8f6f7ccc8a4acf6c8f0b9d69bcf1693"},
		{"title fallback without check_id", v2Input{"", "Missing retry", "a.go", "", "retry", "chaos", false},
			"fb83db04fc82e6f6bfabcfa650b6d91a"},
		{"rollup parent", v2Input{"cwe.x.y", "XSS", "a.ts", "", "CWE-79", "cwe", true},
			"d43bdf20876d1625cadb06f2d5f51dec"},
		{"path canonicalised against the source root", v2Input{"cwe.injection.sql", "SQL injection",
			"/tmp/vulture-sources/aaa/run-1/routes/login.ts", "/tmp/vulture-sources/aaa/run-1", "CWE-89", "cwe", false},
			"e8f6f7ccc8a4acf6c8f0b9d69bcf1693"},
		{"cbom size-only row (D16)", v2Input{"cbom.key_establishment.rsa", "RSA-2048 key generation",
			"src/crypto/keys.go", "", "CWE-326", "cbom", false}, "8bd83f8f6210fd2bcab1d234ce83950f"},
		{"cbom computed item (D16)", v2Input{"cbom.key_establishment.rsa", "RSA-2048 key generation",
			"src/crypto/keys.go", "", "pqc.key_establishment", "cbom", false}, "d93f7235cbed506f04dbb86f88b88ad1"},
		{"cbom certificate under a root", v2Input{"cbom.certificate.rsa", "Certificate: RSA-2048 key, sha256WithRSAEncryption",
			"certs/server.pem", "/repo", "pqc.certificate", "cbom", false}, "01c2501b20bee56715e39c68e2145ec8"},
		{"root is a path boundary, not a prefix", v2Input{"", "Weak hash", "/x/repo-backup/a.py", "/x/repo", "CWE-327", "cwe", false},
			"a0335852f9cdfadc3464f6e219454d77"},
		// The root and path are cleaned before the match: dot segments and a
		// trailing slash on the root give the clean path's value.
		{"path and root cleaned", v2Input{"cbom.key_establishment.rsa", "x", "/repo/./src/../src/keys.go", "/repo/",
			"CWE-326", "cbom", false}, "0f2de327e48732d7ca18cef24bad74b9"},
		{"path equal to the root", v2Input{"cbom.key_establishment.rsa", "x", "/repo", "/repo", "CWE-326", "cbom", false},
			"f638ae8f598557c08af9be27565af771"},
		{"all fields empty", v2Input{}, "c5fd71c922d9cc9d59681d65b9f2c2cf"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := v2(c.in); got != c.want {
				t.Fatalf("V2 = %s, want %s (measured from the pre-move fingerprintV2)", got, c.want)
			}
		})
	}
}

var hex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)

func TestV2IsThirtyTwoLowerHex_0110(t *testing.T) {
	for _, in := range []v2Input{
		{},
		{"cbom.protocol.tls", "TLS 1.0 enabled", "nginx.conf", "/srv", "CWE-327", "cbom", false},
		{"", "", "", "", "", "", true},
	} {
		if got := v2(in); !hex32.MatchString(got) {
			t.Errorf("V2(%+v) = %q, want 32 lower-case hex characters", in, got)
		}
	}
}

// Pairs that MUST share an identity, and pairs that MUST NOT.
func TestV2EqualityRules_0110(t *testing.T) {
	base := v2Input{"cbom.key_establishment.rsa", "RSA-2048 key generation",
		"/repo/src/keys.go", "/repo", "CWE-326", "cbom", false}
	mod := func(f func(*v2Input)) v2Input { c := base; f(&c); return c }

	same := []struct {
		name string
		b    v2Input
	}{
		// D16: class, verdict and advisory text live in the description, so a
		// policy edit that rewrites the title must not move the fingerprint.
		{"title rewrite with a check_id", mod(func(c *v2Input) { c.title = "RSA-2048 key generation (deprecated)" })},
		{"category case and spaces", mod(func(c *v2Input) { c.category = "  cwe-326 " })},
		{"agent case and spaces", mod(func(c *v2Input) { c.agentType = " CBOM " })},
		{"check_id surrounding spaces", mod(func(c *v2Input) { c.checkID = " cbom.key_establishment.rsa " })},
		{"another ingest root", mod(func(c *v2Input) { c.filePath = "/other/src/keys.go"; c.sourceRoot = "/other" })},
		{"already relative path", mod(func(c *v2Input) { c.filePath = "src/keys.go"; c.sourceRoot = "" })},
		{"path surrounding spaces", mod(func(c *v2Input) { c.filePath = "  /repo/src/keys.go " })},
	}
	for _, c := range same {
		if v2(base) != v2(c.b) {
			t.Errorf("%s: identity changed", c.name)
		}
	}

	differ := []struct {
		name string
		b    v2Input
	}{
		// D16 amended: category is in the fingerprint.
		{"category", mod(func(c *v2Input) { c.category = "pqc.key_establishment" })},
		{"check_id", mod(func(c *v2Input) { c.checkID = "cbom.signature.rsa" })},
		{"check_id case is significant", mod(func(c *v2Input) { c.checkID = "CBOM.key_establishment.rsa" })},
		{"file", mod(func(c *v2Input) { c.filePath = "/repo/src/other.go" })},
		{"agent", mod(func(c *v2Input) { c.agentType = "cwe" })},
		{"rollup", mod(func(c *v2Input) { c.isRollup = true })},
	}
	for _, c := range differ {
		if v2(base) == v2(c.b) {
			t.Errorf("%s: identity did not change", c.name)
		}
	}
}

// Without a check_id the title is the discriminant, compared case- and
// space-insensitively; a rollup parent ignores its agent type.
func TestV2FallbackAndRollup_0110(t *testing.T) {
	a := v2Input{"", "Missing retry", "a.go", "", "retry", "chaos", false}
	b := a
	b.title = "  MISSING RETRY "
	if v2(a) != v2(b) {
		t.Error("title fallback must ignore case and surrounding spaces")
	}
	b.title = "Missing retry entirely"
	if v2(a) == v2(b) {
		t.Error("with no check_id a different title must give a different identity")
	}
	blank := a
	blank.checkID = "   "
	if v2(a) != v2(blank) {
		t.Error("a blank check_id must fall back to the title")
	}

	p := v2Input{"cwe.x.y", "XSS", "a.ts", "", "CWE-79", "cwe", true}
	q := p
	q.agentType = "xss"
	if v2(p) != v2(q) {
		t.Error("a rollup parent's identity must not depend on its agent type")
	}
}
