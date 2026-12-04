package report

import (
	"bytes"
	"strings"
	"testing"
)

// Policy prose ("RSA-2048: not approved ...") must render verbatim in every
// human format, while a secret-bearing finding keeps the full code-line
// redactor (the server's merged-description rule, textutil.RedactFindingText).
func TestFindingProseMaskedByCategory_0110(t *testing.T) {
	const policy = "RSA-2048: not approved in CNSA 2.0 or CNSA 1.0."
	const secret = `password = "hunter2xyz"`
	r := Report{Tool: "vulture", Verdict: "pass", Findings: []Finding{
		{CheckID: "cbom.key_establishment.rsa", AgentType: "cbom", Title: policy, Description: policy,
			Recommendation: policy, Severity: "high", Category: "CWE-326", FilePath: "a.py", LineStart: 5},
		{CheckID: "cwe.secret", AgentType: "cwe", Title: secret, Description: secret,
			Recommendation: "rotate", Severity: "high", Category: "CWE-798", FilePath: "b.py", LineStart: 1},
	}}
	for _, format := range []string{"text", "html", "md", "sarif"} {
		var buf bytes.Buffer
		if err := Render(&buf, format, r); err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		out := buf.String()
		if !strings.Contains(out, "RSA-2048: not approved in CNSA 2.0") {
			t.Errorf("%s: policy prose was masked:\n%s", format, out)
		}
		if strings.Contains(out, "hunter2xyz") {
			t.Errorf("%s: CWE-798 secret leaked", format)
		}
	}
}
