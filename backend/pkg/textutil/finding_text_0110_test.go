package textutil

import "testing"

func TestRedactFindingTextByCategory_0110(t *testing.T) {
	const policy = "RSA-2048: not approved in CNSA 2.0 or CNSA 1.0."
	if got := RedactFindingText("CWE-326", policy); got != policy {
		t.Errorf("non-secret category masked prose: %q", got)
	}
	if got := RedactFindingText(" cwe-798 ", `password = "hunter2xyz"`); got == `password = "hunter2xyz"` {
		t.Errorf("secret-bearing category left the value: %q", got)
	}
	if got := RedactFindingText("CWE-326", "RSA-2048: not approved"); got != RedactProseSecrets("RSA-2048: not approved") {
		t.Errorf("non-secret category must equal the prose pass: %q", got)
	}
}
