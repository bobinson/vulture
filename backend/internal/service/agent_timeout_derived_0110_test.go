package service

// 0110 live LLM check: with nothing configured, the backend closed every agent
// at 600 s while each agent was allowed 900 s plus one 439 s LLM call. The
// agents were cut off mid-sweep, and the backend printed its own warning about
// exactly that. Rule 6: the default must be the right value, derived from the
// settings that already exist. An unset VULTURE_AGENT_PROXY_TIMEOUT_SEC is now
// at least the agent's ceiling plus one call (never below the old 600 s); an
// explicit value is kept as given, and still warns when it is too low.

import (
	"strings"
	"testing"
	"time"
)

func proxyTimeoutWith(t *testing.T, proxy, agentMax, llmCall string) (time.Duration, string) {
	t.Helper()
	unsetTimeoutEnv(t)
	for key, v := range map[string]string{
		"VULTURE_AGENT_PROXY_TIMEOUT_SEC": proxy,
		"VULTURE_AGENT_MAX_AUDIT_SECONDS": agentMax,
		"VULTURE_LLM_CALL_TIMEOUT_SEC":    llmCall,
	} {
		if v != "" {
			t.Setenv(key, v)
		}
	}
	out := captureConstructorLog(t)
	return NewAgentProxyService(nil).(*agentProxyService).auditTimeout, out
}

func TestUnsetProxyTimeoutCoversTheAgentCeilingPlusOneCall_0110(t *testing.T) {
	got, out := proxyTimeoutWith(t, "", "", "")
	want := time.Duration(defaultAgentMaxAuditSec+defaultLLMCallTimeoutSec) * time.Second
	if got != want {
		t.Fatalf("unset proxy timeout = %s, want %s (agent ceiling + one LLM call)", got, want)
	}
	if strings.Contains(out, "UNSAFE TIMEOUT MARGIN") {
		t.Fatalf("the shipped defaults must be safe and silent, log was:\n%s", out)
	}
}

func TestUnsetProxyTimeoutFollowsTheConfiguredAgentSettings_0110(t *testing.T) {
	got, out := proxyTimeoutWith(t, "", "1800", "600")
	if got != 2400*time.Second {
		t.Fatalf("unset proxy timeout = %s, want 2400s (1800 + 600)", got)
	}
	if strings.Contains(out, "UNSAFE TIMEOUT MARGIN") {
		t.Fatalf("a derived timeout must never warn, log was:\n%s", out)
	}
}

func TestUnsetProxyTimeoutNeverDropsBelowTheOldDefault_0110(t *testing.T) {
	if got, _ := proxyTimeoutWith(t, "", "0", ""); got != 600*time.Second {
		t.Fatalf("agent deadline disabled: proxy timeout = %s, want 600s", got)
	}
	if got, _ := proxyTimeoutWith(t, "", "60", "60"); got != 600*time.Second {
		t.Fatalf("short agent ceiling: proxy timeout = %s, want the 600s floor", got)
	}
}

func TestAnExplicitProxyTimeoutIsKeptAndStillWarns_0110(t *testing.T) {
	got, out := proxyTimeoutWith(t, "600", "", "")
	if got != 600*time.Second {
		t.Fatalf("explicit proxy timeout = %s, want 600s as given", got)
	}
	if !strings.Contains(out, "Raise VULTURE_AGENT_PROXY_TIMEOUT_SEC to at least 1339") {
		t.Fatalf("an explicit too-low value must still warn, log was:\n%s", out)
	}
}
