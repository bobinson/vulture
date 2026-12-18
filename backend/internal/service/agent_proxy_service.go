package service

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/vulture/backend/internal/agui"
	"github.com/vulture/backend/internal/config"
	"github.com/vulture/backend/internal/model"
	"github.com/vulture/backend/pkg/agentlimit"
	"github.com/vulture/backend/pkg/agentregistry"
	"github.com/vulture/backend/pkg/pluginregistry"
)

type AgentProxyService interface {
	RunAgent(ctx context.Context, agentURL string, agentType string, runID string, sourcePath string, config json.RawMessage, eventCh chan<- *model.AgUIEvent) error
	RunAgentWithContext(ctx context.Context, agentURL string, agentType string, runID string, sourcePath string, config json.RawMessage, priorFindings []model.PriorFinding, lineageChecks *model.LineageChecksRequest, eventCh chan<- *model.AgUIEvent) error
}

// BrokerMinter mints the per-run LLM-broker token injected into an agent
// dispatch (feature 0064 §6/§25.2). Satisfied by broker/serve.Broker; nil (or
// a disabled broker returning "") leaves Mode A behavior unchanged.
type BrokerMinter interface {
	MintForAgent(runID, taskType string) (string, error)
	// ContextWindow resolves the run model's context window (tokens) via the
	// broker (§31) and names how it was obtained (0074 §5.1(a): env | probe |
	// table | family | default); (0, "") when disabled/unknown (nothing injected).
	ContextWindow() (int, string)
}

type agentProxyService struct {
	client *http.Client
	minter BrokerMinter
	// tokens supplies the X-Vulture-Agent-Token each dispatch presents: the
	// shared token to an in-tree agent, the derived token to any other type.
	tokens pluginregistry.RunTokens
	// auditTimeout bounds a whole per-agent audit (env
	// VULTURE_AGENT_PROXY_TIMEOUT_SEC, default 600s). A slow local model
	// (LM Studio/Ollama) scanning a large tree may need longer than the historical
	// 10-minute cap; raise this to let it finish.
	//
	// MARGIN RULE: must be >= VULTURE_AGENT_MAX_AUDIT_SECONDS +
	// VULTURE_LLM_CALL_TIMEOUT_SEC, NOT merely >= MAX_AUDIT. The agent checks its
	// own deadline only BETWEEN llm calls, so it can overshoot by one full call;
	// if this ceiling fires in that window the agent never sends its result
	// snapshot and its findings are rescued from the delta path stripped of
	// provenance, validation and snippets. See timeoutMarginWarning.
	auditTimeout time.Duration
	// respHeaderTimeout is how long to wait for the agent's response headers
	// (env VULTURE_AGENT_RESPONSE_HEADER_TIMEOUT_SEC, default 300s).
	respHeaderTimeout time.Duration
}

// Default per-agent timeouts (seconds), preserved from the historical hardcoded
// values so behavior is unchanged when the env vars are unset.
const (
	defaultAgentProxyTimeoutSec      = 600 // 10 minutes
	defaultAgentRespHeaderTimeoutSec = 300
	// Mirrors the agent-side default, which feature 0093 made DERIVED rather
	// than fixed: shared/llm/env.resolve_call_timeout sizes the per-call budget
	// to VULTURE_LLM_MAX_OUTPUT_TOKENS (16384) at a conservative 40 tok/s plus
	// overhead, because the old pair of defaults (120s for a 16384-token
	// answer) was impossible on every provider. This constant must track it:
	// the margin check below uses it to decide whether the SHIPPED
	// configuration is safe, so a stale value here declares an unsafe margin
	// safe. Pinned from the Python side by
	// agents/shared/tests/unit/test_0093_transport_diagnostics.py.
	defaultLLMCallTimeoutSec = config.DefaultLLMCallTimeoutSec
	// Mirrors the agent-side default whole-audit ceiling, i.e.
	// audit_runner's _safe_int_env("VULTURE_AGENT_MAX_AUDIT_SECONDS", 900),
	// shared with `vulture check` (agentlimit.DefaultSeconds).
	// An UNSET var therefore does not mean "no agent deadline": the agent
	// still stops itself at 900s, so the margin check has to use 900 or it
	// declares the shipped default configuration safe when it is not.
	defaultAgentMaxAuditSec = agentlimit.DefaultSeconds
)

// timeoutMarginWarning reports a configuration in which the backend can close
// an agent's connection BEFORE that agent notices its own deadline, or returns
// "" when the margin is safe.
//
// The documented invariant used to be PROXY >= AGENT_MAX, and it is not enough.
// An agent checks its whole-audit deadline BETWEEN LLM batches, so after the
// deadline passes it can still be inside one call for up to a full
// VULTURE_LLM_CALL_TIMEOUT_SEC before it next looks. During that window the
// backend's ceiling can fire, and then:
//
//   - the agent sees the socket close and cancels with reason=stream_closed;
//   - it never emits its `result` StateSnapshot;
//   - stream_handler rescues its findings from the DELTA path, which carries
//     no provenance, no validation blob, no code_snippet and no score.
//
// Measured on audit 3c168626 with proxy=7500 agent=7200 call=600: the old
// invariant held, the run was cut at exactly 2h5m, four agents were truncated
// at batches 23-26 of 26-27, and 309 findings were persisted stripped.
//
// Correct invariant: PROXY >= AGENT_MAX + LLM_CALL_TIMEOUT.
func timeoutMarginWarning(proxy, agentMax, llmCall time.Duration) string {
	if agentMax <= 0 {
		// No agent-side deadline: nothing can overshoot, so the margin is
		// vacuous. The proxy ceiling is then the only bound, by design.
		return ""
	}
	required := agentMax + llmCall
	if proxy >= required {
		return ""
	}
	return fmt.Sprintf(
		"[agent-proxy] UNSAFE TIMEOUT MARGIN: VULTURE_AGENT_PROXY_TIMEOUT_SEC=%d is below "+
			"VULTURE_AGENT_MAX_AUDIT_SECONDS(%d) + VULTURE_LLM_CALL_TIMEOUT_SEC(%d) = %d. "+
			"An agent checks its own deadline only BETWEEN llm calls, so it can overshoot by "+
			"one call; the backend then closes the connection first and the agent never sends "+
			"its result snapshot. Its findings are rescued from the delta path WITHOUT "+
			"provenance, validation or snippets. Raise VULTURE_AGENT_PROXY_TIMEOUT_SEC to at "+
			"least %d.",
		int(proxy.Seconds()), int(agentMax.Seconds()), int(llmCall.Seconds()),
		int(required.Seconds()), int(required.Seconds()),
	)
}

// derivedProxyTimeout is the per-agent ceiling used when
// VULTURE_AGENT_PROXY_TIMEOUT_SEC is unset: the agent's own ceiling plus one
// LLM call (the margin timeoutMarginWarning demands), never below the old
// fixed default. A fixed 600 s closed every agent before its own 900 s
// deadline, which the margin warning reported on every default start.
func derivedProxyTimeout(agentMax, llmCall time.Duration) time.Duration {
	return max(defaultAgentProxyTimeoutSec*time.Second, agentMax+llmCall)
}

// NewAgentProxyService builds the proxy. minter may be nil (broker off) — then
// no broker_token is injected and agents use their env provider keys (Mode A).
// The two per-agent timeouts are env-configurable (see the struct fields).
//
// The run tokens are built once, here, from VULTURE_AGENT_TOKEN and no plugin
// registry, so the agent registry's names decide what is in-tree; that is exact
// for a backend without plugins. The server, which holds the registry, uses
// NewAgentProxyServiceWithTokens.
func NewAgentProxyService(minter BrokerMinter) AgentProxyService {
	agentMax := envAgentMaxAuditSec()
	llmCall := envDurationSec("VULTURE_LLM_CALL_TIMEOUT_SEC", defaultLLMCallTimeoutSec)
	auditTimeout := envDurationSec("VULTURE_AGENT_PROXY_TIMEOUT_SEC",
		int(derivedProxyTimeout(agentMax, llmCall).Seconds()))
	respHeaderTimeout := envDurationSec("VULTURE_AGENT_RESPONSE_HEADER_TIMEOUT_SEC", defaultAgentRespHeaderTimeoutSec)
	// Surface the RESOLVED timeouts so an operator can confirm an override
	// actually took effect (env must be visible to THIS process — in vulture.sh
	// dev it must live in .env, not just the shell).
	log.Printf("[agent-proxy] audit_timeout=%s response_header_timeout=%s (override via VULTURE_AGENT_PROXY_TIMEOUT_SEC / _RESPONSE_HEADER_TIMEOUT_SEC)", auditTimeout, respHeaderTimeout)
	// Warn, never refuse: an operator with a deliberately tight ceiling should
	// not be blocked from starting, but must be told what it costs.
	if w := timeoutMarginWarning(auditTimeout, agentMax, llmCall); w != "" {
		log.Print(w)
	}
	return &agentProxyService{
		minter:            minter,
		tokens:            pluginregistry.NewRunTokens(os.Getenv(pluginregistry.AgentTokenEnv), nil),
		auditTimeout:      auditTimeout,
		respHeaderTimeout: respHeaderTimeout,
		client: &http.Client{
			Transport: &http.Transport{
				DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
				ResponseHeaderTimeout: respHeaderTimeout,
				MaxIdleConns:          20,
				MaxIdleConnsPerHost:   10,
				IdleConnTimeout:       120 * time.Second,
			},
		},
	}
}

// NewAgentProxyServiceWithTokens is NewAgentProxyService presenting t, the run
// tokens the server built once from its configuration and plugin registry and
// shares with the plugin supervisor.
func NewAgentProxyServiceWithTokens(minter BrokerMinter, t pluginregistry.RunTokens) AgentProxyService {
	s := NewAgentProxyService(minter).(*agentProxyService)
	s.tokens = t
	return s
}

// envFirstToken reads an env var and keeps only its leading whitespace/comment
// -delimited token, so a quoted .env value like `"1800 # 30 min"` still parses
// instead of silently falling back to a default and masking an override.
func envFirstToken(key string) string {
	v := strings.TrimSpace(os.Getenv(key))
	if i := strings.IndexAny(v, " \t#"); i >= 0 {
		v = v[:i]
	}
	return v
}

// envDurationSec reads an integer-seconds env var, returning fallbackSec seconds
// when it is unset, non-numeric, or <= 0.
func envDurationSec(key string, fallbackSec int) time.Duration {
	if v := envFirstToken(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return time.Duration(n) * time.Second
		}
	}
	return time.Duration(fallbackSec) * time.Second
}

// envAgentMaxAuditSec resolves the AGENT's own whole-audit ceiling exactly the
// way the agent resolves it, so the margin check compares the values that will
// really be in force.
//
// It cannot use envDurationSec, because that function collapses "unset" and
// "explicitly 0" onto the same fallback and the two mean opposite things here:
//
//	unset          -> the agent uses its own 900s default (a REAL deadline)
//	explicit <= 0  -> the agent skips `if _max_audit_s > 0` (NO deadline)
//
// Reading the presence of the variable is what keeps AC14.3 (an operator who
// disabled the deadline on purpose is not warned) while still flagging the
// shipped default triple 600/900/120, whose required proxy ceiling is 1020.
// An unparseable value mirrors the agent's _safe_int_env and falls back to 900.
//
// The backend cannot see the agents' own environment, so an operator who sets
// the ceiling ONLY on the agent side may now get a warning computed from 900
// rather than from their value. That is the deliberate direction to err in: the
// warning names all three variables, and a spurious warning costs one log line
// whereas the previous silence cost stripped findings hours into a run.
func envAgentMaxAuditSec() time.Duration {
	v := envFirstToken("VULTURE_AGENT_MAX_AUDIT_SECONDS")
	if v == "" {
		return defaultAgentMaxAuditSec * time.Second
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return defaultAgentMaxAuditSec * time.Second
	}
	if n <= 0 {
		return 0 // deadline explicitly disabled: nothing can overshoot
	}
	return time.Duration(n) * time.Second
}

func (s *agentProxyService) RunAgent(ctx context.Context, agentURL string, agentType string, runID string, sourcePath string, config json.RawMessage, eventCh chan<- *model.AgUIEvent) error {
	return s.RunAgentWithContext(ctx, agentURL, agentType, runID, sourcePath, config, nil, nil, eventCh)
}

func (s *agentProxyService) RunAgentWithContext(ctx context.Context, agentURL string, agentType string, runID string, sourcePath string, config json.RawMessage, priorFindings []model.PriorFinding, lineageChecks *model.LineageChecksRequest, eventCh chan<- *model.AgUIEvent) error {
	// Wrap caller context with the configured max audit duration (env
	// VULTURE_AGENT_PROXY_TIMEOUT_SEC, default 600s).
	ctx, cancel := context.WithTimeout(ctx, s.auditTimeout)
	defer cancel()

	payload := buildRunPayload(agentType, runID, sourcePath, config, priorFindings, lineageChecks)
	s.injectBroker(payload, runID, agentType)
	req, err := s.newRunRequest(ctx, agentURL, agentType, payload)
	if err != nil {
		return err
	}

	// 0065 §L5: quote the manifest/config-derived agent URL against log injection.
	log.Printf("[agent-proxy] calling agent=%s url=%s/run", agentType, strconv.Quote(agentURL))
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("agent request: %w", err)
	}
	defer resp.Body.Close()

	log.Printf("[agent-proxy] agent=%s status=%d", agentType, resp.StatusCode)
	if resp.StatusCode != 200 {
		return fmt.Errorf("agent returned status %d", resp.StatusCode)
	}

	return s.readSSEStream(ctx, agentType, resp, eventCh)
}

// buildRunPayload builds the /run request body, before any broker fields.
func buildRunPayload(agentType, runID, sourcePath string, config json.RawMessage, priorFindings []model.PriorFinding, lineageChecks *model.LineageChecksRequest) map[string]interface{} {
	payload := map[string]interface{}{
		"run_id":      runID,
		"source_path": sourcePath,
		"config":      json.RawMessage(stripAcceptsMapping(config)),
	}
	// Feature 0096 §2.1 (H1): the OWASP mapping capability is OUT OF BAND —
	// a top-level field only this proxy writes, only for the OWASP agent. It
	// is never read from, or forwarded in, the user-controllable config.
	if agentType == owaspType {
		payload[acceptsMappingKey] = owaspMappingVersion
	}
	if len(priorFindings) > 0 {
		payload["prior_findings"] = priorFindings
	}
	// Feature 0091 §6.1: ask the agent to verify the lineage rows the backend
	// believes are still in this tree. Omitted entirely when there is nothing
	// to ask, so an agent that does not know the key never sees it — the block
	// is versioned (`schema`) for the same reason the result is.
	if lineageChecks != nil && len(lineageChecks.Rows) > 0 {
		payload["lineage_checks_requested"] = lineageChecks
	}
	return payload
}

// newRunRequest encodes the payload into a POST to the agent's /run, with the
// agent's run token when it has one.
func (s *agentProxyService) newRunRequest(ctx context.Context, agentURL, agentType string, payload map[string]interface{}) (*http.Request, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, "POST", agentURL+"/run", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token := s.tokens.For(agentType); token != "" {
		req.Header.Set(pluginregistry.AgentTokenHeader, token)
	}
	return req, nil
}

// injectBroker implements feature 0064 §25.2: when the broker is enabled, mint
// a per-run token scoped to this agent's task_type and inject it (+ task_type
// for the X-Vulture-Task-Type header the agent sends). A disabled broker
// returns "", so nothing changes in Mode A.
func (s *agentProxyService) injectBroker(payload map[string]interface{}, runID, agentType string) {
	if s.minter == nil {
		return
	}
	tok, err := s.minter.MintForAgent(runID, agentType)
	if err != nil {
		log.Printf("[agent-proxy] broker mint failed for run=%s agent=%s: %v", runID, agentType, err)
		return
	}
	if tok == "" {
		return
	}
	payload["broker_token"] = tok
	payload["task_type"] = agentType
	injectContextWindow(payload, s.minter)
}

// injectContextWindow injects the broker-resolved model context window (§31)
// so the agent sizes its LLM phase from the registry, not a timid local
// default, and beside it the window's source (0074 §5.1(a)) so the agent can
// publish HOW the broker obtained it. No window, no source.
func injectContextWindow(payload map[string]interface{}, m BrokerMinter) {
	cw, src := m.ContextWindow()
	if cw <= 0 {
		return
	}
	payload["context_window"] = cw
	if src != "" {
		payload["context_window_source"] = src
	}
}

func (s *agentProxyService) readSSEStream(ctx context.Context, agentType string, resp *http.Response, eventCh chan<- *model.AgUIEvent) error {
	scanner := bufio.NewScanner(resp.Body)
	// Increase buffer to handle large result events with many findings.
	// 16MB allows ~1000+ findings in a single result payload.
	// Validated: 215 findings × ~2KB each ≈ 430KB, well within 16MB limit.
	scanner.Buffer(make([]byte, 0, 4096), agentregistry.MaxAgentFrameBytes)
	var currentEvent string

	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "event: ") {
			currentEvent = strings.TrimPrefix(line, "event: ")
			continue
		}
		if strings.HasPrefix(line, "data: ") {
			data := json.RawMessage(strings.TrimPrefix(line, "data: "))
			events, err := agui.Translate(agentType, currentEvent, data)
			if err != nil {
				log.Printf("[sse-read] translate error agent=%s event=%s: %v", agentType, currentEvent, err)
				continue
			}
			for _, evt := range events {
				select {
				case eventCh <- evt:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			currentEvent = ""
		}
	}
	if err := scanner.Err(); err != nil {
		log.Printf("[sse-read] scanner error agent=%s: %v", agentType, err)
		return err
	}
	log.Printf("[sse-read] stream ended agent=%s", agentType)
	return nil
}

// acceptsMappingKey names the OWASP mapping capability (feature 0096 §2.1).
const acceptsMappingKey = "accepts_mapping"

// stripAcceptsMapping removes a top-level accepts_mapping from an agent's
// config (feature 0096 §2.1, H1). The capability is carried out of band, and a
// pre-0096 backend forwards arbitrary user config keys, so an agent must never
// be able to find it in config — this backend strips it for EVERY agent,
// whatever the user put there (flat, or in the agent's own block, which
// extractAgentConfig has already merged to the top level).
//
// A config without the key, or one that is not a JSON object (a pre-0081
// per-agent block), is returned byte for byte: the rewrite happens only when
// there is something to remove.
func stripAcceptsMapping(cfg json.RawMessage) json.RawMessage {
	// No byte-level pre-check: a JSON-escaped key ("accepts\u005fmapping")
	// decodes to accepts_mapping on the agent side and must be caught too.
	var m map[string]json.RawMessage
	if err := json.Unmarshal(cfg, &m); err != nil {
		return cfg
	}
	if _, ok := m[acceptsMappingKey]; !ok {
		return cfg
	}
	delete(m, acceptsMappingKey)
	out, err := json.Marshal(m)
	if err != nil {
		return cfg
	}
	return out
}
