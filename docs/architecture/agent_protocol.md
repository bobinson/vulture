# Vulture - Agent Protocol

## Overview

Vulture uses a two-layer protocol for agent communication:

1. **Go Backend ↔ Python Agents**: HTTP + SSE (custom lightweight protocol)
2. **Go Backend ↔ Frontend**: SSE with ag-ui-compatible event naming (no external ag-ui dependency)

The Go backend acts as a translator between these two layers.

## Layer 1: Go Backend ↔ Python Agent Protocol

### Request (Go → Python)

```
POST http://agent-{type}:{port}/run
Content-Type: application/json
X-Vulture-Agent-Token: <token>

{
  "run_id": "uuid",
  "source_path": "/tmp/sources/abc123",
  "config": {
    // agent-specific configuration
  },
  "prior_findings": [...],
  "lineage_checks_requested": { "schema": 1, "rows": [...] },
  "accepts_mapping": 1
}
```

`lineage_checks_requested` is optional and omitted entirely when the backend has
nothing to ask; see [Lineage evidence checks](#lineage-evidence-checks-feature-0091-versioned)
below.

`accepts_mapping` is written by the backend's agent proxy, for the OWASP agent
only; see [Mapping result (v1)](#mapping-result-v1-feature-0096) below. It is
never part of `config`: the proxy strips an `accepts_mapping` key from every
agent's `config` (escaped spellings included), and the shared transport passes
the top-level field only to a run handler that declares an `accepts_mapping`
parameter.

### Authentication

Every `/run` the backend sends carries the header `X-Vulture-Agent-Token`.

- **In-tree agents** compare it with their own `VULTURE_AGENT_TOKEN`
  (`shared/transport/sse_app.py`, constant time over bytes). When that variable
  is set, a missing, wrong or non-ASCII header gets `403 {"detail": "invalid or
  missing agent token"}`; an agent started by hand without it accepts every
  request. The native launcher sets one on every start (generated unless the
  operator set one) and both the backend and the agents inherit it. In
  centralized mode the backend refuses to start without a token.
- **Which value is sent** depends on the agent type. An in-tree agent (the
  plugin registry's own entry for it) gets the shared `VULTURE_AGENT_TOKEN`.
  Every other type, that is every plugin, gets a token derived for that plugin
  alone and never the shared one. The derivation, how the supervisor delivers it
  and the plugin-side rules (Host, Content-Type) are in the plugin contract,
  [Authentication and request hygiene](../spec/plugin-v1/contract.md#authentication-and-request-hygiene).
- The token authenticates the backend to an agent. Agents do not authenticate to
  the backend with it; an agent presents it only on its own agent-to-agent
  `/run` calls (`agent_token_headers()`).

### Response (Python → Go via SSE)

The Python agent responds with `Content-Type: text/event-stream` and emits events:

```
event: agent_start
data: {"agent_name": "ChaosEngineeringAuditor", "run_id": "uuid"}

event: tool_call
data: {"tool": "list_files", "args": {"path": "/tmp/sources/abc123"}}

event: tool_result
data: {"tool": "list_files", "result": ["main.go", "handler.go", ...]}

event: thinking
data: {"content": "Analyzing retry patterns in main.go..."}

event: finding
data: {"severity": "high", "category": "retry-pattern", "title": "Missing retry logic", ...}

event: progress
data: {"files_analyzed": 12, "total_files": 42, "findings_count": 3}

event: result
data: {"findings": [...], "summary": "...", "score": 72}

event: agent_end
data: {"run_id": "uuid", "status": "completed"}
```

`agent_end.status` is `completed`, `skipped` or `failed`. Every agent an audit
requests must report, or the audit fails with `requested agents did not run`.
An agent reports by sending a `result` snapshot, a score or a finding of its
own, or an `agent_end` with status `completed`. The last is how prove reports:
its verdicts arrive as `proof_result` / `proof_summary`, never a snapshot. A
`skipped` or `failed` status, or a stream that ends with no `agent_end`, does
not count.

A finding about the repository as a whole (SSDF's "no SECURITY.md", SOC2's
"no monitoring") carries `file_path: "."` and line 0: `"."` is the token the
backend's path canonicaliser already uses for the scan root, so the row keeps
its identity when the checkout moves. Before it leaves the agent, any finding
that cites the absolute scan root is rewritten to `"."` as well.

The file tools the model calls (`read_file`, `list_files`, `search_pattern`,
and the L5 judge's tools) see what the audit walk sees: a path outside the
source root, one the walk never reaches (a version-control store, a folder the
default ignore file lists, a symlink, a `.gitignore`d or `.vultureignore`d path, a component not spelled as
its directory lists it), a SKIP_FILES name, a file named like a skipped
directory or a dotenv file (`.env`, `.env.*`, `.envrc`) is refused with an
"excluded … do not treat this as evidence of absence" error, whether or not
the file exists.

### LLM-tier fields (feature 0074, all optional)

Feature 0074 adds the fields below. Every one is additive and optional. A
sender omits a field it has no value for, and a receiver treats a missing
field as "not sent". It never invents a zero or a default, so either side can
be older than the other (version skew) without anything breaking.

| Field | Direction / where | Shape | Absent means |
|---|---|---|---|
| `context_window`, `context_window_source` | Go → agent, top level of the `/run` body (never `config`); broker mode only | int tokens; one of `env`, `probe`, `table`, `family`, `default` | No broker window (Mode A, broker off, unknown model) or an older backend. The agent resolves its own window. `context_window_source` is sent only beside a positive `context_window`, and it only labels the window on `llm_window`. It never changes how the run is sized. |
| `llm_window` | agent → Go, on `agent_start`; Go passes it through as `llmWindow` on `StepStarted` | object `{resolved, effective, provenance, source, model}`: the window the agent resolved, the one it actually budgets with (`effective <= resolved`), where `resolved` came from (`env`, `broker`, `table`, `family`, `default`), the broker's `context_window_source` (`null` when none), and the model key | The run has no LLM phase, or the agent is older. This is the only `agent_start` key Go forwards. A non-object value is dropped and the step itself is kept. Go re-marshals the object through its five documented fields (unknown keys dropped, strings capped), so `source` with no broker label can reach a client as `null`, as an absent key, or, from an earlier 0074 backend that re-marshalled it as a plain string, as `""`. A reader treats all three alike as "no broker label" and never as a vocabulary word; it likewise treats a missing, zero or negative `resolved`/`effective` as "not known", never as a real window. |
| `llm_emitted`, `llm_collapsed_agent` | agent → Go, top level of the `result` snapshot | ints: the LLM-family rows the agent's LLM tier produced, and how many of those the agent's own dedup dropped before sending | An older agent. Go then logs that agent's `dedup_buckets` line as `emitted=unavailable … lost=unavailable` rather than deriving a number. A current agent always sends both, `0` on a skills-only run. Go keeps them as pointers so an explicit `0` stays distinct from absent. |
| `merged_llm` | agent → Go, on a finding (`finding` event and `result` findings) | list of `{provenance, description}` | No LLM row collapsed into this one. The agent writes it when its own skill/LLM dedup drops an LLM-family row against a deterministic row, and omits it when the list is empty. Go folds every entry into the two `validation` keys below and never persists `merged_llm` itself. An older Go ignores the field, so the record is simply missing. The agent redacts each description and deduplicates as Go's merge does: a description is recorded only when it is non-empty after trimming, is not the survivor's own and is not already recorded under any tier. At most 8 descriptions of at most 2048 bytes each are recorded (a cut is marked as in `merged_descriptions`). A tier with no recorded description is sent once with `description: ""`, which counts toward `provenance_origins` only. |
| `merged_llm_masked` | agent → Go, top level of the `result` snapshot | `true`: every `merged_llm` description went through the agent's secret-shape masking (the same `mask_secret_values` every finding's own description gets) | An older agent. Go then masks the distinctive token shapes (JWTs, URL userinfo, private-key bodies, provider tokens; `textutil.MaskTokenShapes`) in that snapshot's `merged_llm` descriptions before it is forwarded to live clients or parsed for persistence. Go masks every persisted merge description that way too, as defence in depth. |
| `merged_llm_dropped` | agent → Go, beside `merged_llm` | int: the distinct descriptions the agent refused at its cap of 8 | The agent's cap never fired: the agent writes it only when it is positive, and Go reads it as `omitempty`. Go adds it to `validation.merged_descriptions_dropped` and never persists the field itself. An older Go ignores it, so the overflow count is simply missing from the blob. |
| `validation.provenance_origins` | Go → storage / API, inside a finding's `validation` blob | list of distinct provenance strings, the survivor's own included | The row was never merged, or the audit predates 0074. Written by the cross-agent merge and by folding `merged_llm`. A top-level key, never a `checks[]` entry, so it can never reach the voter. |
| `validation.merged_descriptions`, `validation.merged_descriptions_dropped` | same blob | list of `{agent_type, provenance, description, truncated?}`, at most 8 entries of at most 2048 bytes each (a cut is marked by `truncated: true` plus a trailing `…`); int count of the distinct descriptions beyond the cap | Nothing was displaced. Both are omitted when empty or zero. The survivor's own description is never repeated. Stored on every merged row, but `GET /api/audits/{id}` serves them **only with `?detail=full`**: a default response leaves both keys out of every finding's `validation` blob (a debugging record no client renders, large on merge-heavy audits). So on that endpoint "absent" also means "not asked for". |
| `origins_recorded` | Go → client, top level of `GET /api/audits/{id}` | bool: whether this audit's findings record `provenance_origins` at all | An older backend. Clients fall back to "some row carries a `provenance_origins` list". This lets an empty `provenance=both` result read as "not recorded" on a pre-0074 audit rather than "never corroborated". |
| `claimed_line_range` | agent → storage / API, in the `extras` of a finding's `anchor` check (`validation.checks[]`, id `anchor`), beside `claimed_line` and the quote verdict | one of `in_file` (the model's claimed `line_start` lies inside the cited file), `past_eof` (beyond its last line), `no_line` (no usable line: missing, zero, negative or non-numeric) | The finding has no `anchor` check (skill rows, `VULTURE_LLM_QUOTE_VERIFY=off`), the claim had a line but the cited file was unreadable ("past end of file" is a fact about a file that was read, so no value is invented), or the agent predates it. It describes the CLAIM, computed before the line actuator runs, so a re-anchored row still records where the model pointed. A label beside the verdict, never a verdict: the `anchor` check's `result` keeps the unchanged nine-status 0076 vocabulary and its weight; this key carries weight 0 and no voter reads it. An older reader ignores an unknown extras key. |
| anchor reason `beyond_max_delta` | agent → storage / API, inside the `anchor` check's `reason` (`evidence quote: ambiguous (beyond_max_delta)`) | reason token | The status is unchanged (`ambiguous`); only the reason is new. It marks a LONE exact candidate that `VULTURE_LLM_QUOTE_MAX_DELTA` refused to move to: the line is not moved and `delta` is not recorded. Two or more candidates refused by the radius / tie-break keep the reason `not_unique`, which an older agent also wrote for the lone-candidate case. A reader keys on the status, never on the reason text. |
| `citation_class_claimed` | agent → storage / API, in the `extras` of the L5 `llm_judge` check, beside `citation_class` | same vocabulary as `citation_class` (`missing`, `other_file`, `self_line`, `other_line`), recomputed by the same rule against the model's `claimed_line` (read from the `anchor` check's extras) instead of the current `line_start` | No `anchor` check recorded a claimed line (skill rows, quote verification off, a verdict cached before 0074), or the agent is older. Keeps 0072's `citation_class` series comparable once re-anchoring moves `line_start`: `citation_class` stays on the current line. Observation-only, weight 0, like `citation_class`. |

**Merge detail (`?detail=full`).** `GET /api/audits/{id}?detail=full` adds
`validation.merged_descriptions` and `validation.merged_descriptions_dropped`
back to each finding that has them. Any other `detail` value, or none, serves
the default response without them; `provenance_origins` and `origins_recorded`
are served either way. `GET /api/audits/cache` follows the same rule. The
stream replay of a finished audit is the audit's event stream, not a read of
the record, and carries the merge record as the live stream did; its
descriptions are masked like every finding text. The parameter combines with `provenance=`, never
changes which rows are returned, and is ignored by an older backend (which
serves the keys by default, or never wrote them).

**Provenance filter vocabulary.** `GET /api/audits/{id}?provenance=<value>`, the
MCP `vulture_get_findings` `provenance` argument and the results-page filter all
take the same values:

* Any other value is matched exactly and case-sensitively against a finding's
  `provenance`, e.g. `llm`, `llm_l5_verified` or `opengrep`. An unknown value,
  or `LLM_FAMILY`, selects nothing.
* `llm_family` selects the LLM family: rows whose provenance, trimmed and
  lower-cased, starts with `llm` (a prefix rule, not a substring one: `llmfoo`
  is in the family, `skill_llm` and `semgrep-llm` are not).
* `both` selects rows whose `validation.provenance_origins` names at least one
  LLM-family origin and at least one deterministic origin. A grouping
  provenance (`catalog_rollup`) belongs to neither family. Malformed origins
  contribute nothing.

The filter only selects rows. It never rewrites a finding or an audit-level
field, and no tier field is a validation input (see
`agents/shared/shared/validate/SKILLS.md`). An older backend ignores the query
parameter and returns every row, so the MCP tool and the UI also apply the same
predicate on the client side.

**Broker error code `provider_context_overflow`.** When the upstream provider
rejects a request for size (any HTTP 413, or a 4xx whose body names a
context / token / payload overflow), the broker answers HTTP 413 with the
usual error envelope `{"error": {"message", "type", "code", "x_retriable"}}`,
`code: "provider_context_overflow"`, a static message (never the provider
body) and `x_retriable: false`: an identical retry would fail identically. The
agent's error classifier checks the size codes before the broker-permanent
pattern, so it classifies this code as context overflow and the generate path
halves the batch and retries, the same as a raw provider overflow. Version
skew: an older broker reports the same fault as `provider_bad_request` (502,
permanent), and an older agent reads `x_retriable: false` as permanent and
does not retry; neither side misreads the other.

**Once-per-run agent log lines.** Beside the existing `llm_window …` INFO line,
feature 0074 adds two agent log lines, each written once per run. They are logs, not wire fields: Go never
parses them, no event or finding carries them, and an older agent simply does
not write them.

```
llm_sweep run_id=… batches=… files_sent=… source_budget_chars=… max_batch_chars=… body_truncations=… effective_window=…
l5_cache run_id=… hits=… misses=… stores=…
```

`llm_sweep` summarises the LLM generate sweep: the batches sent, the files
sent in them, the inlined-source character budget (before the body-byte clamp),
the largest batch actually sent (a single file larger than the budget goes out
alone, so it can exceed the budget), `body_truncations` — the request bodies
actually cut during the sweep, each counted once per cut: cut to the
`VULTURE_LLM_MAX_BODY_BYTES` byte cap before sending, or halved after the
provider rejected a request as too large (one `llm_body_truncated` warning
per cut, labelled `batch` or `build_source_context` for a pre-send cut and
`size_retry` for a halving) — and the window the run budgeted with (the
`effective` value of `llm_window`). `l5_cache` counts the L5 judge's verdict
cache for the run: hits, misses and stores.

### Lineage evidence checks (feature 0091, versioned)

Absence from an LLM result is not evidence that the code was repaired: the
prior-findings block asks the model to skip known issues, so it complies and the
finding is missing from a scan that never disagreed with it. The evidence quote
that could settle the question never leaves the agent process, so the backend
cannot re-verify anything — it **asks**, and the agent **answers**.

The **request** gains one optional key. Rows are LLM-tier lineage rows only;
deterministic rows keep the unchanged present/absent rule and are never sent.

```json
"lineage_checks_requested": {
  "schema": 1,
  "rows": [
    { "lineage_id": "…", "fingerprint_v2": "…", "rel_path": ".vscode/tasks.json",
      "line_start": 7, "line_end": 7, "quote_hash": "sha256:…",
      "status": "open" | "fixed", "file_hash": "sha256:…" }
  ]
}
```

The **`result` event** gains three keys, emitted on **every** scan whether or not
anything was asked:

```json
"result_schema": 2,
"pruned_dirs": ["node_modules", "src/__pycache__"],
"lineage_checks": [
  { "lineage_id": "…",
    "outcome": "confirmed" | "reanchored" | "ambiguous" | "gone" | "unconfirmable",
    "reason": "…", "line_start": 7, "line_end": 7, "file_hash": "sha256:…" }
]
```

* `result_schema` is the handshake. Absent (or `< 2`) means an agent that predates
  0091: the backend must then treat the scan's scope as unknown and perform no
  LLM-tier and no pruned-dir closures for it. That is why the key is
  unconditional — emitting it only when asked a question would silently disable
  closure for every ordinary scan.
* `pruned_dirs` are **root-relative** prefixes the walker did not descend into.
  Without them "this scan proved nothing is there" is indistinguishable from
  "this scan never looked", and the second would close every row beneath.
* `unreadable_dirs` (feature 0110) are the **root-relative** folders the walker
  could not list (`.` for the root itself): permission denied. Each is also in
  `pruned_dirs`, so no row beneath one closes. When any exist the agent sends one
  `WARNING:` thinking line naming them (never `ERROR:`: the rest of the tree was
  scanned) and adds the same text to `degraded_reason`, which the backend stores on
  the audit. Always sent by a current agent, `[]` when there are none.
* `lineage_checks` answers every requested row, in request order. A requested row
  that comes back with no check is read as `unconfirmable`, so a dropped row can
  never close a finding.
* `gone` is the only outcome that closes anything. Every failure that is a fact
  about the **checker** rather than the **code** — a lost quote, an unreadable or
  oversize file, a crashing verifier — resolves to `unconfirmable` instead.
* The evidence quote itself never appears on the wire in any configuration; the
  lineage row carries only `quote_hash`.

**How the request reaches the runner.** `lineage_checks_requested` is a field on
`shared.models.audit_request.AuditRequest` — it has to be declared there, because
pydantic drops an undeclared key silently and the payload would vanish at the door
with both ends of the wire still looking correct. The transport then binds it into
the run's context (`shared.lineage_context.set_lineage_checks_requested`), the same
way the cancel token and the broker token are bound, and `run_combined_audit` reads
it from there. **An agent does not forward it**: `run_audit(run_id, source_path,
config, prior_findings)` keeps its four-argument shape, and a new agent gets the
evidence pass for free.

**The key names are pinned across the two languages** by one shared fixture,
`agents/shared/tests/contract/0091_lineage_wire.json`, asserted against by
`backend/internal/agui/wire_contract_0091_test.go` and
`agents/shared/tests/e2e/test_0091_wire_seam.py`. Every field above is optional on
both sides, so a rename does not error anywhere — it reads as "absent", which is a
legal and quiet wrong answer. Rename a key in one language and that language's
suite fails against the fixture; edit the fixture to match and the other language's
suite fails instead.

### Mapping result (v1, feature 0096)

A **mapping agent** (registry `Kind: "mapper"`) categorises other agents' findings
instead of detecting its own. The OWASP agent is one: it receives the
CWE-categorised findings of the scan phase as `prior_findings` and answers with
its edition's CWE→category table. The backend applies that table to the run's
final, deduplicated finding set, so every CWE-categorised finding carries its
OWASP labels (`compliance_labels`) and nothing is persisted twice.

**Negotiation.** The backend's agent proxy adds `"accepts_mapping": 1` as a
**top-level** field of the OWASP agent's `/run` body — not inside `config`, which
carries only the backend-owned `cwe_stage_status` and the user's `edition` /
`categories`:

```json
{"run_id": "…", "source_path": "…", "accepts_mapping": 1,
 "config": {"cwe_stage_status": "completed", "edition": "2025", "categories": ["A07"]},
 "prior_findings": ["…"]}
```

It is out of band because a pre-0096 backend forwards arbitrary user `config`
keys to agents: a capability read from `config` would let a user switch the
agent into mapping mode against a backend that reads its zero-finding answer as
"every OWASP issue was fixed" and closes OWASP lineage. So the agent reads the
top-level field only and ignores `config.accepts_mapping`, and this backend
strips that key from every agent's `config` anyway.

The agent answers with a mapping **only** when the field is the JSON integer `1`;
absent, `0`, `true`, `1.0`, `"1"` or any other version gets the legacy answer
(one OWASP copy row per mapped CWE finding). The mode is negotiated, never
guessed from the shape of the result:

| Backend | Agent | Outcome |
|---|---|---|
| sends `accepts_mapping: 1` | speaks v1 | mapping mode |
| sends `accepts_mapping: 1` | predates v1 | legacy copies (the field is ignored) |
| does not send it | speaks v1 | legacy copies, unchanged |

**The `result` event in mapping mode** carries no findings and no `finding`
events precede it:

```json
{
  "findings": [],
  "findings_count": 0,
  "score": 78.1,
  "summary": "Mapped 2 finding(s) into 2/2 OWASP Top 10:2025 categories.",
  "owasp_coverage": {"edition": "2025", "cwe_stage_status": "completed", "categories": ["..."]},
  "mapping": {
    "version": 1,
    "framework": "owasp",
    "edition": "2025",
    "selected": ["A05", "A07"],
    "table": {
      "CWE-798": [{"id": "A07", "name": "Authentication Failures"}],
      "CWE-89":  [{"id": "A05", "name": "Injection"}]
    }
  }
}
```

* The **presence of the `mapping` member**, whatever its value (`null` and an
  invalid object included), is the mode marker. The backend decodes it with Go
  `encoding/json`, so the member name (and the names of the members inside it)
  is matched case-insensitively: `"Mapping"` is the same marker. A mapping-mode result persists
  none of the rows it carries; an invalid mapping labels nothing and never falls
  back to persisting copies. The mode is sticky for the run: a later legacy
  snapshot from the same agent is ignored.
* A mapper agent never reaches lineage, in any mode: its result creates,
  re-sights and closes no lineage row, so an empty `findings` can never be read
  as "fixed". (Legacy copies are persisted as findings but get no lineage.)
* `table` is the **full** edition table — every CWE the edition maps (2025: 249,
  2021: 196) — independent of `selected`, so the backend keeps per-edition labels
  on lineage across category subsets. Entries are `{id, name}` only.
* `selected` echoes the effective `categories` filter (`[]` = all); labels on
  findings are narrowed to it, lineage labels are not. The agent keeps only the
  edition's own ids (deduplicated, in the order given) and, when nothing usable
  is left, sends `["A00"]` — a reserved id no edition defines — meaning "select
  nothing" rather than "all".
* The backend accepts a mapping only from the agent it dispatched as `owasp`, and
  validates it all-or-nothing: `version == 1`, `framework == "owasp"`, a
  four-digit `edition`, at most 2,000 `CWE-<n>` keys, `A<nn>` category ids,
  names of at most 120 runes (Unicode code points), valid UTF-8 and without a
  NUL byte, at most 100 `selected` ids.
* CWE ids are canonicalised without leading zeros (`CWE-089` is `CWE-89`) for
  table keys (colliding keys fold), lookups, `label.cwe`, coverage and lineage.
* Labels are applied after cross-agent dedup. A survivor that absorbed rows of
  other CWE ids is labelled from its own category and theirs, each label's `cwe`
  naming the id it came from.
* `owasp_coverage` is read only from the `owasp` agent's snapshot and exists in
  two copies. The one on the streamed event is **provisional**: the agent's own,
  counted over the priors before dedup, every category counted, no `selected`
  key. The one persisted on the audit is **authoritative**: `mapped_count`,
  names and `cwe_stage_status` stay the agent's; `found_cwes` / `found_count` /
  `status` and `unmapped_cwes` / `unmapped_count` are recounted from the labelled
  final set; each category outside a `selected` subset gets empty found values
  plus `"selected": false` (not checked, rather than clean). A rejected mapping,
  or a manifest for another edition than the mapping, has its found and unmapped
  values cleared and no `selected` key; an unreadable manifest is dropped.
  The copy `GET /api/audits/{id}` and the replay **serve** is derived from the
  stored one each time the audit is read: findings whose own lineage row is
  `false_positive` are left out of the found values and of `unmapped_*`, and
  each category gains `false_positive_count`. The stored copy is not changed;
  an older audit's manifest, or one served when lineage or the findings
  cannot be read, is served as stored.
* `summary` reads `Mapped N finding(s) into k/T OWASP Top 10:<edition>
  categories.`: `N` is the number of priors counted by `score`; `T` is the
  number of selected categories in the edition — every category of the edition
  when none is selected (`[]`), and 0 when the filter selects none (`["A00"]`);
  `k` is how many of those `T` categories have at least one found CWE.
* `score` is computed agent-side over the distinct priors that map to at least
  one selected category, before dedup (see
  `agents/owasp/owasp_agent/skills/SKILLS.md`).
* No source text travels in the mapping.

The OWASP agent's actual output for one request is captured in
`agents/owasp/tests/fixtures/owasp_0096_mapping_stream.json`. The agent's suite
fails when its output drifts from the file, and
`backend/test/e2e/owasp_mapping_flow_test.go` replays it through the backend
stream path, so the two sides are tested against the same bytes.

### CBOM result (feature 0110)

The `cbom` agent's `result` carries two keys no other agent's does:

```json
{
  "findings": ["..."], "score": 40,
  "pqc_readiness": {"status": "complete", "scope": "full", "in_scope_total": 5,
                    "ready": 2, "not_ready": 3, "document": "included", "...": "..."},
  "cbom_document": {"bomFormat": "CycloneDX", "specVersion": "1.6", "...": "..."}
}
```

* Both keys are read only from the result whose **backend-assigned** agent type
  is `cbom`. The same keys in any other agent's result are ignored and pass
  through untouched.
* `cbom_document` is split off once, by the translator: the `StateSnapshot`
  every later reader sees (the drain, the frame encoder, the broadcast history,
  the browser) has no `cbom_document`, and the document rides on the event's
  in-process `Document` field, which is never encoded. The drain takes it for
  storage and clears it before the event is sent anywhere, so a CycloneDX
  document never reaches an SSE frame, a replay, or the broadcast history's
  byte count. `"cbom_document": null` (dropped for size, or never built) means
  no document.
* `pqc_readiness` stays in the snapshot for the live view and is stored on the
  audit (`audits.pqc_readiness`), as sent, whatever its status (D8). It is
  served by `GET /api/audits/{id}` and re-sent in the replay's synthesized
  `cbom` snapshot. The document is stored in `audit_documents`, one row per
  `(audit_id, agent_type, kind)`; a re-run overwrites it.
* Order at the end of a run: store the document, set `pqc_readiness`, then the
  terminal update. If the document cannot be stored, the audit still completes
  with all its findings: the cause is logged, `pqc_readiness.document` becomes
  `not_stored`, and `degraded_reason` gains `cbom document not stored`.
* `GET /api/audits/{id}/cbom` serves the stored bytes as they are, as
  `application/vnd.cyclonedx+json`; `?format=csv` renders them with
  `backend/pkg/cbomcsv` as a `text/csv; charset=utf-8` download named
  `vulture-cbom-<id>.csv`; any other `format` is a 400. With no document it
  answers 404 `{"error":"no cbom document","reason":R}`, `R` one of
  `not_requested` (cbom was not in the audit's types), `dropped_for_size`,
  `not_stored`, or `not_built` (anything else: a failed or partial run, or a
  result that never arrived). It has the authorization of `GET /api/audits/{id}`
  and works on a read-only viewer.

**`pqc_readiness` keys.** Every key is present in every result, whatever the
run's outcome:

| Key | Value |
|---|---|
| `status` | `complete`, `partial` or `failed` |
| `scope` | `full` (server audits, a default `vulture check`) or `changed-files` |
| `policy` | `{id, sha256}` of the policy file (`sha256` of `pqc_policy.json`); `null` when the policy file failed to load |
| `in_scope_total`, `ready`, `not_ready` | In-scope units (key establishment, signature, certificate, protocol); `in_scope_total = ready + not_ready` |
| `counts` | `{<class>: n}` over every unit, in scope or not |
| `by_function` | `{<function>: {<class>: n}}` over every unit |
| `quantum` | `{shor_vulnerable, pq, symmetric}` |
| `shor_vulnerable_key_establishment` | In-scope key-establishment and protocol units that are `shor_vulnerable` |
| `libraries` | Number of distinct libraries |
| `incomplete_sources` | `[{path, reason, detail?}]`, the first 50 |
| `incomplete_sources_total` | The full count |
| `document` | `included`, `dropped_for_size`, `not_built`; the backend sets `not_stored` when it cannot save the document |

When the policy file fails to load, `policy` is `null`, `counts` and
`by_function` are `{}`, and every other tally is 0. The score is not in this
block: it is the result's `score` (stored as `scores.cbom`). It is 0 unless
`status` is `complete`, and 100 with `in_scope_total: 0`; the UI shows that
last case as "n/a", so a reader must check `in_scope_total` before reading a
100 as "ready". A `failed` or `partial` result also sets `scan_truncated: true`
and a `degraded_reason`, so lineage never closes a `cbom` row on absence from
a run that did not finish.

**How the agent adds these keys: three runner options.** The CBOM agent never
sends its own `result` event. `run_combined_audit` takes three keyword-only
options, all `None` by default; every other agent passes `None`, which changes
nothing. Contracts in `agents/shared/shared/runner_options.py`:

| Option | Called | Contract |
|---|---|---|
| `skill_output_sink(skill, output)` | Once per submitted skill, on the runner's thread, when the skill's future resolves or the skill phase stops | `output` is a frozen `SkillOutput(status, value, error_class)`, `status` one of `ok`, `error`, `timeout`, `cancelled`; `value` is the skill's whole return value, only when `ok` |
| `score_override(findings) -> int` | Once, in place of `compute_score`, with the final finding list | Its value is the result's `score` |
| `result_extra() -> dict` | Once, after `score_override`, just before the `result` event | Its keys join the runner's extras block. A key the runner owns (`findings`, `score`, `result_schema`, `pruned_dirs`, `lineage_checks`, ...) is refused, except `degraded_reason`, which is joined to the runner's with `; ` |

A raising option never costs the audit its result: the runner logs it and
sends the default score and none of the option's keys. For `cbom` the result
then has the runner's default score and no `pqc_readiness`, so the backend
stores none and the UI shows no readiness card.

**Frame budget.** The backend reads each agent event as one line of at most
`agentregistry.MaxAgentFrameBytes` (16 MiB, `backend/pkg/agentregistry`); a
longer line loses the whole result. The agent keeps its own keys (the findings,
`pqc_readiness` and `cbom_document`) under `MAX_RESULT_FRAME_BYTES` (8 MiB,
`shared.transport.event_emitter`), half the ceiling, so the runner's own extras
fit in the other half. Over budget it trims, in order: occurrences beyond the
first 20 per asset, then non-crypto transitive libraries, then the whole
document (`pqc_readiness.document = "dropped_for_size"`, `cbom_document:
null`). Each step is a `thinking` note and a `compositions` entry; findings are
never dropped.

### AST-tier fields (feature 0102, all optional)

Feature 0102 adds the fields below for the shared AST layer
([ast_layer.md](ast_layer.md)), which owns the CWE agent's
`cwe.input_validation.path_traversal` (CWE-22), `cwe.injection.ssrf` (CWE-918)
and `cwe.injection.command` (CWE-78) on every file it parses cleanly. As with
the 0074 fields, every one is additive and optional. A sender omits a field it
has no value for, and a receiver treats a missing field as "not sent". It never
invents a zero or a default, so either side can be older than the other.
Feature 0104 adds, inside `validation.flow`, the `heuristic` value
`param_hint` and the `sinks` key, both optional; Go stores and serves them
with the blob, with no backend change.

Feature 0105 adds AST rows of `cwe.injection.sql` (CWE-89), a check id the
layer feeds at command-keyed calls but does not own: the regex body still runs
on every line (and emits it wherever it matches), and an AST row stands only at
a call no regex CWE-89 row covers. Such a row carries `validation.ast` and
`validation.flow` (family `command`), `sinks` on a group row and, when one
applies, a `heuristic` of `param_hint` or the new value `statement_param`. Like
an AST CWE-78 row, it also carries `evidence_quote` (the sink line) and none of
the regex row's `verification_hints` or `requires_context`, so rows of one
check id differ in those optional fields by tier. No field changes shape, and
Go stores and serves the `validation` keys with the blob, so the wire needs no
backend change. The backend change 0105 carries is the lineage guard's, which
now holds CWE-89 rows too (below); beside an older agent, which sends no AST
CWE-89 row, it holds only regex ones.

| Field | Direction / where | Shape | Absent means |
|---|---|---|---|
| `validation.ast` | agent → Go → storage / API, a top-level key of a finding's `validation` blob | object `{engine, grammar, model_schema}`: `"ast"`; the grammar stamp of the file's model, `<module>.<entry point>@<version>` (`tree_sitter_typescript.language_typescript@0.23.2`); the file-model schema, an int (`2`) | The row is not an AST-tier row: a regex-tier row (a check id the layer does not own, or a file it fell back on; from feature 0105 a parsed file can hold `cwe.injection.sql` rows of both tiers, and only the AST tier's carry the key), another agent's row, or an older agent. This key is how a reader tells the two tiers apart. A top-level key, never a `checks[]` entry, so no voter reads it. The agent's validate stage keeps it when it rebuilds the blob, and Go stores and serves the blob whole, so it persists with no backend change. |
| `validation.flow` | same blob, beside `validation.ast` | object `{family, origins, via, guards, hops, truncated, heuristic?, sinks?}`: `family` is `path`, `request` or `command` (an AST `cwe.injection.sql` row's is `command`, feature 0105); `origins` the flow's origins rendered and sorted (`external:request`, `external:param_hint`, `unknown:param`); `via` the sanitiser roles the value passed, sorted; `guards` the roles of the guards examined, sorted; `hops` at most 8 `{line, kind, name}` from the source side, `kind` one of `param`, `member`, `assign`, `call`, `return`, `loop`, `catch`, `sink`; `truncated` true when hops were cut; `heuristic` a named heuristic's token, or `param_hint`; `sinks` (feature 0104) an array of 2 to 64 ints, sorted, the first the row's own `line_start` | As for `validation.ast`. `heuristic` is present only on a row a named heuristic reported (`"command_param"`, the CWE-78 command parameter heuristic, see the CWE agent's `SKILLS.md`; from feature 0105 `"statement_param"`, the same heuristic on a `cwe.injection.sql` row, at a call whose argument is SQL statement text) or, from feature 0104, on a row whose only external origin is the parameter-name hint (`"param_hint"`, on a `cwe.injection.sql` row too from feature 0105; a row with the hint and any other external origin carries none); absent, the row is a data-flow report. Go neither reads nor enumerates the tokens, so an older backend stores and serves `statement_param` as it does the others. `sinks` is present only on a group row (feature 0104): one CWE-22 or CWE-78 row, or from feature 0105 an AST `cwe.injection.sql` row (its members are the AST tier's rows of that check id only, but a regex `cwe.injection.sql` row in the same file has the group row's category, title and file, so the validate stage restores the members' rows and rolls them up with it: such a group row reaches Go only from a file with no regex CWE-89 row), standing for a file's hint-only rows of that check id, listing their sink lines, with a description naming their count; absent, the row stands for its own line only. A file with more than 64 such rows keeps them apart, so no `sinks_truncated` key is sent. A reader that ignores `sinks` sees the anchor row alone. A hop `name` is an identifier of at most three `.`-joined segments; a literal subscript key or command flag is shown as `<index>` / `<flag>`, anything else as `<expr>`, so no source literal value reaches the wire. |
| `ast_coverage` | agent → Go, top level of the `result` snapshot | object, keys sorted at every level: `files` `{parsed, fallback, fallback_keys, fallback_paths, fallback_paths_truncated, breaker_tripped}`; `grammars` (language → grammar stamp); `declines` `{count, by_rule, capped_rules}`; `tallies` (`unknown_only_sinks`, `origin_overflow`, `summary_cap`, `args_capped`, `chain_truncated`, `words_capped`, and when non-zero `env_only_sinks`, `role_filtered_sinks`, `branch_depth`; `cache` `{hits, misses, evictions}`; `unmapped_kinds` per language); `workers` `{count, recycled, breaker_tripped}` | An older agent. Go then applies no AST lineage guard (the pre-0102 behaviour). Every agent on a 0102 runner sends it; one that does not use the layer sends zero counts. An older backend ignores it. Go keeps it raw and reads only `files.fallback_keys` and `files.breaker_tripped`, in the lineage pass; it is not stored on the audit row. |

**`ast_coverage.files`.** `parsed` counts the files the layer owned.
`fallback` counts, once per file, why a file was scanned by the regex tier
instead: `unsupported` (no language profile; the regex tier's own coverage,
not a loss), `parse_error` (any ERROR node), `too_large`, `too_deep`,
`ir_too_large`, `bad_model` (a worker reply the parent's validator refused),
`timeout`, `worker_crashed`, `worker_error`, `spawn_failed`, and
`circuit_open` (the audit's breaker tripped after 20 worker timeouts or
crashes; every later file falls back). `fallback_keys` lists every fallback
file except `unsupported` ones, uncapped and lossless: the POSIX-normalised
path relative to the `source_path` the agent walked, `/`-separated, no leading
`./`. `fallback_paths` is the human-facing copy: at most 200 entries, each
rendered root-relative in printable ASCII and cut at 200 characters, with
`fallback_paths_truncated` past the cap. `breaker_tripped` is the one breaker
signal; `workers.breaker_tripped` mirrors it.

**What the lineage guard reads.** A CWE-22/918/78 finding the AST tier
produced, and from feature 0105 a CWE-89 one (it stands only at a call no regex
CWE-89 row covers), is deterministic-tier, so a scan that no longer reports it
would close it as fixed. When its file falls back to the regex tier, which
cannot reproduce such a row, that silence proves nothing, so the lineage pass
holds such rows `unconfirmed`, never `fixed`: every deterministic row in those
four categories when `files.breaker_tripped` is true, else each one whose
root-relative file is in `files.fallback_keys` (never the lossy
`fallback_paths`). A lineage row carries no check id, so a regex-tier row in
those categories on a fallback file is held too, which never false-closes and
settles on the next scan that parses the file (on a file that keeps falling
back, such a row stays `unconfirmed`, even after its code is fixed). For
CWE-89, which the regex body scans on every file, that over-hold reaches each
regex CWE-89 row a scan stopped reporting on a fallback file and, on a tripped
breaker, every deterministic CWE-89 row of the agent the scan stopped
reporting. Both members are always present on a current agent, as `[]` and
`false` when empty. A present `ast_coverage` whose `files` lacks either, or
carries `null`, a wrong type, or an absolute, empty, `.` or `..`-escaping key,
is unreadable and holds every such row; so does a result with `ast_coverage`
but no `result_schema >= 2`, which leaves no scan offset to place keys by. An
absent `ast_coverage` is no guard. The backend carrying this guard must be
deployed before agents that carry the AST layer, and one that holds CWE-89
before agents that carry feature 0105: an older backend closes a file's CWE-89
lineage row as `fixed` when the file falls back, unless the scan still reports
a regex CWE-89 row in that file, and the lineage row reopens as `regression`
once the file parses again. A backend that holds CWE-89 beside an older agent
receives no AST CWE-89 row, so it holds only regex ones, the over-hold above.

**Lineage across AST rule changes (operators).** The guard above covers a file
that changes tier, not a rule that changes between releases. An AST rule
change moves deterministic rows with no change of file, so expect, on the
first scan of an existing target after upgrading (features 0104 and 0105 are
such releases):

* A CWE-22, CWE-78 or CWE-918 row the new rules no longer report closes as
  `fixed` under `VULTURE_LINEAGE_FIX_MODE=evidence` (the default). Reverting
  the release reopens it as `regression` on the next scan.
* The line such a row stood on is no longer an AST span, so a regex claim the
  span used to silence may report there: a released line may then carry a
  CWE-73 row.
* A file's grouped hint-only rows (`validation.flow.sinks`) are one finding
  where there were several, so the validate stage's rollup parent over them
  (`catalog_rollup`) is no longer built: its lineage row closes as `fixed`
  once. The members' own lineage is unchanged, since a lineage key carries no
  line.
* Another agent's row at a member line other than the anchor no longer meets
  an AST row there in the cross-agent merge, so it may persist on its own
  where the AST row used to win; at the anchor line another agent's more
  severe LLM row takes the whole group's place.
* Feature 0105 also moves rows between categories, and its effect is per file:
  a lineage key carries no line, and an AST `cwe.injection.sql` row has the
  regex CWE-89 row's check id, title and category, so a file's CWE-89 rows of
  both tiers share one lineage row. A file's CWE-78 lineage row closes as
  `fixed` when its last CWE-78 row goes: a re-labelled call's, whose CWE-89 row
  (another check id and category, so another lineage row) joins the file's
  CWE-89 lineage row, opening one only where the file had no CWE-89 row of
  either tier and reopening it as `regression` where it was closed `fixed`; or,
  with no successor, a regex look-alike's, or one fed only by a parameter, a
  program's own arguments or the parameter-name hint at an unproven `system`
  call or a newly recognised data store (`tx`, a declared type, a bound call).
  A row the rules now add joins the file's lineage row of its category, opening
  one where the file had none and reopening it as `regression` where it was
  closed `fixed`: a CWE-89 row at a data-store call fed by a real external
  origin; a CWE-78 row at a call whose process evidence outranks a data-store
  or regex receiver; and a row at a receiver bound to a regex on some paths
  only, or whose bindings are undecided, which earlier versions read as a regex
  receiver (CWE-78, or CWE-89 at statement text when its bindings are decided),
  where nothing was reported before. Reverting the release reopens a closed
  CWE-78 lineage row as `regression`, and closes the CWE-89 one as `fixed` only
  when no regex CWE-89 row remains in the file. The validate stage's rollup
  parents (`catalog_rollup`, one wherever two or more rows share a category,
  title and file) follow the row sets: a CWE-78 parent closes as `fixed` when
  fewer than two rows of its category, title and file remain, and a CWE-89
  parent opens where a file's CWE-89 rows of one title reach two (an AST row
  beside a regex one, or two AST rows).

**Decline lines.** The layer suppresses a finding only by its own decline: a
flow whose external origins all passed a covering sanitiser, or that a guard
covering the family protects, or (feature 0104; CWE-22 in JavaScript and
TypeScript) an existence probe whose argument is a parameter the name hint
alone sources. Since feature 0105 a command call's class also drops flows, with
no decline line and no tally: at a data-store call or an unproven `system` call
a flow with no real external origin reaches neither command rule and is never
decided. Each decline is streamed as a `thinking` event after the skill phase,
and every audit then streams exactly one summary line, 0 declines included:

```
ast_decline family=path file=src/files.py line=7 rule=sanitized:path_normalize origins=external:request
ast_decline_summary declines=<count> shown=<lines shown> capped=<comma-joined capped rules, or ->
```

`family` is the family of the rule the flow was decided for, so from feature
0105 a `family=command` line may be a CWE-89 flow's (at a statement-text or
data-store call). `rule` is the decline label, `sanitized:<roles>`,
`guarded:<role>` or `probe:param_hint`; `file` is rendered like
`fallback_paths`. At most 50 lines are kept per label (the lexicographically
smallest, so the set does not depend on thread order); `declines` counts every
decline, kept or not, and a label past the cap is named in `capped`. They are
progress text: Go forwards them as `TextMessageContent` and never parses them,
nothing is persisted, and a decline is never a `false_positive` label or a
`checks[]` entry. An older agent does not write them.

### Health Check

```
GET http://agent-{type}:{port}/health
→ 200 { "status": "healthy", "agent": "chaos_engineering" }
```

### Agent Discovery

```
GET http://agent-{type}:{port}/info
→ 200 {
    "name": "Chaos Engineering Auditor",
    "type": "chaos",
    "description": "Analyzes code for resilience and chaos engineering patterns",
    "config_schema": { ... },  // JSON Schema for agent-specific config
    "skills": ["retry_analysis", "circuit_breaker", "timeout_analysis", ...]
  }
```

## Layer 2: Go Backend ↔ Frontend (SSE Protocol (ag-ui-compatible event naming))

### Connection

The frontend first obtains a short-lived, single-use stream token, then connects:

```
POST /api/audits/{id}/stream-token
Authorization: Bearer <jwt>          (CLI, scripts)
  or
Cookie: vulture_session=<jwt>        (browser session; __Host-vulture_session over HTTPS)
X-Vulture-CSRF: 1
→ 200 { "stream_token": "..." }

GET /api/audits/{id}/stream?stream_token=<token>
Accept: text/event-stream
```

The token POST is authenticated like any API call; with the session cookie it is an unsafe request, so it needs `X-Vulture-CSRF`. The stream GET carries only the stream token, because `EventSource` cannot set headers; a `stream_token` that does not validate is refused even beside a valid cookie or Bearer header.

Stream tokens expire after 60 seconds and can only be used once. This avoids exposing the long-lived JWT in URL query parameters.

### ag-ui Event Types Used

| Event Type | When Emitted | Purpose |
|-----------|-------------|---------|
| `RunStarted` | Audit begins | Initialize frontend state |
| `StepStarted` | Agent dispatch | Show agent started in timeline |
| `TextMessageStart` | Agent begins outputting | Start message bubble |
| `TextMessageContent` | Agent streaming | Stream analysis text |
| `TextMessageEnd` | Agent finishes a message | Close message bubble |
| `ToolCallStart` | Agent invokes a tool | Show tool activity |
| `ToolCallArgs` | Tool arguments | Display tool input |
| `ToolCallEnd` | Tool completes | Show tool finished |
| `StateDelta` | New finding discovered | Incrementally update findings |
| `StateSnapshot` | All agents complete | Final state with all findings |
| `StepFinished` | Agent completes | Update timeline |
| `RunFinished` | All agents done | Final state, enable actions |
| `RunError` | Error occurs | Display error to user |

### Event Format

Each event follows the ag-ui JSON format:

```
event: RunStarted
data: {"type":"RunStarted","runId":"xyz789","threadId":"t-1"}

event: StepStarted
data: {"type":"StepStarted","stepName":"chaos_engineering","stepId":"s-1"}

event: TextMessageContent
data: {"type":"TextMessageContent","messageId":"m-1","delta":"Checking retry patterns..."}

event: StateDelta
data: {"type":"StateDelta","delta":[{"op":"add","path":"/findings/-","value":{"severity":"high",...}}]}

event: RunFinished
data: {"type":"RunFinished","runId":"xyz789"}
```

## Translation Logic (Go Backend)

The `agui/translator.go` component maps between the two layers:

| Python Agent Event | ag-ui Event |
|-------------------|-------------|
| `agent_start` | `StepStarted` |
| `thinking` | `TextMessageStart` + `TextMessageContent` |
| `tool_call` | `ToolCallStart` + `ToolCallArgs` |
| `tool_result` | `ToolCallEnd` |
| `finding` | `StateDelta` (JSON Patch add to findings array) |
| `progress` | `StateDelta` (update progress counters) |
| `result` | `StateSnapshot` |
| `agent_end` | `StepFinished` |

## Error Handling

- If a Python agent fails, the Go backend emits `StepFinished` with error status and continues with remaining agents
- If all agents fail, `RunError` is emitted
- The frontend gracefully handles partial results (some agents succeeded, some failed)
- Agent HTTP timeouts: 5 minutes per agent (configurable)
- SSE reconnection: disabled — stream tokens are single-use, so the frontend closes the EventSource on error rather than auto-reconnecting

## Window reasons

Every finding's `validation.checks[]` may carry a zero-weight `window` check
whose `result` says why the finding has the code window it has: `present` (a
window that contains the cited line), `inherited` (carried from another
agent's finding, not re-read), `rollup_parent` (stands for several sites),
`no_code_location` (the class has no file or line, including a
repository-wide `"."` row), `no_line` (a file but no
usable line), `unreadable` (the path did not resolve or the read failed) and,
since 0074, `out_of_range` (the file was read and the cited line lies past its
end, so no window is shown). A model-written window that does not show the
cited line is replaced by one read from the file, never recorded `present`.

## Masked values (feature 0074, verification item 1b)

`GET /api/audits/{id}/findings/{finding_id}/masked` verifies the masked values
in one finding's `code_snippet` against the file the audit scanned. Nothing raw
is stored: the backend aligns each stored row (`N: text`, every placeholder
`***REDACTED***` / `[redacted]` a wildcard) against the source on request.

| Field | Meaning |
|---|---|
| `source_available` | the scanned file could be opened (inside the audit's source root, through `os.Root`: no `..`, no symlink escape) |
| `matches_scan` | every stored row matches the file outside its placeholders; `false` means the file changed since the scan, or the alignment was ambiguous |
| `values_included` | `value` is present on the spans |
| `file`, `rows_checked` | the root-relative file and the rows compared |
| `spans[]` | `{line, ordinal, column, kind, length?, value?}`: the placeholder's position within its row (`ordinal`, 0-based), a 1-based code-point `column`, a `kind` label (`jwt`, `url_userinfo`, `private_key`, `aws_key_id`, `google_api_key`, `openai_style_key`, `github_token`, `slack_token`, `stripe_key`, `npm_token`, `gitlab_token`, `sendgrid_key`, `huggingface_token`, `bearer`, `basic`, `connection_secret`, `hex_credential`, `secret`), and `length` except for password-like kinds (`secret`, `basic`, `connection_secret`, `url_userinfo`) |
| `reason` | `source_unavailable`, `outside_source_root`, `not_a_regular_file`, `too_large`, `binary`, `no_location`, `changed_since_scan`, `ambiguous`; absent when every row aligned |
| `ui_path` | `/audit/{id}?finding={finding_id}`: the UI opens that finding's detail |

`value` is sent only when every row aligned AND the request is from an
authorised human: outside local mode an `admin`; in local mode a request that
presented a credential (not the implicit local admin) with a loopback `Host`.
API keys and viewers never receive values, so the MCP server, which uses an API
key, cannot. Every response carries `Cache-Control: no-store`, and each request
is logged as `finding_reveal` (identifiers and outcome, never content). A git
clone deleted after its run (`VULTURE_CLEANUP_RUN_DIRS=true`) reports
`source_unavailable`.
