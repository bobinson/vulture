# Vulture CLI Usage Guide

The Vulture CLI provides a terminal-native workflow for running compliance audits without opening the web UI. It connects to the same backend and agents as the frontend.

## Installation

Build the CLI binary from the `cli/` directory:

```bash
cd cli && go build -o vulture .
```

Optionally move it onto your PATH:

```bash
sudo mv cli/vulture /usr/local/bin/vulture
```

## Quick Start

```bash
# Start all services locally (backend, agents, frontend)
vulture localstart

# Scan a local project
vulture scan /path/to/my-project

# Scan a Git repository
vulture scan https://github.com/org/repo.git

# Stop all services
vulture localstop
```

## Commands

### `vulture login`

Authenticate with the Vulture server and store a JWT token.

```bash
vulture login
```

You will be prompted for your email and password interactively. The token is saved to `~/.vulture/token` (mode 0600).

When running against `localhost`, the CLI auto-logs in via the
passwordless `/api/auth/local-session` endpoint (only available when
the backend is started with `VULTURE_LOCAL_MODE=true`). No password
is needed — and no longer hardcoded. If you ever want to log in via
the password form for the seeded admin user, export
`VULTURE_LOCAL_DEV_PASSWORD` before starting the backend and use the
same value at the login prompt; otherwise the backend regenerates a
fresh random password on every start and prints it to its log:
`Seeded local dev user: admin@vulture.local / <hex>`.

### `vulture scan <path-or-url>`

Submit source code for compliance scanning and stream results in real time.

```bash
# Scan a local directory (all audit types)
vulture scan /path/to/project

# Scan specific audit types only
vulture scan /path/to/project --types owasp,soc2

# Scan a Git repository
vulture scan https://github.com/org/repo.git --types chaos

# Force a fresh scan, ignoring cached results
vulture scan /path/to/project --no-cache
```

**Shorthand** -- passing a path directly is equivalent to `vulture scan`:

```bash
vulture /path/to/project
```

**Flags:**

| Flag | Description | Default |
|------|-------------|---------|
| `--types <list>` | Comma-separated audit types: `chaos`, `owasp`, `soc2`, `cwe`, `xss`, `ssdf`. Opt-in types such as `cbom` run only when named here | all scan types (never `cbom`) |
| `--no-cache` | Ignore cached results; re-execute the audit | off |
| `--fresh` | Clean-room scan: also ignore prior-findings memory. Implies `--no-cache` | off |
| `--no-llm` | Skip the LLM generate phase; skills still run. Implies `--no-cache` | off |
| `--llm-tier3` | Include non-flagged, non-entry files in the LLM sweep (full-tree, costlier) | off |
| `--validate-llm` | Enable the L5 LLM judge for this audit | off |
| `--validate-llm-top-n <n>` | Cap findings sent to the judge | server default |
| `--validate-llm-batch-size <n>` | Findings per judge request | server default |

**CI flags** (accepted by `scan`, `discover` and `prove`):

| Flag | Description | Default |
|------|-------------|---------|
| `--server <url>` | Backend base URL; overrides `VULTURE_API_URL` | `http://localhost:28080` |
| `--api-key <key>` | Authenticate with an API key instead of a stored token | - |
| `--wait` | Block until the audit completes | off (returns after dispatch) |
| `--output <format>` | Output format on stdout: `text`, `json`, `sarif`, `html`, `md`; `scan` also `cyclonedx` and `csv` (need `cbom` in `--types`). See [Output formats](#output-formats-scan-and-prove) | `text` |
| `--exit-on <sev>` | Exit non-zero if a finding at or above `<sev>` exists | never |
| `--webhook <url>` | POST the result to `<url>` on completion | - |
| `--ref <ref>` | Git ref (branch, tag or SHA) to check out | default branch |
| `--git-credentials <spec>` | Credentials for a private repository | - |

#### Output formats (`scan` and `prove`)

`--output <format>` picks what the CLI prints to stdout when the audit ends:

| Format | What you get |
|--------|--------------|
| `text` | The colour summary (the default) |
| `json` | The audit result as JSON |
| `sarif` | SARIF 2.1.0, for GitHub code scanning and other SARIF tools |
| `html` | One self-contained HTML page (no script, no external fetch) |
| `md` | Markdown, for a job summary or a pull-request comment |
| `cyclonedx` | `scan` only: the audit's CycloneDX CBOM document, downloaded from `GET /api/audits/{id}/cbom` |
| `csv` | `scan` only: the same document as CSV |

`cyclonedx` and `csv` need `cbom` in `--types`. Without it the CLI stops with
exit 2 before it logs in or sends anything. `prove` does not take them.

An unknown value is not an error: the CLI prints a warning on stderr and
writes the text summary, with the usual exit code. This keeps older CI jobs
passing while the log tells you:

```
  Warning: unknown --output "xml", writing the text summary (want text, json, sarif, html, md, cyclonedx or csv)
```

`--output` writes to stdout only; redirect it to save a file. Use `--wait`
with a redirect: without it the CLI streams live progress to stdout first,
and the file would hold both.

```bash
vulture scan . --types cwe,cbom --wait --output sarif > vulture.sarif
vulture scan . --types cbom --wait --output cyclonedx > cbom.cdx.json
```

Flags are validated per subcommand. `scan` rejects an unknown flag rather
than ignoring it, and names the subcommand that owns it:

```
$ vulture scan . --staging-url https://staging.example.com
Error: unknown flag for `scan`: --staging-url
  --staging-url and --max-iterations belong to `vulture prove`.
  Plugins are enabled server-side via VULTURE_PLUGINS, not a CLI flag.
```

**What happens:**

1. The CLI submits the source (local path or git URL) to the backend.
2. If a cached audit exists for the same source and types, it shows those results immediately (unless `--no-cache` is set).
3. Otherwise it starts a new audit and opens an SSE stream.
4. Agent progress, findings, and scores are printed in real time with color-coded severity.
5. A summary with scores, severity breakdown, and a link to the web UI is printed at the end.

### `vulture status`

Show the 10 most recent audits in a table.

```bash
vulture status
```

```
AUDIT ID          STATUS     TYPES              FINDINGS  DATE
3fbacb0864ae...   completed  chaos,owasp,soc2   12        2026-02-18 14:30
a1b2c3d4e5f6...   running    owasp              --        2026-02-18 14:25
```

### `vulture results <audit-id>`

Display detailed results for a specific audit, including every finding.

```bash
vulture results 3fbacb0864aefc9587bf72ca4fb9b8a1
```

Output includes:

- Audit status and types
- Scores per agent (e.g. `owasp=72%  chaos=85%`)
- Severity breakdown (critical, high, medium, low, info)
- Each finding with severity, title, file location, category, and recommendation
- Link to the web UI for the full interactive view

### `vulture localstart`

Start all Vulture services locally (backend, Python agents, frontend). This is the recommended way to run Vulture for local development.

```bash
vulture localstart
```

Aliases: `local-start`, `local_start`

The command:

1. Locates the project root (by finding `docker-compose.yml` and `backend/`).
2. Auto-detects Ollama if running, pulls required models, and configures env vars.
3. Starts the backend (which launches agents and frontend as subprocesses).

If the backend binary is not found, you will be prompted to build it:

```bash
cd backend && go build -o vulture ./cmd/vulture/
```

### `vulture localstop`

Stop all locally running Vulture services.

```bash
vulture localstop
```

Aliases: `local-stop`, `local_stop`

Sends SIGTERM to processes on ports 28080 (backend), 28001-28008 (all agents), and 23001 (frontend), with a SIGKILL fallback after 500ms.

### `vulture discover <path-or-url> --target-url <url>`

Run endpoint discovery against a live target. Maps API endpoints, infrastructure configuration, and service dependencies by combining static analysis of the codebase with live probing of the target URL.

```bash
vulture discover /path/to/project --target-url https://staging.example.com
vulture discover --target-url https://staging.example.com
vulture discover /path/to/project --target-url https://staging.example.com --rate-limit 1
```

**Flags:**

| Flag | Description | Default |
|------|-------------|---------|
| `--target-url` | URL of the target environment to discover | Required |
| `--rate-limit` | Delay in seconds between HTTP requests | 0 (no limit) |
| `--no-cache` | Skip cached results | Off |

### `vulture prove <path-or-url>`

Run formal verification against a staging environment. Attempts to prove or disprove audit findings with evidence.

```bash
vulture prove /path/to/project --staging-url https://staging.example.com
vulture prove /path/to/project --staging-url https://staging.example.com --max-iterations 5
```

**Flags:**

| Flag | Description | Default |
|------|-------------|---------|
| `--staging-url` | URL of the staging environment to test against | Required |
| `--target-url` | Alias for `--staging-url` | - |
| `--max-iterations` | Maximum prove iterations per finding | 3 |
| `--allow-local` | Allow proving against localhost targets | Off |
| `--rate-limit` | Max requests per second to the staging URL | Unlimited |
| `--no-cache` | Skip cached results | Off |

### `vulture check`

Check the current repository **offline**: no server, no API key, no network.
It runs an engine on your machine with the bundled Python runtime and reads
the working tree. Today the one engine is `cbom` (see
[cbom_agent.md](cbom_agent.md)).

```bash
# Whole repository (the default)
vulture check --types cbom

# Only the staged files (a pre-commit hook)
vulture check --types cbom --changed

# Only the files changed since the merge base with main (CI)
vulture check --types cbom --base origin/main

# Exactly these files
vulture check --types cbom src/crypto.go deploy/nginx.conf

# Several outputs at once: text on stdout, the rest to files
vulture check --types cbom --output text \
  --output sarif=cbom.sarif --output cyclonedx=cbom.cdx.json --output csv=cbom.csv
```

**What it checks.** With no file names and no `--changed` / `--base`, it
checks **the whole repository**: every file under the root that a server
audit would read, with the same `.vultureignore`, `.gitignore` and default
ignore rules. The change-set modes are opt-in, and you can use only one of
them at a time:

- `--changed`: the staged files.
- `--base REF`: the files changed between the merge base of `HEAD` and `REF`,
  and `HEAD`. In CI this needs enough history (`fetch-depth: 0` with
  `actions/checkout`).
- File names: exactly those files.

Deleted files are always dropped. A file the walk would not reach (ignored,
or outside the root) is listed as not scanned, with the reason. In a change
set the readiness is "of the N changed files", not a repository score, and
the CycloneDX file says `vulture:scope=changed-files`.

**Flags:**

| Flag | Description | Default |
|------|-------------|---------|
| `--types <list>` | Engines to run. Required; available: `cwe`, `cbom` (`vulture check` with no `--types` lists them). An unknown type is refused (exit 2) before any engine starts | - |
| `--exit-on <sev>` | Exit 1 if a finding is at or above `<sev>` (`info`, `low`, `medium`, `high`, `critical`) for every engine. `none` turns every gate off | each engine's own gate: `cwe` blocks at `high`; `cbom` never blocks |
| `--output FORMAT[=PATH]` | `text`, `json`, `sarif`, `html`, `md`, `cyclonedx`, `csv`. Without `=PATH`, stdout. Repeatable; at most one may go to stdout | `text` on stdout |
| `--color auto\|always\|never` | Accepted and checked; the engine never sees it | `auto` |
| `--changed` | Check only the staged files | whole repository |
| `--base <ref>` | Check only the files changed since the merge base with `<ref>` | whole repository |
| `--root <dir>` | Repository root | the git top level, else the current directory |
| `--baseline FILE` | Findings that `FILE` already knows do not block; only new ones do (see **Baseline** below) | - |
| `--write-baseline FILE` | Write the findings of this run to `FILE` as a baseline. Whole-repository runs only; not with `--baseline` | - |

`check` refuses `--server`, `--api-key` and `--publish` (exit 2): it makes
no network call. `cyclonedx` and `csv` need `cbom` in `--types`. An unknown
`--output` format is an error here (exit 2), unlike `scan`. An existing
output path that is a symlink, a folder or another non-regular file is
refused before the engine runs. Each file is written to a temporary file and
then renamed into place.

**Baseline.** A baseline lets a project with old findings turn the gate on
today: `--write-baseline .vulture-baseline.json` records the findings of one
whole-repository run, and `--baseline .vulture-baseline.json` then lets only
new findings block. The file holds, for each finding fingerprint (the
`vultureFingerprint/v2` of the SARIF output), the line numbers of its
findings: no path and no code. A finding is matched to the nearest line
of its fingerprint, so an edit that moves the code keeps it matched, and a
fingerprint matches at most as many findings as it has lines. Two limits:
fixing one finding and adding another of the same check in the same file
still looks unchanged; and when a change moves an old finding farther from
its line than the new one, the old one is the one reported new (the count,
and so the gate, is still right). In the JSON each finding gets
`baseline: true` (known) or `false` (new), and the report gets
`baseline: {path, matched, new, stale}`; `stale` counts the known lines no
finding matched (fixed findings: write the file again to drop them), and is
`null` unless the run is a whole-repository run. A missing or invalid
baseline file is an error (exit 2), never "no baseline".

`--write-baseline` writes nothing, and exits 2, when an engine failed or is
partial (a file too large, minified, cut by `VULTURE_MAX_FILES` or in a
folder it cannot read; long lines skipped; an AST fallback): a baseline must
record one complete run. The error names each cause and its fix. The file is
written to a temporary file and then renamed into place; an existing target
that is a symlink or a folder is refused. This is the one file `check`
writes besides its `--output` files.

**Time limit.** A run stops after `VULTURE_AGENT_MAX_AUDIT_SECONDS` seconds
(default 900, the same limit a server audit has). Then `check` prints
`vulture check: engine failed: timed out after <N>s (...)`, writes no output
and exits 2. A whole-repository run on a very large repository may need a
higher value; `0` means no limit.

**Output formats:**

| Format | What you get |
|--------|--------------|
| `text` | A short report: verdict, readiness, findings with their fix |
| `json` | The `vulture-check/1` report: `verdict`, `selection`, `scanned`, `not_scanned`, `engines` (each with `status`, `errors`, `inventory`, `summary` and `exit_on`, the gate that applied to it), `findings`, `blocking_rows` (the positions in `findings` of the rows that block), `baseline` with `--baseline`, and `suppressors_changed` when a change-set run holds an ignore file or the `--baseline` file |
| `sarif` | SARIF 2.1.0. One rule per `check_id`; `critical`/`high` are `error`, `medium` is `warning`, `low`/`info` are `note`. No code snippet is uploaded |
| `html` | One self-contained page |
| `md` | Markdown for `$GITHUB_STEP_SUMMARY` or a PR comment |
| `cyclonedx` | The CycloneDX 1.6 CBOM document |
| `csv` | The CBOM as CSV, one row per use |

In a `--changed` or `--base` run, or when you name files, the root
`.vultureignore`, every `.gitignore` and the `--baseline` file among the
files checked can hide findings. `check` names them in one note on stderr and in the JSON key
`suppressors_changed`, so a reviewer can look at them. The exit code does
not change. A deleted ignore file is not named.

The exit code is decided from the full finding list before anything is
rendered. A SARIF or Markdown output that would pass GitHub's limits (25,000
SARIF results; 1 MiB step summary) is cut, most severe findings first, with
a note.

**Exit codes:**

| Code | Meaning |
|------|---------|
| 0 | Pass, or no files to check. Always 0 with `--exit-on none`, whatever was found |
| 1 | Blocked: a finding is at or above its engine's gate (`--exit-on`, or the engine's own gate) |
| 2 | Error: a usage error, a git problem (unknown `--base` ref, shallow clone), the engine failed or ran past the time limit, an output or the `--write-baseline` file could not be written, or a whole-repository run with `--exit-on` selected no file at all (a `.vultureignore` or `.gitignore` hides every file). Never a pass |

A file the engine could only partly read (for example lines over 400
characters) is reported as `partly scanned: <path> (n long lines skipped)`
and does not change the exit code.

**Which binary.** In a native install, `vulture check` hands over to
`vulture-ci`, which sits next to `vulture` in `~/.vulture/bin` (see
[native_installation.md](native_installation.md)). `vulture-ci` needs the
Python runtime the installer builds; without it, it exits 2 and says how to
install it. A `cli/` binary built in a checkout uses the checkout's
`agents/.venv` or `agents/.venv-dev` (`make build-agents-dev`).

### `vulture help`

Print usage information.

```bash
vulture help
vulture --help
vulture -h
```

## Environment Variables

Read by the CLI:

| Variable | Description | Default |
|----------|-------------|---------|
| `VULTURE_API_URL` | Backend API base URL | `http://localhost:28080` |
| `VULTURE_FRONTEND_URL` | Frontend URL (used in result links) | `http://localhost:23001` |

Read by the server and agents, set at start time. Prefer the launcher flags in
[Model Selection](#model-selection) — they keep the tiers consistent:

| Variable | Description |
|----------|-------------|
| `VULTURE_LLM_MODEL` | Model for the generate phase |
| `VULTURE_VALIDATE_LLM_MODEL` | Model for the L5 judge; superseded by the launcher unless set via `--validate-model` |
| `VULTURE_USE_LLM` | Enable the LLM generate phase |
| `VULTURE_USE_VALIDATE_LLM` | Enable the L5 judge |
| `OPENAI_BASE_URL` | OpenAI-compatible chat endpoint |
| `VULTURE_EMBEDDING_URL` | Embedding endpoint; falls back to `OPENAI_BASE_URL`, then OpenAI cloud |
| `VULTURE_EMBEDDING_MODEL` | Embedding model |
| `VULTURE_PLUGINS` | Plugin activation: `all`, `none`, or a comma list. Server-side only — there is no CLI flag |

`host.docker.internal` resolves only inside a container. In bare-metal dev mode
use `localhost`; a Docker-only address there fails every call, and a judge whose
calls all fail reports a parse error rather than a connection error.

Example with a remote server:

```bash
export VULTURE_API_URL=https://vulture.example.com
vulture login
vulture scan /path/to/project
```

## Authentication

The CLI stores its JWT token at `~/.vulture/token`. The token is sent as an `Authorization: Bearer` header on every API request.

**Local development**: When the API URL points to `localhost` or `127.0.0.1` and no token exists, the CLI automatically logs in with the default dev account.

**Remote servers**: Run `vulture login` first. You will be prompted for credentials.

## Source Type Detection

The CLI automatically determines whether a source is a Git repository or a local path:

| Input | Detected As |
|-------|-------------|
| `https://github.com/org/repo.git` | Git |
| `http://gitlab.example.com/repo` | Git |
| `/path/to/project` | Local path |
| `./relative/path` | Local path |

Local paths are resolved to absolute paths before submission.

## Audit Types

### Scan Types (used by `vulture scan`)

| Type | Description |
|------|-------------|
| `chaos` | Chaos Engineering resilience patterns (retry, circuit breaker, timeout, fallback, blast radius) |
| `owasp` | OWASP Top 10 security vulnerabilities (injection, auth, crypto, access control, misconfiguration) |
| `soc2` | SOC2 compliance clauses (CC6, CC7, CC8, etc.) |
| `cwe` | CWE (Common Weakness Enumeration) detection across multiple categories |
| `xss` | XSS (Cross-Site Scripting) vulnerability scanning |
| `ssdf` | NIST SSDF v1.1 (Secure Software Development Framework) compliance |

By default all scan types run. Use `--types` to select a subset:

```bash
vulture scan /path/to/project --types owasp
vulture scan /path/to/project --types owasp,soc2,cwe
```

### Opt-in types (run only when named)

These work with this CLI's `--types`. The native install's `vulture scan`
(`~/.vulture/bin/vulture`) takes no `--types` and runs the default set only.

| Type | Description |
|------|-------------|
| `cbom` | Cryptography inventory (CycloneDX CBOM) and post-quantum readiness against NSA CNSA 2.0 / 1.0. See [cbom_agent.md](cbom_agent.md) |

An opt-in type is never part of a default list. Name it in `--types`:

```bash
vulture scan /path/to/project --types cbom
vulture scan /path/to/project --types cwe,cbom
```

The usage lines print these types as `opt-in: cbom`.

### Additional Commands

| Command | Description |
|---------|-------------|
| `vulture discover` | Endpoint discovery — maps API endpoints and infrastructure configuration |
| `vulture prove` | Formal verification — attempts to prove or disprove findings with evidence |
| `vulture check` | Offline check of the current repository, no server (see [`vulture check`](#vulture-check)) |

## Model Selection

Models are chosen when the stack starts, not per scan. These are flags of the
launcher `scripts/vulture.sh`, not of the `vulture` CLI.

```
scripts/vulture.sh dev <provider> [model] [--scan-model M] [--validate-model M]
```

| Flag | Applies to | Default |
|------|------------|---------|
| `<model>` (positional) | every LLM tier | provider default |
| `--scan-model M`, `--generate-model M` | the generate phase | positional model |
| `--validate-model M`, `--judge-model M` | the L5 judge | positional model |

Both `--flag M` and `--flag=M` forms are accepted.

```bash
# one model everywhere
scripts/vulture.sh dev gemini gemini-2.5-flash --pg

# cheap generate, stronger judge
scripts/vulture.sh dev gemini gemini-2.5-flash --validate-model gemini-2.5-pro
```

The positional model applies to **every** tier. Omit the flags unless a tier
needs to differ.

### Precedence

For each tier, the first value that is set wins:

```
--scan-model      >  positional model  >  provider default        (generate)
--validate-model  >  positional model  >  VULTURE_LLM_MODEL        (judge)
```

A `VULTURE_VALIDATE_LLM_MODEL` inherited from the environment or `.env` is
**superseded** by the launcher and the substitution is reported:

```
Note: VULTURE_VALIDATE_LLM_MODEL=qwen/qwen3.8-27b from the environment
      is superseded by gemini-2.5-flash (pass --validate-model to choose one explicitly)
```

This is deliberate. A stale value silently winning is how a run ends up scanning
with one provider while the judge requests a model the broker cannot serve —
every judge batch then fails, and because a failed call returns no text the
symptom is a parse error, not a configuration error. Pass `--validate-model` to
make the choice explicit; the launcher then honours it.

### Broker caveat

With the LLM broker on (the default), the broker fronts a single provider. A
`--validate-model` naming a model that provider cannot serve is accepted, but
warned about, and every judge batch will fail:

```
Warning: --validate-model X differs from the scan model Y while the broker is
         on. The broker fronts one provider — if it cannot serve X, every judge
         batch will fail.
```

Use `--no-broker` to reach two providers independently.

### Provider model-id conventions

The launcher applies the provider's own convention to whichever model you pass,
so all three options accept a bare id:

| Provider | Bare id | Sent as |
|----------|---------|---------|
| `gemini` | `gemini-2.5-flash` | `litellm/gemini/gemini-2.5-flash` |
| `lmstudio` | `qwen/qwen3.8-27b` | `openai/qwen/qwen3.8-27b` |
| `openai`, `anthropic`, `ollama` | as given | as given |

Under the broker the routing prefix is stripped again — the broker's native
adapters take a bare id.

### Embeddings

Embeddings are configured separately from chat, so a run can use a cloud chat
model with local embeddings:

| Flag | Variable |
|------|----------|
| `--embed-url URL` | `VULTURE_EMBEDDING_URL` |
| `--embed-model NAME` | `VULTURE_EMBEDDING_MODEL` |

An empty `VULTURE_EMBEDDING_URL` falls back to `OPENAI_BASE_URL`, then to the
OpenAI cloud endpoint. Leaving it empty while `OPENAI_API_KEY` holds a local
placeholder sends that placeholder to OpenAI and every embedding returns 401.

Changing the embedding model changes the vector width (`text-embedding-3-small`
is 1536, `nomic-embed-text-v1.5` is 768). The column is untyped, so both store,
but vectors of different widths are not comparable — similarity search silently
degrades across the boundary.

## Using Local Models

Vulture supports any OpenAI-compatible local inference server, including Ollama and LM Studio.

### Ollama

When running via `vulture localstart`, Ollama is auto-detected. If found, the launcher pulls `qwen3:1.7b` (LLM) and `nomic-embed-text` (embeddings) and configures all services automatically.

For Docker-based deployments, set the Ollama env vars explicitly:

```bash
VULTURE_LLM_MODEL=qwen3:1.7b \
VULTURE_USE_LLM=true \
OLLAMA_API_BASE=http://host.docker.internal:11434 \
VULTURE_EMBEDDING_URL=http://host.docker.internal:11434/v1 \
VULTURE_EMBEDDING_MODEL=nomic-embed-text \
docker compose up
```

### LM Studio

LM Studio exposes an OpenAI-compatible API on port 1234 by default. Point the agents and backend at it using `OPENAI_BASE_URL` and `VULTURE_EMBEDDING_URL`.

**Local development (without Docker):**

```bash
export OPENAI_API_KEY=lm-studio            # dummy value, LM Studio doesn't validate
export OPENAI_BASE_URL=http://localhost:1234/v1
export VULTURE_LLM_MODEL=<model-name>      # model loaded in LM Studio
export VULTURE_USE_LLM=true
export VULTURE_EMBEDDING_URL=http://localhost:1234/v1
export VULTURE_EMBEDDING_MODEL=<embedding-model>  # embedding model loaded in LM Studio
vulture localstart
```

Replace `<model-name>` and `<embedding-model>` with the identifiers shown in the LM Studio UI.

**Example with GPT-OSS 20B and Nomic embeddings:**

```bash
export OPENAI_API_KEY=lm-studio
export OPENAI_BASE_URL=http://localhost:1234/v1
export VULTURE_LLM_MODEL=openai/gpt-oss-20b
export VULTURE_USE_LLM=true
export VULTURE_EMBEDDING_URL=http://localhost:1234/v1
export VULTURE_EMBEDDING_MODEL=text-embedding-nomic-embed-text-v1.5
vulture localstart
```

**Docker Compose:**

```bash
OPENAI_API_KEY=lm-studio \
OPENAI_BASE_URL=http://host.docker.internal:1234/v1 \
VULTURE_LLM_MODEL=<model-name> \
VULTURE_USE_LLM=true \
VULTURE_EMBEDDING_URL=http://host.docker.internal:1234/v1 \
VULTURE_EMBEDDING_MODEL=<embedding-model> \
docker compose up
```

### Other OpenAI-Compatible Servers

Any server that implements the OpenAI `/v1/chat/completions` and `/v1/embeddings` endpoints (vLLM, LocalAI, text-generation-inference, etc.) can be used the same way as LM Studio. Set `OPENAI_BASE_URL` to the server's `/v1` URL and `VULTURE_EMBEDDING_URL` to the same.

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | Error (connection failure, API error, missing arguments, auth failure), or a finding at or above `--exit-on` |
| 2 | The audit failed, or a usage error such as `--output cyclonedx` without `cbom` in `--types` |

`vulture check` has its own codes: see [`vulture check`](#vulture-check).
See also [ci_integration.md](ci_integration.md#exit-codes).

## Examples

**Full local workflow:**

```bash
# Build and start everything
cd backend && go build -o vulture ./cmd/vulture/ && cd ..
cd cli && go build -o vulture . && cd ..

cli/vulture localstart

# Run an audit
cli/vulture scan /path/to/my-app --types owasp

# Check recent audits
cli/vulture status

# View detailed results
cli/vulture results 3fbacb0864aefc9587bf72ca4fb9b8a1

# Stop services when done
cli/vulture localstop
```

**CI/CD pipeline:**

```bash
export VULTURE_API_URL=https://vulture.internal.example.com
vulture login
vulture scan . --types owasp,soc2 --no-cache
```
