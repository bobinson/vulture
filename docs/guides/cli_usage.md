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
It runs one or more engines on your machine with the bundled Python runtime
and reads the working tree. On a selection of 64 files or more, a skill engine
(`cwe`) runs its skills in parallel worker processes (at most 8, fewer when the
CPU or memory limit is small); the report is the same as a run in one process.

| Type | What it checks | Default gate |
|------|----------------|--------------|
| `cwe` | The CWE agent's skills (the same skills a server audit runs, skills only, no LLM) | blocks at `high` |
| `cbom` | The cryptography inventory and its post-quantum readiness, as a CycloneDX 1.6 CBOM (see [cbom_agent.md](cbom_agent.md)) | alert only, never blocks |

```bash
# Whole repository (the default)
vulture check --types cwe --exit-on high

# Only the staged files (a raw git or lefthook pre-commit hook)
vulture check --types cwe --exit-on high --changed

# Only the files changed since the merge base with main (CI)
vulture check --types cwe --exit-on high --base origin/main

# Exactly these files; everything after -- is a file name
vulture check --types cwe --exit-on high -- src/app.py deploy/nginx.conf

# Both engines, several outputs: text on stdout, the rest to files
vulture check --types cwe,cbom --exit-on high --output text \
  --output sarif=vulture.sarif --output html=vulture.html --output cyclonedx=cbom.cdx.json
```

`--exit-on high` is written out in every example that names `cwe`: it is
also `cwe`'s own gate, but written out the job keeps blocking whatever the
default becomes. Note that `--exit-on` applies to **every** engine of the
run, so `--types cwe,cbom --exit-on high` makes `cbom` block at `high` too
(for example on X25519, P-256 or RSA-2048 key establishment). To keep `cbom`
alert-only, run it in its own step without `--exit-on`.

**What it checks.** With no file names and no `--changed` / `--base`, it
checks **the whole repository**: every file under the root that a server
audit would read, with the same `.vultureignore`, `.gitignore` and default
ignore rules. The change-set modes are opt-in, and you can use only one of
them at a time:

- `--changed`: the staged files.
- `--base REF`: the files changed between the merge base of `HEAD` and `REF`,
  and `HEAD`. In CI this needs enough history (`fetch-depth: 0` with
  `actions/checkout`).
- File names: exactly those files. Every argument after the first `--` is a
  file name, even one that looks like a flag (`--exit-on=none` there is a
  file, not a flag).

Deleted files are always dropped. A file the walk would not reach (ignored,
or outside the root) is listed as not scanned, with the reason. In a change
set the readiness is "of the N changed files", not a repository score, and
the CycloneDX file says `vulture:scope=changed-files`.

**Flags:**

| Flag | Description | Default |
|------|-------------|---------|
| `--types <list>` | Engines to run. Required; available: `cwe`, `cbom` (`vulture check` with no `--types` lists them). An unknown type is refused (exit 2) before any engine starts | - |
| `--exit-on <sev>` | Exit 1 if a finding is at or above `<sev>` (`info`, `low`, `medium`, `high`, `critical`) for every engine. `none` turns every gate off | each engine's own gate: `cwe` blocks at `high`; `cbom` never blocks |
| `--output FORMAT[=PATH]` | `text`, `json`, `sarif`, `html`, `md`, `github`, `gitlab`, `junit`, `cyclonedx`, `csv`. Without `=PATH`, stdout. Repeatable; at most one may go to stdout | `text` on stdout |
| `--color auto\|always\|never` | Colour in the text on stdout. `auto` colours a terminal unless `NO_COLOR` is set; the engine never sees it | `auto` |
| `--changed` | Check only the staged files | whole repository |
| `--base <ref>` | Check only the files changed since the merge base with `<ref>` | whole repository |
| `--root <dir>` | Repository root | the git top level, else the current directory |
| `--baseline FILE` | Findings that `FILE` already knows do not block; only new ones do (see **Baseline** below) | - |
| `--write-baseline FILE` | Write the findings of this run to `FILE` as a baseline. Whole-repository runs only; not with `--baseline` | - |

`check` refuses `--server`, `--api-key` and `--publish` (exit 2): it makes
no network call. `cyclonedx` and `csv` need `cbom` in `--types`. An unknown
`--output` format is an error here (exit 2), unlike `scan`, which keeps its
own list. An existing output path that is a symlink, a folder or another
non-regular file is refused before the engine runs. Each file is written to
a temporary file and then renamed into place.

**Gates:**

| `--exit-on` | `cbom` | `cwe` |
|-------------|--------|-------|
| not given | never blocks | blocks at `high` and above |
| `none` | never blocks | never blocks |
| `<sev>` | blocks at `<sev>` and above | blocks at `<sev>` and above |

A finding never blocks when it is waived with `# nosec` on its line (it is
kept in the report as `likely_fp`), when it is a rollup, when its severity is
unknown, or when the `--baseline` file knows it. `# nosec` is a line in the
diff, so a reviewer sees it.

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
baseline file is an error (exit 2), never "no baseline". In CI, read the
baseline from the base branch, not from the pull request (see
[ci_integration.md](ci_integration.md#baseline-and-the-files-that-can-hide-findings)).

`--write-baseline` writes nothing, and exits 2, when an engine failed or is
partial (see **Partial runs** below), or when a gated whole-repository run
selected no file: a baseline must record one complete run, and an existing
file stays as it was. The error names each cause and its fix. The file is written to a
temporary file and then renamed into place; an existing target that is a
symlink or a folder is refused. This is the one file `check` writes besides
its `--output` files.

**Partial runs.** An engine is `partial` when it could not read everything
it should have. The run still gives a verdict on what it read, and each file
it skipped is printed as `not scanned: <path> (<reason>)`:

| Reason | Why | Fix |
|--------|-----|-----|
| `too_large` | The file is over `VULTURE_MAX_FILE_SIZE` (512 KB) | Exclude it in `.vultureignore`, or raise `VULTURE_MAX_FILE_SIZE` |
| `minified` | A minified or bundled file | Exclude it, or set `VULTURE_SCAN_MINIFIED=true` |
| `truncated` | A file listing a skill used stopped at `VULTURE_MAX_FILES` | Raise `VULTURE_MAX_FILES`, or exclude files |
| `unreadable` | A folder or a file the run cannot read | Make it readable, or exclude it |
| `deleted` | The file went away during the run (a build step, an editor save) | Run again |

A skill can also skip very long lines; it says so in a note naming
`VULTURE_CWE778_MAX_LINE_CHARS` (`0` turns that guard off), and the file is
reported as `partly scanned: <path> (n long lines skipped)`. When a code
parser worker fails, `cwe` reads the files with its slower fallback, prints a
note and is `partial`; run again. None of these changes the exit code.

`cbom` lists two more reasons. Its status stays `complete` with them, so
they do not stop `--write-baseline`:

| Reason | Why | Fix |
|--------|-----|-----|
| `parse_error` | `cbom` could not parse the file (a broken manifest, lock file or key) | Fix the file, or exclude it |
| `encrypted` | A key file locked with a password: its type or size is not visible | Nothing to do, or exclude it |

`cbom` keeps `complete` for an `unreadable` file or folder too, so check its
`not scanned` lines before you write a baseline with it.

Two counts are for information only. A selected file that no skill of an
engine reads (an image, an archive, a lock file) is counted in the stderr
note `<type>: N selected files are outside its file set` and in the text
summary as `N outside file set`. A selected file that no engine read is
counted on the `Skipped: N selected files no engine read` line. Neither
count changes the status or the exit code.

**Findings two engines report at one site.** `cwe` and `cbom` can both report
one weak-crypto line (both tag it CWE-326 or CWE-327). With
`--types cwe,cbom` such a site is shown once:

- The shown row is the one of an engine whose gate applies in this run (so a
  `cwe` gate failure always shows on a `cwe` row), then the more severe one,
  then `cwe` before `cbom`.
- `text` and `md`: under the row, `found by: cwe (<check_id>, HIGH), cbom
  (<check_id>, HIGH)`; the findings line adds `N sites reported by more than
  one engine`. `html`: the same list in the row's details.
- `sarif`: one result; `properties.vultureEngines` names the engines and
  `properties.vultureFoldedResults` holds each folded row's `ruleId`, `level`
  and `vultureFingerprint/v2`.
- `github`, `gitlab`: the message ends `(also reported by cbom: <check_id>)`.
- `junit`: the test case sits in the shown row's engine suite; its
  properties name every engine and check.
- `json` keeps every row, each with its own engine. `cyclonedx` and `csv` are
  cbom's inventory and are never folded.

The verdict, each engine's gate and counts, `blocking_rows` and the baseline
use every row, not the folded view; a shown row blocks when any row folded
into it blocks. Which engines fold is one data line in the code
(`findingkey.OfflineFoldGroups`, today `cwe` with `cbom`); a new pair is one
more entry.

**Time limit.** A run stops after `VULTURE_AGENT_MAX_AUDIT_SECONDS` seconds
(default 900, the same limit a server audit has); it bounds every engine of
the run together. Then `check` prints
`vulture check: engine failed: timed out after <N>s (...)`, writes no output
and exits 2. A whole-repository run on a very large repository may need a
higher value; `0` means no limit. The value is read as the agents read it
(`1_800` is 1800); a value that is not a whole number is 900, with a warning
on stderr.

**Memory.** Each process keeps one file-read cache, limited by bytes, not by
file count: a quarter of the memory limit, never less than 64 MiB and never
more than 256 MiB. On a large selection the skills run in up to 8 worker
processes, and each worker has its own cache. Measured: a whole-repository
`--types cwe` run on a repository of about 44,000 files, on a machine with 24
CPUs, used about 4.7 GB for all its processes together. When the CPU limit
or the memory limit is small, `check` starts fewer workers (down to none:
the skills then run in one process). Exclude large generated files in
`.vultureignore` to keep memory low.

**Limits of a changed-files run** (`--changed`, `--base`, file names). The
skills see only the selected files, so a few checks that look across files
see less than a whole-repository run:

- the catalog rows report each CWE in at most 8 of the selected files (see
  [offline_skills_gate.md](offline_skills_gate.md#limitation-per-cwe-caps-in-the-catalog-tier));
- the check of which folders a web server serves (information exposure) and
  the CWE-209 follow of an error to where it is sent see only the selected
  files;
- the `insufficient_logging` aggregate rows are off by default
  (`VULTURE_CWE778_AGGREGATE`).

Run a whole-repository check for these.

**Output formats:**

| Format | What you get |
|--------|--------------|
| `text` | A short report: verdict, one summary line per engine (status, counts, gate), findings with their fix |
| `json` | The `vulture-check/1` report: `verdict`, `selection`, `scanned`, `not_scanned`, `engines` (each with `status`, `errors`, `inventory`, `summary` and `exit_on`, the gate that applied to it), `findings`, `blocking_rows` (the positions in `findings` of the rows that block), `baseline` with `--baseline`, and `suppressors_changed` when a change-set run holds an ignore file or the `--baseline` file |
| `sarif` | SARIF 2.1.0. One rule per `check_id`; `critical`/`high` are `error`, `medium` is `warning`, `low`/`info` are `note`. The category (`automationDetails.id`) is `vulture-check/<mode>/` (`full`, `changed`, `base` or `files`). No code snippet is uploaded |
| `html` | One self-contained page. Always write it to a file (`--output html=PATH`), never to stdout in a CI log |
| `md` | Markdown with a per-engine summary table, for a step summary or a PR comment |
| `github` | GitHub Actions annotations (`::error`, `::warning`, `::notice`), at most 10 errors, 10 warnings and 9 notices, then one line with the count left out |
| `gitlab` | A GitLab Code Quality report (JSON) |
| `junit` | JUnit XML: one suite per engine, a blocking finding is a failure, a failed engine an error |
| `cyclonedx` | The CycloneDX 1.6 CBOM document (`cbom` only) |
| `csv` | The CBOM as CSV, one row per use (`cbom` only) |

**Files that can hide findings.** In a `--changed` or `--base` run, or when
you name files, the root `.vultureignore`, every `.gitignore`, every
`pyvenv.cfg` (the walk skips the folder that holds one, as a Python
virtualenv) and the `--baseline` file among the files checked can hide
findings. When `--baseline` is a symlink, the file it points to counts too,
if it is under the root. `check` names
them in one note on stderr and in the JSON key `suppressors_changed`, so a
reviewer can look at them. The exit code does not change. In `--changed` and
`--base` runs a deleted root `.vultureignore` is not named (git lists no
deletion there); a `CODEOWNERS` rule covers it. A whole-repository run that
selects no file at all while a gate applies is exit 2, so a `.vultureignore`
or root `.gitignore` holding `*` cannot turn a gated job into a pass.

The exit code is decided from the full finding list before anything is
rendered. A SARIF or Markdown output that would pass GitHub's limits (25,000
SARIF results; 1 MiB step summary) is cut, most severe findings first, with
a note.

**Exit codes:**

| Code | Meaning |
|------|---------|
| 0 | Pass, or no files to check. With `--exit-on none` no finding blocks, so a run without an error exits 0 (an error is still exit 2) |
| 1 | Blocked: a finding is at or above its engine's gate (`--exit-on`, or the engine's own gate) |
| 2 | Error: a usage error, a git problem (unknown `--base` ref, shallow clone), an engine failed or the run passed the time limit, an output or the `--write-baseline` file could not be written, or a whole-repository run selected no file at all while a gate applies (a `.vultureignore` or `.gitignore` hides every file). Never a pass |

#### Hooks

**pre-commit.** The repository ships a hook, `vulture-check`, in
`.pre-commit-hooks.yaml`. It needs `vulture` on `PATH` (the native install):

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/bobinson/vulture
    rev: vX.Y.Z
    hooks:
      - id: vulture-check
```

It runs `vulture check --types cwe --exit-on high --` followed by the file
names pre-commit passes. In a commit those are the staged files (pre-commit
skips the hook when none is staged). To change the types or the gate,
override `args` and keep `--` last, so no file name is read as a flag:

```yaml
      - id: vulture-check
        args: [--types, "cwe,cbom", --exit-on, high, --]
```

- `pre-commit run --all-files` passes every tracked file, so the hook checks
  them all. It is a convenience, not the CI gate: it lists every tracked file
  an ignore rule hides as `ignored`, names every ignore file on each run, and
  a long file list comes in several calls, each with its own report. Gate CI
  with a direct `vulture check` run (see
  [ci_integration.md](ci_integration.md#offline-check-vulture-check)).
- pre-commit shows a passing hook's output only in verbose mode, so the
  `not scanned:` lines and the notes of a passing run are hidden. To see
  them, add `verbose: true` to the hook in your config, or run
  `pre-commit run --verbose`.

**lefthook or a raw git hook.** Use `--changed`, which checks the staged
files:

```yaml
# lefthook.yml
pre-commit:
  commands:
    vulture-check:
      run: vulture check --types cwe --exit-on high --changed
```

```sh
#!/bin/sh
# .git/hooks/pre-commit
exec vulture check --types cwe --exit-on high --changed
```

**What a hook reads.** Every mode reads the working tree, not the git index.
pre-commit hides unstaged changes during a commit, and recent lefthook
releases do too, so there the check sees what is committed. A raw git hook
does not: when a staged file also has unstaged changes, a `--changed` run
says so in one note (`note: 2 staged files also have unstaged changes; their
working-tree copies were checked, not the staged ones: ...`). The note does
not change the exit code.

**Skipping the hook once.** `SKIP=vulture-check git commit` skips only this
hook in pre-commit; with lefthook, `LEFTHOOK_EXCLUDE=vulture-check git
commit`. Avoid `git commit --no-verify`: it skips every hook, secret
scanners included.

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
