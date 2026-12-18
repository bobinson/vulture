# CI Integration Guide

Integrate Vulture compliance audits into your CI/CD pipelines. CI runners act as thin clients (Mode D) that submit scan requests to a centralized Vulture server (Mode B). The CI runner never executes the backend, agents, or LLMs itself.

> No server? `vulture check --types cwe --exit-on high` runs the CWE skills on the CI runner itself, and `--types cbom` adds a post-quantum readiness report (CBOM). See [Offline check](#offline-check-vulture-check).

```
CI runner (ephemeral)                 Central server (persistent VM)
 vulture scan <git-url>  ──HTTPS──>   backend + agents + LLM
   --api-key X                          clones repo
   --wait                 <──SSE────    streams progress
   exit code 0 or 1                     persists findings to Neon
```

---

## Prerequisites

Before configuring CI, you need a running Vulture central server (Mode B). Follow [central_server_deployment.md](central_server_deployment.md) to provision the VM, configure the database, and bootstrap the admin user.

Once the server is running, you need:

1. The server's base URL (e.g. `https://vulture.example.com`)
2. An API key created via `vulture api-key create <name>`

---

## GitHub Actions

A ready-to-use workflow template is provided at `.github/workflow-examples/vulture-audit.yml`. Copy it into `.github/workflows/vulture-audit.yml` in any repository you want audited.

### Setting up secrets

1. Go to the target repository on GitHub.
2. Navigate to **Settings > Secrets and variables > Actions**.
3. Add two repository secrets:
   - `VULTURE_SERVER_URL` -- the base URL of your Vulture server (e.g. `https://vulture.example.com`)
   - `VULTURE_API_KEY` -- the API key from `vulture api-key create ci-github-actions`
4. `GITHUB_TOKEN` is provided automatically by GitHub Actions. It is used by the `--git-credentials` flag to allow the Vulture server to clone private repositories.

### Workflow overview

```yaml
name: Vulture Audit

on:
  pull_request:
  push:
    branches: [main, master]

jobs:
  audit:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - name: Install Vulture CLI
        run: |
          curl -fsSL "${{ secrets.VULTURE_SERVER_URL }}/releases/latest/vulture-linux-amd64" \
            -o /usr/local/bin/vulture
          chmod +x /usr/local/bin/vulture
          vulture --version

      - name: Submit audit
        env:
          VULTURE_SERVER:   ${{ secrets.VULTURE_SERVER_URL }}
          VULTURE_API_KEY:  ${{ secrets.VULTURE_API_KEY }}
          GH_TOKEN:         ${{ secrets.GITHUB_TOKEN }}
        run: |
          vulture scan "${{ github.server_url }}/${{ github.repository }}.git" \
            --ref "${{ github.sha }}" \
            --server "$VULTURE_SERVER" \
            --api-key "$VULTURE_API_KEY" \
            --git-credentials "token:$GH_TOKEN" \
            --types cwe,owasp,do178c \
            --wait \
            --exit-on high \
            --output json > vulture-report.json

      - name: Upload report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: vulture-report
          path: vulture-report.json
          retention-days: 30
```

The `--wait` flag causes the CLI to block until the audit completes (or the 15-minute timeout fires). The `--exit-on high` flag causes a non-zero exit if any finding at severity `high` or above is detected, failing the CI job.

---

## GitLab CI

Create `.gitlab-ci.yml` in your repository root:

```yaml
vulture-audit:
  stage: test
  image: ubuntu:24.04
  timeout: 15 minutes
  variables:
    VULTURE_SERVER: "$VULTURE_SERVER_URL"
    VULTURE_API_KEY: "$VULTURE_API_KEY"
  before_script:
    - apt-get update -qq && apt-get install -y -qq curl > /dev/null
    - curl -fsSL "${VULTURE_SERVER}/releases/latest/vulture-linux-amd64"
        -o /usr/local/bin/vulture
    - chmod +x /usr/local/bin/vulture
    - vulture --version
  script:
    - |
      vulture scan "${CI_SERVER_URL}/${CI_PROJECT_PATH}.git" \
        --ref "$CI_COMMIT_SHA" \
        --server "$VULTURE_SERVER" \
        --api-key "$VULTURE_API_KEY" \
        --git-credentials "token:${CI_JOB_TOKEN}" \
        --types cwe,owasp,do178c \
        --wait \
        --exit-on high \
        --output json > vulture-report.json
  artifacts:
    when: always
    paths:
      - vulture-report.json
    expire_in: 30 days
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
```

### GitLab secrets setup

1. Go to your project or group in GitLab.
2. Navigate to **Settings > CI/CD > Variables**.
3. Add two variables (mark both as **Masked** and optionally **Protected**):
   - `VULTURE_SERVER_URL` -- the base URL of your Vulture server
   - `VULTURE_API_KEY` -- the API key from `vulture api-key create ci-gitlab`
4. `CI_JOB_TOKEN` is provided automatically by GitLab and used for repository cloning.

---

## Jenkins

Create a declarative pipeline (e.g. in `Jenkinsfile`):

```groovy
pipeline {
    agent any
    options {
        timeout(time: 15, unit: 'MINUTES')
    }
    stages {
        stage('Install Vulture CLI') {
            steps {
                withCredentials([
                    string(credentialsId: 'vulture-server-url', variable: 'VULTURE_SERVER'),
                    string(credentialsId: 'vulture-api-key',    variable: 'VULTURE_API_KEY')
                ]) {
                    sh '''
                        curl -fsSL "${VULTURE_SERVER}/releases/latest/vulture-linux-amd64" \
                            -o /usr/local/bin/vulture
                        chmod +x /usr/local/bin/vulture
                        vulture --version
                    '''
                }
            }
        }
        stage('Submit Audit') {
            steps {
                withCredentials([
                    string(credentialsId: 'vulture-server-url', variable: 'VULTURE_SERVER'),
                    string(credentialsId: 'vulture-api-key',    variable: 'VULTURE_API_KEY'),
                    string(credentialsId: 'git-token',          variable: 'GIT_TOKEN')
                ]) {
                    sh '''
                        vulture scan "${GIT_URL}" \
                            --ref "${GIT_COMMIT}" \
                            --server "${VULTURE_SERVER}" \
                            --api-key "${VULTURE_API_KEY}" \
                            --git-credentials "token:${GIT_TOKEN}" \
                            --types cwe,owasp,do178c \
                            --wait \
                            --exit-on high \
                            --output json > vulture-report.json
                    '''
                }
            }
        }
    }
    post {
        always {
            archiveArtifacts artifacts: 'vulture-report.json', allowEmptyArchive: true
        }
    }
}
```

### Jenkins credentials setup

1. Go to **Manage Jenkins > Manage Credentials**.
2. Add three **Secret text** credentials:
   - `vulture-server-url` -- the base URL of your Vulture server
   - `vulture-api-key` -- the API key from `vulture api-key create ci-jenkins`
   - `git-token` -- a personal access token or deploy key for cloning the repository
3. Reference them in `withCredentials` blocks as shown above.

---

## Authentication

### Creating API keys

API keys are created via the Vulture CLI by an authenticated admin user:

```bash
vulture api-key create ci-github-actions
# Output:
#   API Key created successfully.
#   Key: vk_a1b2c3d4e5f6g7h8i9j0...
#   SAVE THIS NOW -- you will not see it again.
#   Name:   ci-github-actions
#   Prefix: vk_a1b2c3
```

The full key (`vk_...`) is displayed exactly once. Copy it immediately into your CI system's secrets store.

### Listing and revoking keys

```bash
# List all API keys (shows prefix, name, last used -- never the full key)
vulture api-key list

# Revoke a specific key by its ID
vulture api-key revoke <key-id>
```

### Key rotation

Rotate API keys every 90 days. The procedure:

1. Create a new key: `vulture api-key create ci-github-actions-2026q3`
2. Update the CI secret (`VULTURE_API_KEY`) with the new key value.
3. Verify a CI run succeeds with the new key.
4. Revoke the old key: `vulture api-key revoke <old-key-id>`

Use separate keys per CI system (one for GitHub Actions, one for GitLab, one for Jenkins, etc.) so that revoking one does not disrupt others.

---

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Audit completed successfully. No findings at or above the `--exit-on` severity threshold. |
| 1 | Audit completed. One or more findings at or above the `--exit-on` threshold were detected. |
| 2 | Audit execution error: the run did not complete the coverage it was asked for. Network or authentication failure, a cancelled run, or a requested agent that never ran. |

When `--exit-on` is not specified, the CLI exits 0 on successful completion regardless of findings.

**Code 2 is independent of `--exit-on`.** That flag is a findings-severity
policy; an audit the server marked `failed` is not a findings question, so it
exits 2 whether or not a threshold is set, and 2 takes precedence over 1. An
incomplete run's finding set is no basis for "findings at or above the
threshold" — the detector that would have raised the decisive finding may be
precisely the one that did not run. Treat 2 as "do not trust this run",
distinct from 1's "this run is trustworthy and the code has problems".

The reason is printed on the `Reason:` line of the summary and stored on the
audit's `degraded_reason` / `cancel_reason` fields, so a pipeline does not have
to read the server log to find out what was lost. Example:

```
  Status: failed
  Reason: requested agents did not run: opengrep
```

Severity levels from lowest to highest: `info`, `low`, `medium`, `high`, `critical`. Setting `--exit-on medium` will cause exit code 1 if any finding is `medium`, `high`, or `critical`.

---

## Output formats

### Text (default)

Human-readable output with color-coded severity. Suitable for terminal viewing and CI logs:

```bash
vulture scan <git-url> --server $VULTURE_SERVER --api-key $KEY --wait --output text
```

### JSON (machine-readable)

Structured output with the full finding list, scores, and metadata. Suitable for downstream tooling, dashboards, and artifact archival:

```bash
vulture scan <git-url> --server $VULTURE_SERVER --api-key $KEY --wait --output json > report.json
```

The JSON output contains:

```json
{
  "audit_id": "...",
  "status": "completed",
  "types": ["cwe", "owasp"],
  "scores": { "cwe": 72, "owasp": 85 },
  "findings": [
    {
      "severity": "high",
      "title": "SQL injection in query builder",
      "file_path": "src/db/query.go",
      "line": 42,
      "category": "CWE-89",
      "recommendation": "Use parameterized queries."
    }
  ],
  "summary": { "critical": 0, "high": 1, "medium": 3, "low": 5, "info": 2 }
}
```

### SARIF, HTML and Markdown

`--output sarif`, `--output html` and `--output md` render the finished audit
from the server's JSON. SARIF goes to GitHub code scanning; Markdown suits a
job summary:

```bash
vulture scan <git-url> --server $VULTURE_SERVER --api-key $KEY --wait --output sarif > vulture.sarif
vulture scan <git-url> --server $VULTURE_SERVER --api-key $KEY --wait --output md >> "$GITHUB_STEP_SUMMARY"
```

### CycloneDX and CSV (CBOM)

When the run includes the opt-in `cbom` agent, `--output cyclonedx` downloads
the audit's CycloneDX CBOM document and `--output csv` the same as CSV. Both
need `cbom` in `--types`; without it the CLI exits 2 before it sends
anything. If the audit has no document, the CLI prints the server's reason
(for example `not_built`) and exits 2.

```bash
vulture scan <git-url> --server $VULTURE_SERVER --api-key $KEY --wait \
  --types cwe,cbom --output cyclonedx > cbom.cdx.json
```

### Unknown `--output` values

An unknown `--output` value does not fail the job. The CLI writes the text
summary, keeps its usual exit code, and prints a warning on stderr, so the CI
log shows the mistake:

```
  Warning: unknown --output "xml", writing the text summary (want text, json, sarif, html, md, cyclonedx or csv)
```

The same holds for `vulture prove --output` (which does not take `cyclonedx`
or `csv`). `vulture check --output` is strict: an unknown format is exit 2.

---

## Offline check (`vulture check`)

`vulture check` runs Vulture's engines on the CI runner itself. It needs **no
server, no API key and no network** once Vulture is installed, so it needs
none of the secrets above. Two engines:

- `cwe`: the CWE agent's skills (no LLM). It **blocks at `high`** by default.
- `cbom`: the cryptography inventory and its post-quantum readiness (see
  [cbom_agent.md](cbom_agent.md)). It **alerts only** by default.

What to know before you add it:

- **It needs the native install**, which brings `vulture-ci` and the Python
  runtime the check runs on. The single `vulture-linux-amd64` binary used in
  the audit job above cannot run `check`. Install with `install.sh` and a
  Python 3.14 on the runner.
- **It scans the whole repository** by default. `--base <ref>` checks only
  the files changed since the merge base with `<ref>`; that needs the history
  (`fetch-depth: 0`).
- **Write `--exit-on high` out** in every step that runs `cwe`. It is also
  `cwe`'s own gate, but written out, the step keeps blocking whatever the
  default becomes. A `cbom`-only step stays alert-only: no `--exit-on`.
- **`--exit-on` applies to every engine of the run.** `--types cwe,cbom
  --exit-on high` in one step makes `cbom` block at `high` too (for example
  on X25519, P-256 or RSA-2048 key establishment), and a site both engines
  report is shown once, naming both (see
  [cli_usage.md](cli_usage.md#vulture-check)). The recipes below run `cbom`
  in its own step to keep it alert-only.
- **Time limit.** The whole run stops after `VULTURE_AGENT_MAX_AUDIT_SECONDS`
  seconds (default 900). Then the step prints
  `vulture check: engine failed: timed out after 900s (...)`, writes no
  output file and exits 2. Raise the value for a very large repository, or set
  `0` for no limit; keep the job's `timeout-minutes` above it.
- **Several outputs in one run.** `--output FORMAT=PATH` can be repeated; at
  most one output goes to stdout. Write `html` only to a file
  (`--output html=PATH`), never to stdout in a job log.

### GitHub Actions: whole repository

Run this on a push to the default branch (and, if you like, on a pull
request that should check the whole repository). Two steps: the `cwe` step
blocks and uploads SARIF; the `cbom` step alerts only and uploads no SARIF.

```yaml
name: Vulture check

on:
  pull_request:
  push:
    branches: [main, master]

permissions:
  contents: read
  security-events: write   # needed to upload SARIF to code scanning

jobs:
  vulture-check:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-python@v5
        with:
          python-version: "3.14"

      - name: Install Vulture (native, with the Python runtime)
        env:
          VULTURE_USE_SYSTEM_PYTHON: "1"   # fail if no Python 3.14 is found
        run: |
          curl -fsSL https://raw.githubusercontent.com/bobinson/vulture/main/install.sh | sh
          echo "$HOME/.local/bin" >> "$GITHUB_PATH"

      - name: CWE check (offline, blocks at high)
        run: |
          vulture check --types cwe --exit-on high \
            --output text \
            --output sarif=vulture.sarif \
            --output md=vulture.md

      - name: CBOM check (offline, alert only)
        if: always()
        run: |
          vulture check --types cbom \
            --output text \
            --output md=vulture-cbom.md \
            --output cyclonedx=vulture-cbom.cdx.json

      - name: Job summary
        if: always()
        run: |
          for f in vulture.md vulture-cbom.md; do
            if [ -f "$f" ]; then cat "$f" >> "$GITHUB_STEP_SUMMARY"; fi
          done

      - name: Upload SARIF to code scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: vulture.sarif

      - name: Keep the CBOM
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: vulture-cbom
          path: vulture-cbom.cdx.json
          retention-days: 90
```

Notes on the example:

- `--output text` keeps a readable report in the job log. Without any
  `--output`, `check` prints text; once you give one, it writes only what you
  ask for.
- Write the Markdown to a file and append it to `$GITHUB_STEP_SUMMARY` in a
  later step, as above. Do not point `--output md=` at `$GITHUB_STEP_SUMMARY`
  itself: each output is written to a temporary file and renamed over the
  target, which would replace the summary instead of adding to it.
- **One SARIF per mode.** Vulture's SARIF names its own category:
  `automationDetails.id` is `vulture-check/<mode>/`, here
  `vulture-check/full/`. upload-sarif's `category` input does not change a
  run that already names its category, so leave it out. GitHub keeps one
  alert set per tool and category and replaces it on the next upload; two
  full-run uploads in one workflow run would clash. That is why the `cbom`
  step uploads no SARIF: put every engine whose alerts you want in code
  scanning in the one full-run step.
- **Upload SARIF from full runs only.** A changed-files run covers only some
  files; its category (`vulture-check/base/`, `vulture-check/changed/`) is a
  separate configuration that never matches the full run's alerts.
- SARIF `ruleId` is the finding's `check_id`, and each result carries a
  stable `partialFingerprints` value, so code scanning keeps one alert per
  finding across runs. Levels: `critical`/`high` are `error`, `medium` is
  `warning`, `low`/`info` are `note`. No code snippet is uploaded.
- The exit code is decided from the full finding list, before any output is
  cut to GitHub's limits. Keep `if: always()` on the later steps, so the
  summary, the SARIF and the CBOM are kept when the gate fails the job.
- To pin a release, set `VULTURE_VERSION: vX.Y.Z` next to
  `VULTURE_USE_SYSTEM_PYTHON` in the install step.
- `.github/workflow-examples/vulture-audit.yml` has a shorter, commented-out
  version (the `cwe` step with the SARIF upload, and the `cbom` step) to add
  to the server audit job.

**Moving from the older CBOM recipe.** It uploaded its SARIF with
`category: vulture-cbom`. From this release on, Vulture's SARIF names its own
category (`vulture-check/full/`), so the alerts move there. Delete the old
`vulture-cbom` configuration once in the repository's code scanning settings,
so its alerts do not stay open.

### GitHub Actions: only the changed files of a pull request

```yaml
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0     # --base needs the merge base

      # ... install steps as above ...

      - name: CWE check of the changed files
        if: github.event_name == 'pull_request'
        env:
          BASE_REF: ${{ github.base_ref }}
        run: |
          vulture check --types cwe --exit-on high \
            --base "origin/$BASE_REF" \
            --output github --output md=vulture.md

      - name: Job summary
        if: always()
        run: |
          if [ -f vulture.md ]; then cat vulture.md >> "$GITHUB_STEP_SUMMARY"; fi
```

`--output github` writes annotations on the diff (at most 10 errors, 10
warnings and 9 notices per step, then one line with the count left out). No
SARIF upload from this run. A shallow clone with no merge base is exit 2,
with a hint to fetch more history. For `cbom` alone in this mode the
readiness covers only the changed files, and the CycloneDX file says
`vulture:scope=changed-files`; use a whole-repository run for the inventory
you keep.

### A CBOM-only job

To run only the cryptography inventory, use the whole-repository recipe
with only its `cbom` step, and add `--output sarif=vulture-cbom.sarif` and
the upload step (no `category`) if you want its findings in code scanning.
It alerts only. To fail the job on high findings or worse, opt in:

```yaml
      - name: CBOM check (offline, gate on high)
        run: vulture check --types cbom --exit-on high --output text --output sarif=vulture-cbom.sarif
```

### GitLab CI

```yaml
vulture-check:
  image: python:3.14
  timeout: 20m
  script:
    - curl -fsSL https://raw.githubusercontent.com/bobinson/vulture/main/install.sh | sh
    - export PATH="$HOME/.local/bin:$PATH"
    - vulture check --types cwe --exit-on high
        --output text
        --output gitlab=gl-code-quality.json
        --output junit=vulture-junit.xml
  artifacts:
    when: always
    reports:
      codequality: gl-code-quality.json
      junit: vulture-junit.xml
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
```

- Write the Code Quality report (`gitlab`) only from whole-repository runs.
  GitLab compares a merge request's findings with those of the target
  branch, so a changed-files report would show every finding outside the
  change as fixed. `junit` may come from any run.
- Two limits of the Code Quality fingerprint: when a new finding of a check
  appears above an older one in the same file, the count is right but
  GitLab points at the older row; and fixing one finding while adding
  another of the same check in the same file shows no change.

### Bitbucket Pipelines and Azure Pipelines

Both read JUnit XML. Bitbucket picks up test reports from a folder such as
`test-results`, so run `mkdir -p test-results` and add
`--output junit=test-results/vulture.xml` to the `vulture check` command.
In Azure, add `--output junit=vulture-junit.xml` and publish the file with
the `PublishTestResults@2` task (`testResultsFormat: JUnit`,
`condition: always()`). Each engine is one test suite; a blocking finding is
a failure, any other finding is skipped, and an engine that failed shows one
error.

### Baseline and the files that can hide findings

A project with old findings can turn the gate on today with a baseline:

1. Once, on the default branch, write it and commit it:
   `vulture check --types cwe --exit-on high --write-baseline .vulture-baseline.json`.
   It refuses a run where an engine failed or is partial (a file too large,
   minified, cut by `VULTURE_MAX_FILES`, unreadable or in a folder it cannot
   read, or gone during the run; long lines skipped, see
   `VULTURE_CWE778_MAX_LINE_CHARS`), and a run that selected no file, and
   names each cause with its fix. An existing baseline file then stays as it
   was. `cbom` stays `complete` when it could not read a file, so its
   `not scanned` lines do not stop the write: check them first.
2. Pull-request jobs read the baseline **from the base branch**, into a path
   outside the checkout, so a pull request cannot widen its own baseline:

   ```yaml
      - name: Baseline from the base branch
        if: github.event_name == 'pull_request'
        env:
          BASE_REF: ${{ github.base_ref }}
        run: |
          if git show "origin/$BASE_REF:.vulture-baseline.json" \
               > "$RUNNER_TEMP/vulture-baseline.json" 2>/dev/null; then
            echo "BASELINE_ARGS=--baseline $RUNNER_TEMP/vulture-baseline.json" >> "$GITHUB_ENV"
          fi

      - name: CWE check of the changed files
        if: github.event_name == 'pull_request'
        env:
          BASE_REF: ${{ github.base_ref }}
        run: |
          vulture check --types cwe --exit-on high $BASELINE_ARGS \
            --base "origin/$BASE_REF" \
            --output github --output md=vulture.md
   ```

   While the base branch has no baseline, the job runs without `--baseline`.
   `BASELINE_ARGS` is a plain shell variable of this recipe; Vulture does not
   read it. The base branch name reaches the script through `env:`, not as
   `${{ }}` text inside `run:`, as GitHub's hardening guide advises.
3. A new baseline entry lands in its own pull request that a code owner
   approves. `# nosec` on the line is the visible alternative.

With this recipe, a pull request that edits its own `.vulture-baseline.json`
does not change its own gate.

The baseline file holds fingerprints and line numbers only, so a reviewer
cannot read what it hides. `.vultureignore`, every `.gitignore` and every
`pyvenv.cfg` (the walk skips the folder that holds one) can hide findings
too, and each can arrive in the same pull request as the code it hides. Put
them under code owners (a name with no leading slash, so every depth
matches):

```
# .github/CODEOWNERS
/.vulture-baseline.json  @your-org/security
/.vultureignore          @your-org/security
.gitignore               @your-org/security
pyvenv.cfg               @your-org/security
```

CODEOWNERS also covers a deleted root `.vultureignore`, which a `--changed`
or `--base` run does not name (git lists no deletion there). In a `--base`,
`--changed` or file-name run, `check` names the root `.vultureignore`, every
`.gitignore` and `pyvenv.cfg`, and the `--baseline` file (and, when it is a
symlink, the file it points to, if under the root) among the files checked
in one stderr note (`note: this change edits files that can
hide findings: ...; have them reviewed`) and in the JSON key
`suppressors_changed`. The note does not change the exit code. With the
recipe above, `--baseline` names the copy outside the checkout, so the note
never names the pull request's own `.vulture-baseline.json`; CODEOWNERS
does.

Two limits of the baseline match: fixing one finding and adding another of
the same check in the same file looks unchanged; and when a change moves
lines and adds a finding of the same check in the same file, the row
reported new may be a moved old one (the count, and so the gate, is right).

### pre-commit in CI

`pre-commit run --all-files` (pre-commit.ci, the pre-commit action) runs the
shipped `vulture-check` hook over every tracked file. It is a convenience,
not the CI gate: it lists every tracked file an ignore rule hides as
`ignored`, names every ignore file on each run, and has no guard against a
run that checks no file; a long file list is split into several calls, each
with its own report. Gate CI with the direct whole-repository recipe above
(one process, the whole repository).

### Exit codes of `vulture check`

| Code | Meaning |
|------|---------|
| 0 | Pass, or no files to check. With `--exit-on none` no finding blocks, so a run without an error exits 0 (an error is still exit 2) |
| 1 | A finding is at or above its engine's gate: `--exit-on`, else the engine's own (`cwe`: `high`; `cbom`: never) |
| 2 | The check failed: usage error, git error, engine error, the time limit, an output or the baseline could not be written, or a gated whole-repository run selected no file |

Full flag list: [cli_usage.md](cli_usage.md#vulture-check).

---

## Webhook mode (fire-and-forget)

Instead of blocking with `--wait`, you can use `--webhook` to receive a callback when the audit completes. This is useful for long-running audits or when CI minutes are expensive.

```bash
vulture scan <git-url> \
  --server "$VULTURE_SERVER" \
  --api-key "$KEY" \
  --types cwe,owasp \
  --webhook "https://ci.example.com/hooks/vulture" \
  --output json
# Exits immediately with code 0 after the audit is accepted.
```

### Webhook payload

The server sends an HTTP POST to the webhook URL when the audit completes:

```json
{
  "event": "audit.completed",
  "audit_id": "abc123",
  "status": "completed",
  "scores": { "cwe": 72, "owasp": 85 },
  "summary": { "critical": 0, "high": 1, "medium": 3, "low": 5, "info": 2 },
  "server_url": "https://vulture.example.com",
  "results_url": "https://vulture.example.com/audits/abc123"
}
```

### HMAC signature verification

Every webhook delivery includes an `X-Vulture-Signature` header containing an HMAC-SHA256 signature computed over the raw request body using the `VULTURE_WEBHOOK_SECRET` configured on the server.

To verify:

```python
import hmac, hashlib

expected = hmac.new(
    webhook_secret.encode(),
    request.body,
    hashlib.sha256
).hexdigest()

received = request.headers["X-Vulture-Signature"].removeprefix("sha256=")
assert hmac.compare_digest(expected, received)
```

### Webhook retries

If the webhook URL returns a non-2xx status or the connection fails, the server retries up to 3 times with exponential backoff (10s, 60s, 300s). Delivery attempts are logged in the `audit_webhook_deliveries` table.

### Polling alternative

If webhooks are not feasible, poll the audit status endpoint instead:

```bash
# Submit without --wait or --webhook
AUDIT_ID=$(vulture scan <git-url> --server "$VULTURE_SERVER" --api-key "$KEY" --output json | jq -r '.audit_id')

# Poll until complete
while true; do
  STATUS=$(curl -s -H "Authorization: Bearer $KEY" "$VULTURE_SERVER/api/audits/$AUDIT_ID" | jq -r '.status')
  [ "$STATUS" = "completed" ] && break
  [ "$STATUS" = "failed" ] && exit 2
  sleep 10
done

# Fetch results
curl -s -H "Authorization: Bearer $KEY" "$VULTURE_SERVER/api/audits/$AUDIT_ID" > report.json
```

---

## Troubleshooting

### Authentication failures

**Symptom:** `401 Unauthorized` or `403 Forbidden` from the Vulture server.

**Causes:**
- The API key is incorrect or has been revoked. Verify with `vulture api-key list` on the server.
- `VULTURE_API_KEYS_ENABLED` is not set to `true` on the server. API key auth is opt-in.
- The key was copied with leading/trailing whitespace. Ensure the CI secret value is trimmed.

### Rate limits

The server enforces per-key rate limits to prevent runaway CI loops from exhausting LLM resources. Default: 60 requests per hour per key.

**Symptom:** `429 Too Many Requests`.

**Resolution:** Stagger CI jobs or request a higher limit from the server operator. Rate limits are configured on the server side.

### Webhook delivery failures

**Symptom:** Webhook never arrives after audit completion.

**Checklist:**
1. Verify the webhook URL is reachable from the server VM (not behind a firewall that blocks outbound requests).
2. Check delivery logs: query the `audit_webhook_deliveries` table or inspect server logs (`docker compose logs -f backend | grep webhook`).
3. Ensure `VULTURE_WEBHOOK_SECRET` is set on the server. Without it, webhook dispatch is disabled.
4. The webhook endpoint must return a 2xx status within 30 seconds. Timeouts count as failures and trigger retries.

### Connection timeouts

**Symptom:** CLI hangs or times out waiting for audit results.

**Causes:**
- The server is under heavy load. A single VM handles approximately 20-50 audits per day depending on codebase size and LLM model.
- The `--wait` timeout may be too short for large codebases. The default wait timeout is 10 minutes; the GitHub Actions example sets a 15-minute job timeout.
- Network issues between the CI runner and the server. Verify with `curl -s $VULTURE_SERVER/health`.

### Git clone failures on the server

**Symptom:** Audit fails with a git clone error.

**Causes:**
- The `--git-credentials` token has expired or lacks read access to the repository.
- The repository URL is incorrect (missing `.git` suffix for some hosts).
- The server VM cannot reach the git host (firewall, DNS).

### Server errors and request ids

**Symptom:** `API error (500): {"error":"internal error","request_id":"…"}`, or a `400` whose message is fixed text with a `request_id`, such as `clone: git clone failed: the repository is unreachable or the credentials were rejected` or `clone: git host is not permitted or cannot be resolved`.

No 500 and no curated 400 carries internal error detail, such as database errors, git output or resolved addresses (feature 0102). A few diagnostic texts carry server detail by design, such as the LLM health message (the LLM endpoint and the probe's error) and an audit's `degraded_reason`; [central_server_deployment.md](central_server_deployment.md) lists them under "Tracing an error to its cause". A 500 body and a curated 400 carry a `request_id`, which is also the `X-Request-ID` response header. Give it to the server operator, who finds the cause by grepping the backend log for it (`docker compose logs backend 2>&1 | grep '<request_id>'`). A request made directly to the API may send its own `X-Request-ID` to correlate a CI run (1-64 characters of `A-Z a-z 0-9 . _ -`); any other value is replaced by a server-generated id.

---

## Security notes

1. **Never commit API keys** to source control. Always use your CI system's secrets management (GitHub Actions secrets, GitLab CI variables, Jenkins credentials).
2. **Rotate keys every 90 days.** Create new keys, swap them in CI, then revoke the old ones.
3. **Use separate keys per CI system.** If one system is compromised, revoke only that key without disrupting others.
4. **Git credentials are per-request and ephemeral.** The `--git-credentials` value is passed to the server for the duration of the clone, then discarded. It is never persisted to the database or written to logs.
5. **Webhook secrets** should be at least 32 bytes of random hex. Generate with `openssl rand -hex 32`.
6. **TLS is required** for production deployments. The central server should be behind a reverse proxy with a valid certificate. See [central_server_deployment.md](central_server_deployment.md) for TLS setup.
