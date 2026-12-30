# Changelog

All notable changes to Vulture will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

**Security fixes** are recorded under a `### Security` heading naming the advisory
identifier (CVE / GHSA / PYSEC), the affected versions, and the remediation, and
are surfaced in the corresponding GitHub release notes — so every release that
fixes a vulnerability discloses it (OpenSSF Best Practices passing criterion).

## [Unreleased]

### Known limitations

- **Finding triage labels (thumbs FP/TP) are not yet functional.** The
  `audit_memories` table lacks the `fingerprint` column the label
  endpoint and the L4 memory-prior validation layer query, so labelling
  a finding logs a non-fatal error and the L4 layer is skipped. Audits,
  scanning, and all other validation layers are unaffected. Tracked for
  a follow-up release.

### Added

- **Feature 0111 — CBOM: secp256k1 signing through JS/TS blockchain and
  custody libraries.** The CBOM agent now inventories secp256k1 ECDSA keys,
  signatures and verifications made through ethers, viem, `@polkadot/keyring`,
  `@polkadot/util-crypto`, the Blockdaemon TSM SDK, `@noble/curves` /
  `@noble/secp256k1`, `elliptic`, `secp256k1` and `siwe`, plus bare quoted
  `'secp256k1'` labels. Each is classed by the existing policy (ECDSA on
  secp256k1: not approved, quantum-vulnerable, medium). A new optional row key,
  `imports`, counts such a row only in a file that imports the library; files
  that quote none of these packages run the old path. The eight libraries join
  the crypto catalog, and every catalogued library in the CycloneDX document now
  carries `vulture:crypto_library=true` (the docs said they were marked; they
  were not). The new rows give their curve and use only within their own
  file (row key `file_evidence`), so no existing finding in another file changes,
  up or down; in a directory, these rows' items and older items never give each
  other a curve or a use. SIWE `.verify(` counts only on a `SiweMessage`;
  `hardhat`, the ethers v5 `@ethersproject/*` packages (now catalogued) and Deno
  `npm:` imports open the gate; the keyring type may sit up to 4 lines below
  `new Keyring(`, inside its options object; an `elliptic` constructor of any
  name counts. No folder is skipped any more: a subfolder whose own manifest
  names any catalogued crypto library is still listed as a vendored copy
  (`vulture:vendored_path`), and its files are now scanned like the rest of the
  code (before, nothing inside it was read).

- **Feature 0110 — CBOM agent: a cryptography inventory with post-quantum
  readiness.** A new agent, `cbom`, lists the cryptography a repository uses
  (libraries from lock files and manifests, algorithm uses in code, keys and
  certificates, TLS settings in code and server config, owners from
  `CODEOWNERS`) and classes each item against NSA advisory PP-26-4956 (CNSA
  2.0 and CNSA 1.0): a class (`cnsa2`, `hybrid_approved`, `cnsa2_restricted`,
  `cnsa1_interim`, `not_approved`, `broken`, `unknown`, `not_covered`) and a
  quantum status (`shor_vulnerable`, `pq`, `symmetric`). Key establishment,
  signature, certificate and protocol items raise findings with the id
  `cbom.<function>.<family>`; symmetric and hash items are listed only. The
  result carries a readiness score over the in-scope items and a
  `pqc_readiness` block, and the agent writes a CycloneDX 1.6 document, stored
  per audit and served by `GET /api/audits/{id}/cbom` (`?format=csv` for a CSV
  download; a 404 names the reason: `not_requested`, `not_built`,
  `dropped_for_size`, `not_stored`). Skills only: no LLM, no network. The
  agent is **opt-in**: it runs only when `cbom` is named in `--types` or ticked
  in the UI, and no default type list includes it (`/api/agents` sends
  `explicit_only: true`; usage lines print `opt-in: cbom`). The results page
  gains a post-quantum readiness card and "Download CycloneDX" / "Download
  CSV" buttons, in all six locales; the Dashboard average leaves `cbom` out.
  Storage: Postgres migration 032 adds `audit_documents` and
  `audits.pqc_readiness` (SQLite gets the same at startup). The vendored
  CycloneDX 1.6, JSF, SPDX and SARIF 2.1.0 schemas and the advisory text are
  listed in `NOTICE` and `THIRD_PARTY_LICENSES.md`. See
  [docs/guides/cbom_agent.md](docs/guides/cbom_agent.md).

- **`vulture check`: an offline check of the current repository.** `vulture
  check --types cbom` runs the CBOM engine on your machine with the bundled
  Python runtime: no server, no API key, no network. It scans the whole
  repository by default, with the same ignore rules as a server audit;
  `--changed` (staged files), `--base REF` (changed since the merge base) or
  file names check a change set instead. It alerts only: exit 0 whatever it
  finds, unless you pass `--exit-on <severity>` (exit 1); exit 2 is a failed
  check, never a pass. `--output FORMAT[=PATH]` is repeatable, at most one to
  stdout, and writes `text`, `json` (`vulture-check/1`), `sarif`, `html`,
  `md`, `cyclonedx` and `csv`. The release ships the CI client as
  `vulture-ci` in `~/.vulture/bin` (signed and checksummed with the tarball,
  not linked on `PATH`); the native `vulture check` hands over to it. The CLI
  client's `vulture scan --output` gains `sarif`, `html` and `md`, plus
  `cyclonedx` and `csv` when `cbom` is in `--types`. See
  [docs/guides/cli_usage.md](docs/guides/cli_usage.md) and
  [docs/guides/ci_integration.md](docs/guides/ci_integration.md).

- **Feature 0108 — `vulture check` runs the CWE skills, with a gate per
  engine.** `vulture check --types cwe` runs the CWE agent's skills offline
  (no server, no LLM, no network) through one engine shared by every agent
  that can run offline; `--types cwe,cbom` runs both. Each engine has its own
  default gate: `cwe` blocks at `high`, `cbom` stays alert-only.
  `--exit-on <severity>` sets one floor for every engine, and `--exit-on none`
  turns every gate off. New: `--baseline FILE` / `--write-baseline FILE`
  (only new findings block; the file holds fingerprints and line numbers, no
  code); the formats `github` (annotations), `gitlab` (Code Quality) and
  `junit`; a new text layout with one summary line per engine and `--color`;
  SARIF rule help, `security-severity` and a category per mode
  (`vulture-check/<mode>/`); a site that `cwe` and `cbom` both report shown
  once, naming both engines (json keeps every row); a time limit for the
  whole run (`VULTURE_AGENT_MAX_AUDIT_SECONDS`, default 900 s, exit 2); a
  `partial` status that names each file an engine could not read and why; a
  note naming the ignore files and the baseline file in a change set; exit 2
  when a gated whole-repository run selects no file. The repository ships a
  pre-commit hook, `vulture-check` (`.pre-commit-hooks.yaml`), that checks
  the files pre-commit passes, so `pre-commit run --all-files` checks every
  tracked file. Every argument after the first `--` is a file name, also on
  Python releases whose argument parser would read it as a flag. See
  [docs/guides/cli_usage.md](docs/guides/cli_usage.md#vulture-check) and
  [docs/guides/ci_integration.md](docs/guides/ci_integration.md#offline-check-vulture-check).

- **Feature 0102 — Shared AST layer (`shared.ast`).** A structural layer in the
  shared agent library: tree-sitter parse tree → normalised file model → scopes
  and def-use → data flow inside one file, for JavaScript, TypeScript, Python,
  Go, Java, Rust, PHP, C and C++. It knows roles (generic concept words and
  structural positions), never libraries or frameworks. Parsing runs in
  isolated, spawned worker processes (no keys in their environment, resource
  limits, length-prefixed JSON validated at the boundary, killed and replaced on
  a timeout or crash); a file the layer cannot parse is scanned by the regex
  tier exactly as before. The CWE agent is the first consumer, for CWE-22,
  CWE-918 and CWE-78. New wire fields, all optional, so either side may be
  older: `validation.ast` and `validation.flow` on an AST-tier finding (top-level
  keys, never `checks[]`; persisted with no backend change), `ast_coverage` on
  the `result` snapshot (files parsed and fallen back with the reason, the
  declines, the tallies), and the `ast_decline` / `ast_decline_summary`
  thinking lines. The backend's lineage pass reads `ast_coverage` and holds a
  CWE-22/918/78 row `unconfirmed`, never `fixed`, when its file fell back to the
  regex tier in that scan. Parsing runs ahead of the consuming skill: while a
  skill decides one file, the workers already analyse its next owned files, so
  in the common case each file is parsed once per audit, with rows, declines
  and `ast_coverage` equal to a synchronous run's. A worker whose resident
  memory high-water exceeds 48 MB after a request is replaced
  (`ast_coverage.workers.recycled`). Ten new dependencies: the tree-sitter core
  and nine grammars (MIT). See
  [docs/architecture/ast_layer.md](docs/architecture/ast_layer.md) and
  [docs/architecture/agent_protocol.md](docs/architecture/agent_protocol.md).

- **Feature 0074 — verify masked values; merge records masked.** A finding's
  masked snippet can be verified against the scanned file: `GET
  /api/audits/{id}/findings/{fid}/masked` locates every masked value (line,
  column, kind) and returns the values only to an authorised human (an admin;
  locally, the signed-in session) and only while the file still matches the
  scan. The UI shows a "Show unmasked" switch in the finding detail; the MCP
  tool `vulture_verify_masked_values` returns locations and a UI link, never
  values. Nothing raw is stored. The descriptions of LLM rows merged into
  another row now get the same secret masking as every finding's description,
  in the agent and again in the backend.

- **Feature 0099 — Anonymous, caller-addressed message sends (CWE-799).** A new
  `resource_check` rule, `cwe.resource.anonymous_message_send`, reports a handler
  that lets a caller with no authenticated principal make the server send an
  e-mail / SMS / OTP / magic link to an address the caller chose, with no
  human-verification step gating it. Language- and framework-independent: it
  reads identifier meaning, the recipient's data flow inside the handler (and
  one same-file helper), and whether a principal or CAPTCHA actually gates the
  send. High, or medium when a quota is in scope. No new environment flag; the
  CWE literal set and skill count are unchanged.

- **Feature 0044 — Native installer (Mode E):** `curl … install.sh | sh`
  produces a Docker-less single-user install under `~/.vulture/`. Ships
  a bundled python-build-standalone, SQLite-backed daemon, and the SPA
  served as embedded assets straight from the Go binary. Includes new
  `vulture {start, stop, status, logs, doctor, uninstall}` subcommands,
  cosign-signed release tarballs with SBOM + Trivy CVE gate, and a
  19-item security-invariant spec. See
  [docs/features/0044_native_installer](docs/features/0044_native_installer/).
- **Repo-hygiene & security primitives:** CODEOWNERS enforcement on
  security-critical paths; `.trivyignore` / `.pip-audit-ignore`
  90-day-expiry allowlist; install.sh re-validates `VULTURE_HOME` before
  extract (TOCTOU mitigation); subprocess env scrubber drops
  `LD_PRELOAD` / `PYTHONPATH` / `DYLD_INSERT_LIBRARIES` from agent env;
  field-name allow-list logger redactor; append-only audit log for
  security events; LLM endpoint URL validator rejects cleartext non-loopback.
- **CWE detector simplifications:** PATH_TRAVERSAL_PATTERNS collapsed
  from 9 regexes to 2 (hot-path win); 104 dual-contract lock-in tests
  added to guard against false-negative blunders.
- **Feature 0098 — Offline skills gate (`vulture-offline-skills`).** Runs the
  CWE agent's deterministic skills over a list of files with no backend, no
  database and no LLM, for a pre-commit hook or a CI job, and gives the verdict
  the full audit would give with the LLM off (same skill set, redaction,
  skill-vs-skill collapse and L1/L2 validate stage). Exit codes: `0` no blocking
  finding, `1` blocking findings at or above `--severity` (default `high`), `2`
  tool or usage error (the verdict is withheld), and `128 + signal` when stopped
  by SIGTERM/SIGHUP. `--format json` prints a schema `1` report (`findings`,
  `blocking`, `errors`, `scanned`, `not_scanned`, `outside_root`). It runs
  without installing anything first-party:
  `PYTHONPATH=vulture/agents/cwe:vulture/agents/shared python -m cwe_agent.offline FILE...`
  after installing the hashed lockfile into a dedicated virtualenv. See
  [docs/guides/offline_skills_gate.md](docs/guides/offline_skills_gate.md).
- **Feature 0097 — access-control guard-application checks (CWE-807 /
  CWE-290).** Three `access_control` checks report an authentication or
  authorisation guard that a client-controlled request attribute can skip:
  - `cwe.access_control.guard_skip_by_request_attr` (CWE-807): a branch on a
    header, cookie, query or body value that skips the guard (returns early or
    calls through) or grants access, ahead of the guard's deny;
  - `cwe.access_control.spoofable_identity_guard` (CWE-290): the same, keyed on
    a spoofable identity attribute (`X-Forwarded-For`, `Host`, `User-Agent`,
    `Referer`);
  - `cwe.access_control.guard_excluded_by_request_attr` (CWE-807): a framework
    hook or route matcher that excludes requests by a request attribute (for
    example a Next.js middleware `matcher` with a `missing` header condition, or
    a Rails `before_action ... unless:`).

  They do not fire when the attribute is compared with a value the client
  cannot know (a server-held secret, also one whose same-file literal is only a
  default overridden elsewhere, or a CSRF double-submit token), when a verifying
  call (not a CSRF validator) is conjoined with the read, on a feature or
  challenge gate answering 403, or on a route handler returning a DTO early. They reach Rails `before_action` `if:`/`unless:`, Spring
  `preHandle`, ASP.NET `_next`, Auth.js middleware re-exports, Go and Express
  identity accessors, Echo `ErrUnauthorized`, Koa cookies, Flask
  `"X" in request.headers`, principal providers (a FastAPI dependency, a
  Passport `validate()`) that return a principal, a comparison of one request
  read with another, and the
  `export const config = { matcher }` shorthand. The access_control section of
  the CWE agent's SKILLS.md lists what they do not reach.

### Changed

- **BREAKING: Python 3.14 is the only supported Python.** The agents, the MCP
  server, the Docker images, the Opengrep plugin and the Python bundled in the
  native release all move from 3.12 to 3.14 (bundled: 3.14.11), and the
  lockfiles are resolved for 3.14 with no package version changed. A native
  release that bundles Python needs nothing from you. For a release without it,
  the installer now looks for Python 3.14 and no longer uses 3.12 or 3.13: on
  such a host, install Python 3.14 or use Docker, else the install is CLI-only
  (the installer says so). Re-running `install.sh` replaces an older 3.12
  runtime and keeps your data and settings.
- **`vulture check` SARIF names its own category (feature 0108).** Its
  `automationDetails.id` is `vulture-check/<mode>/` (`full`, `changed`,
  `base` or `files`), and upload-sarif's `category` input cannot change it.
  If you used the shipped CBOM recipe, which uploaded with
  `category: vulture-cbom`, its alerts now arrive under
  `vulture-check/full/`: delete the old `vulture-cbom` configuration once in
  the repository's code scanning settings, so its alerts do not stay open.
  Upload SARIF only from whole-repository runs, one per workflow run.
- **`vulture-offline-skills` is superseded by `vulture check --types cwe`
  (feature 0108).** The old runner stays for existing hooks.
- **One set of test targets for every feature (feature 0108).** `make e2e-ui` runs all
  browser specs in the Playwright image, and CI now does the same; before, CI ran only one
  of them. `make coverage-gate` holds the files listed in `scripts/coverage-gate.txt` to
  100% coverage, and fails on a listed file that no test reaches. `make install-matrix`
  checks every engine type the installed binary lists. They replace `e2e-ui-0110`,
  `coverage-0110` and `install-matrix-0110`.
- **Go 1.27.** The backend and the CLI build with Go 1.27.5 (was 1.26.12). TLS
  connections keep offering the post-quantum hybrid key exchange X25519MLKEM768
  by default, and Go 1.27 adds ML-DSA signatures to TLS 1.3, certificates and
  the standard library. CI's golangci-lint moves to v2.16.0, because the older
  one does not run on Go 1.27. Building from source needs Go 1.27 or later.
- **Cyclomatic complexity below 5 is now enforced in CI.** `make complexity`
  (`scripts/complexity_gate.py`) measures every product function in
  `backend/`, `cli/` and `agents/` (tests excluded) with gocyclo v0.6.0 and
  radon, and a new `complexity` CI job runs it; the old report-only steps,
  which always passed, are gone. The 1,129 functions already at 5 or more are
  listed in `scripts/complexity_baseline.txt`: any other function at 5+, a
  listed one that grew, or a listed one now fixed but still listed fails the
  gate, so the list only shrinks (`make complexity-update`). 44 older Go
  functions over 10 were refactored below 10 first.

- **An unknown `vulture scan --output` value now warns.** It still writes the
  text summary with the usual exit code, so older CI jobs keep passing, but
  stderr now says `Warning: unknown --output "<value>", writing the text
  summary (want ...)`. The same holds for `vulture prove --output`. `vulture
  check --output` is strict (exit 2). Before, the fallback was silent.

- **The CBOM score ring reads "n/a" when there is nothing to score.** When a
  `cbom` run completes and finds no key-establishment, signature, certificate
  or TLS use (`pqc_readiness.status` is `complete` and `in_scope_total` is 0),
  the results page shows "n/a" instead of a bare 100. A failed or partial run
  keeps its 0. The stored score is unchanged (100), so API readers should
  check `in_scope_total`.

- **Callee names are resolved only at call sites where they can affect a finding
  (feature 0106.1), a follow-up to feature 0102.** On a file the AST layer parses, a
  bare call's name is now resolved to a definition only where the answer can shape the
  site: where it could change the site's key, bind a partial application, name an
  import, or resolve to a function defined in the same file. Elsewhere the name stays
  unresolved and the callee's function scope is never analysed.
  - **No change in findings.** Findings are unchanged on every corpus and target
    measured.
  - **Faster where the analysis was being discarded.** Analysis of TypeScript code
    was about 13% faster on one large TypeScript corpus, a gain within that
    corpus's run-to-run spread; other languages are unchanged within measurement
    noise.

  No new flag, no wire, schema or backend change. Upgrade: restart the agents; rebuild
  `vulture-agent-base` before the agent images. Rollback is a code revert and a redeploy
  of the agents. See [docs/architecture/ast_layer.md](docs/architecture/ast_layer.md).

- **L5 judge: a refuted claim dismisses a finding.** The judge now answers a second question
  per finding, `claim_holds`: does the weakness the finding claims exist at all, separately
  from how exploitable it is. A low exploitability score still never dismisses anything,
  because a true but low-impact finding (an unlogged authentication failure) scores low too.
  A verdict that refutes the claim goes to `likely_fp` on its own, deterministic findings
  included, and keeps its confidence. It must meet four conditions:
  - `claim_holds` is literally `false` and `exploitable` is below 0.5;
  - `window_sufficient` is literally `true`;
  - `evidence_line` is a real line of the finding's own file;
  - the finding's class is not a policy class.

  The RC6 cap and the policy exemption neutralise it like any other demotion, and an
  operator's positive label outranks it. The voter changes in both languages and gains
  parity cases. The judge prompt adds a `validate/claim` section and both judge manifests
  move to version 7. The verdict cache key moves to `v10-claim`, so the first run after
  upgrading judges from a cold cache.
- **Node.js 24.** CI (`NODE_VERSION`), the release workflow's two `setup-node` steps and the
  frontend image's build stage (`node:24-alpine`) move from Node 22 to 24; the frontend's
  install, type check, build and vitest suite pass on 24. `frontend/package.json` `engines`
  stays `>=22.19.0`, so Node 22 still builds it. The `setup-pinned-uv` composite's
  `astral-sh/setup-uv` pin moves from v6.1.0 (a node20 action, deprecated on GitHub's runners)
  to v10.3.3 (node24); Dependabot does not scan `.github/actions/`, so that pin is bumped by hand.

- **CWE-78 command look-alikes; CWE-89 at command calls (feature 0105), a follow-up to features
  0102 and 0104.** On a file the AST layer parses, a command-keyed call (`exec`, `system`, …) is
  now classed by its receiver and its program argument before it is reported, so a call whose
  receiver shows it runs no process, or one on a value receiver with no command evidence whose
  argument is SQL statement text, is no longer a CWE-78 row. What changes:
  - **Look-alikes are not reported.** A command call on a regex receiver (a regex literal, a
    name bound on every path to one or to a regex construction, or a receiver whose own name's
    last word is a regex word: `routeRegex.exec(url)`) reports nothing. A receiver bound to a
    regex on some paths only, or whose bindings are undecided, is no longer read as one unless
    its name says so, so it is now a sink (CWE-78; CWE-89 at statement text when the bindings
    are decided) where earlier versions reported nothing.
  - **Statement text is CWE-89.** A command call on a value receiver with no command, data-store
    or regex evidence whose argument opens exactly one SQL statement at the head of its leading
    literal (`remote.exec("DELETE FROM jobs WHERE id = " + id)`; that literal at most 8
    operators down) is reported as CWE-89 (`cwe.injection.sql`, the regex body's identity)
    instead of CWE-78, for every flow CWE-78 would have reported. A row the command parameter
    heuristic alone reported carries `validation.flow.heuristic = "statement_param"`, a new
    optional value.
  - **A data-store call fed by a real external source is CWE-89.** A command call on a receiver
    with data-store evidence (its chain words, or, on every path, the declared type of the
    parameter it is bound to or the chain of the call it is bound to; `tx`, `txn` and
    `transaction` now count) reports its flows with a real external origin as CWE-89, whatever
    the statement's shape, so `db.Exec("DELETE … " + r.FormValue("id"))`, which reported nothing
    before, now has a row. A flow fed only by a parameter, a program's own arguments (read
    anywhere but a C/C++ `main`) or the parameter-name hint is dropped there.
  - **`system` on a value needs command evidence.** A `system` call on a value receiver with no
    process or command-receiver word in its chain, its binding or its import, no data-store
    evidence, no regex receiver and no statement text (`palette.system(label)`) reports only
    flows with a real external origin, still as CWE-78, and drops one fed only by a parameter, a
    program's own arguments or the parameter-name hint. A bare `system(…)` and a namespace
    receiver (`std::system`, `posix.system`) are unchanged.
  - **Process evidence outranks.** A literal `shell=True`, or a process word in the callee, the
    receiver chain, its binding or the module it imports, keeps a call a process, so a
    data-store or regex receiver also named for a process (`procDb.exec(q)`,
    `PROCESS_RE.exec(…)`) is now a CWE-78 sink where nothing was reported before.
  - **The regex CWE-89 body wins.** It still runs on every line; an AST CWE-89 row is added only
    at a call no regex CWE-89 row covers.
  - **Line numbering.** The CWE-22, CWE-78 and CWE-918 heads now read each line of their loop as
    the parse tree's line it lies on. On a file with a form feed, a vertical tab or another
    break the loop splits at and the parse tree does not (`\x1c`–`\x1e`, `\x85`, U+2028,
    U+2029), the lines an AST row silences the regex siblings on, and whether the loop reads its
    sink line, now follow the parse tree, so such a file's rows of those checks can change.
  - **Lineage on upgrade.** The effect is per file: a lineage key carries no line, and an AST
    CWE-89 row has the regex body's check id, title and category, so a file's CWE-89 rows of
    both tiers share one lineage row. On the first scan of an existing target, a file's CWE-78
    lineage row closes as `fixed` when the last CWE-78 row in it goes, whether the AST tier now
    reports that call as CWE-89 or not at all. A re-labelled call's CWE-89 row (another check id
    and category, so another lineage row than the CWE-78 one) joins the file's CWE-89 lineage
    row, opening one only where the file had no CWE-89 row of either tier, and reopening it as
    `regression` where that lineage row was closed `fixed`. A row the new rules add (at a
    data-store call fed by a real external source, where process evidence outranks a data-store
    or regex receiver, or at a receiver bound to a regex on some paths only or whose bindings
    are undecided) joins the file's lineage row of its category the same way. A revert reopens a
    closed CWE-78 lineage row as `regression`, and closes the CWE-89 one as `fixed` only when no
    regex CWE-89 row remains in the file.
  - **A CWE-89 row on a file that falls back to the regex tier is held, not closed.** The
    backend's lineage pass already held `unconfirmed`, rather than closing as `fixed`, a
    deterministic CWE-22, CWE-78 or CWE-918 row the scan stopped reporting, when the agent
    reported that its file fell back to the regex tier (for any reason but `unsupported`: a
    parse error, a cap, a worker timeout, crash or refused answer), and every such row of the
    agent when its parse-worker breaker tripped: the regex tier cannot reproduce an AST row, so
    its silence there proves nothing. It now holds CWE-89 rows too, so an AST CWE-89 row no
    longer closes as `fixed` on such a scan, only to reopen as a `regression` once the file
    parses again. A lineage row carries no check id, so a regex CWE-89 row the scan stopped
    reporting there is held too, until a scan parses the file again: on a file that keeps
    falling back (a parse error, a node or depth cap), such a row stays `unconfirmed` even when
    the code was fixed.
  - **Known gaps** (accepted, listed in the CWE agent's `SKILLS.md`): names are the evasion
    surface (a receiver named or bound to a regex, or named or typed for a data store, loses or
    re-labels its rows, though a flow with a real external origin at a data store is still
    reported); a `system` call fed by a real external origin that runs no process
    (`logger.system(req.body.msg)`) stays CWE-78; a statement call can get no row of its own
    when the regex tier's row for an earlier request-built query covers it, or when it shares
    its opening line with another call that reports CWE-89 (a statement-text or data-store
    call); and another statement written on a line the cover reads (the call's, or one of its
    arguments') can make two statements read as one finding, or one as two.
  - **Upgrade notes:** upgrade the backend with the agents, and deploy it before them: an older
    backend closes a file's CWE-89 lineage row as `fixed` when the file falls back to the regex
    tier, unless the scan still reports a regex CWE-89 row in that file. A `docker compose`
    stack takes the agents' shared code from the `vulture-agent-base` image, which
    `docker compose up --build` does not rebuild, so rebuild it before the agent images with
    `docker build -t vulture-agent-base:latest -f agents/Dockerfile.base agents/`, or the CWE
    agent cannot import the new shared module. The AST answer schema is now 3, and parse workers
    and the agent must agree on it (an answer of another schema is refused and its file falls
    back to the regex tier), so restart a running agent stack after the upgrade.

  No new flag. The one backend change is the lineage guard's category set (CWE-89 added); an
  older agent sends no AST CWE-89 row, so a newer backend then holds only regex CWE-89 rows, an
  over-hold that never closes a row wrongly. On the wire nothing changes shape: a
  `cwe.injection.sql` row may now carry the AST tier's `validation.ast` and `validation.flow`
  (family `command`), `validation.flow.sinks` on a group row, and `validation.flow.heuristic`
  `"param_hint"` or the new optional value `"statement_param"`; Go stores and serves them with
  the blob. Like an AST CWE-78 row, an AST CWE-89 row carries `evidence_quote` (the sink line)
  and none of the regex row's `verification_hints` or `requires_context`. Rollback is a code
  revert and a redeploy of the agents (rebuild `vulture-agent-base` first); a backend left on
  this release holds as above. See the CWE agent's `SKILLS.md` (*Command look-alikes and
  CWE-89*), [docs/architecture/ast_layer.md](docs/architecture/ast_layer.md) and
  [docs/architecture/agent_protocol.md](docs/architecture/agent_protocol.md).

- **AST-tier precision for CWE-22, CWE-78 and CWE-918 (feature 0104), a follow-up to feature
  0102.** Rows the parameter-name hint alone sources are labelled and grouped, never silenced,
  and four structural readings remove false positives the hint and generic words produced. What
  changes on a file the AST layer parses:
  - **Hint-only rows are labelled.** A row whose only external origin is the parameter-name
    hint (a path-like parameter of an entry function, `external:param_hint`) carries
    `validation.flow.heuristic = "param_hint"`. A row with the hint and any other external origin
    carries none, and where a hint-only flow and a request flow report at one sink line, the
    request flow's row is the one emitted.
  - **A file's hint-only rows of one check id become one row.** When every CWE-22 (or CWE-78)
    row of a file is hint-only and there are 2 to 64 of them, the agent reports one row at the
    lowest sink line, with `validation.flow.sinks` listing every member's sink line and a
    description naming their count. The fold runs after the code window and before the validate
    stage, and is refused when a member row is missing, carries a merge record, or stands beside
    another row that one line reconciles with it; the validate stage re-checks every member on
    its own reads and restores the members' rows when any validates differently from the anchor
    or a rollup parent would stand over the group.
  - **Existence probes (CWE-22, JavaScript and TypeScript).** A probe (`exists`, `stat`,
    `access`, `lstat`, `isfile`, `isdir`, and their synchronous twins) whose argument is the
    hinted parameter itself is declined with the recorded label `probe:param_hint`, streamed as an
    `ast_decline` line and counted like the other labels. A composed argument, a function passed
    by reference, and every other language still report.
  - **Digests.** A call whose exact key is `hash` or `hexdigest` is a `numeric` sanitiser: its
    output cannot carry `../`, a URL or a shell word. The rule is off in a file that binds that
    name itself (a function, an assignment, an object key or a class field); an imported name or
    a parameter keeps it.
  - **Go.** A bare call to a predeclared function the file does not define (`delete(m, k)`) is
    no HTTP-client evidence by itself, so no SSRF sink unless its argument is URL-shaped (a map
    named with a URL word still reports, a kept false positive); a bare call is never a language
    global, so a same-package helper (`open(x)`) is no path sink by the generic-verb rule; and
    `readall` is a generic verb, so a reader drain (`io.ReadAll(r)`) is a path sink only with
    file-system evidence.
  - **Lineage on upgrade.** The rules move deterministic rows with no change of file. On the
    first scan of an existing target, CWE-22/78/918 rows the AST tier no longer reports close as
    `fixed` (a revert reopens them as `regression`); a line such a row stood on may now carry a
    CWE-73 row, since the regex claim takes a span the AST tier stopped claiming; the rollup
    parent over a now-grouped file's rows closes as `fixed` once; and another agent's row at a
    member line other than the anchor no longer meets an AST row there, so it may persist on its
    own where the AST row used to win.
  - **Known gaps** (accepted, listed in the CWE agent's `SKILLS.md`): a non-digest helper named
    `hash` defined in another file is read as a digest; a password-hash output is numeric; a file
    that binds `hash` to a digest result or an options key loses the digest rule for that file
    (the behaviour before this release); `.digest('hex')` is no digest key; a package that
    defines `delete` in another file is read as using the builtin; an existence probe in an
    exported helper declines even when a caller in another file passes it a request value.

  No new flag and no backend change; both wire additions are optional values inside
  `validation.flow`. Rollback is a code revert and a redeploy of the agents. See
  [docs/architecture/ast_layer.md](docs/architecture/ast_layer.md) and
  [docs/architecture/agent_protocol.md](docs/architecture/agent_protocol.md).

- **Every local Python environment is built from a hashed lockfile, and nothing else.**
  `scripts/vulture.sh build agents`, `make build-agents` and `make test-mcp` used to resolve
  dependencies fresh from the index with `pip install -e`, and the build also upgraded pip and
  built the first-party packages with an unpinned `hatchling`. When the dev launcher found no
  uvicorn, it ran the same `pip install -e`, retried with `--break-system-packages`, into
  whatever Python it found. All of that bypassed the lockfile's cooldown
  (`scripts/lock-date.txt`) and the CI pip-audit gate, so an environment could hold versions
  newer than the cooldown allows, or known-vulnerable ones: litellm 1.108 caps filelock below 4,
  and every filelock 3 release carries the advisories that filelock 4.2.1 fixes. Now:
  - `scripts/locked-venv.sh` builds each venv from one lockfile: wheels only, each checked
    against its hash. pip runs from the build interpreter, so the venv has no pip of its own,
    and first-party packages load from the checkout through a path file, as the launcher's
    `PYTHONPATH` already loads them. The venv keeps a copy of its lockfile. It is recreated
    when the lockfile changes, which drops anything installed outside it, and is left alone
    otherwise. The build needs pip 22.3 or later in the interpreter that runs it.
  - `agents/.venv`, which the launcher runs, holds `agents/requirements-frozen.txt`, the set
    the release ships. `make test-agents`, `make e2e` and `make coverage` now run in
    `agents/.venv-dev`, built from the new `agents/requirements-dev-frozen.txt`: every runtime
    pin, held, plus the agents' `dev` extras. `make test-mcp` builds `mcp/.venv` from the new
    `mcp/requirements-dev-frozen.txt`. `make freeze-deps` writes all three under the same
    cooldown, and `check-lockfile.sh`, `check-lockfile-installable.sh` and the CI pip-audit
    gate cover all three. `make build-agents-force` is gone: a re-lock changes the lockfile,
    and that rebuilds the venv.
  - CI tests in the same venvs, built the same way. Its agent, MCP, CWE corpus and promptlint
    jobs, and the nightly corpus sweep, used to `pip install -e` the agents (and an unpinned
    radon) and resolve fresh on every run; they now run `make build-agents-dev` or
    `make test-mcp`. `make cwe-corpus` and `make cwe-corpus-full` build and use
    `agents/.venv-dev` too, where they used `agents/.venv` when present and the `python` on
    your `PATH` otherwise.
  - CI's tools come from a lockfile too. `scripts/requirements-tools-frozen.txt`, generated
    with the others from `scripts/requirements-tools.in`, holds ruff (the version the agents'
    dev extra pins) and pip-audit 2.10.1. `make build-tools` builds `.venv-tools` from it, and
    CI's lint and pip-audit jobs, the security digest and the release's `scan` job run their
    ruff and pip-audit from it, where they installed ruff and pip-audit by version without
    hashes, or pip-audit with no version at all. `make lint` uses its ruff. CI's pip-audit
    audits this lockfile as well.
  - The dev launcher, finding no uvicorn, runs `scripts/build.sh agents` and switches to that
    venv. It never installs into another interpreter.
  - `make` no longer installs the agents into the interpreter on your `PATH`. A copy an earlier
    `make build-agents` left there stays until you remove it.
  - The dev venv has no `vulture-offline-skills` console script; run
    `agents/.venv/bin/python -m cwe_agent.offline` instead.
- **The frontend's lint tooling uses minimatch 11.0.4.** eslint, `@eslint/config-array` and
  typescript-eslint still require minimatch `^10`, and every minimatch 10 release carries
  GHSA-g3hv-75wg-m249 (moderate: a crafted glob pattern costs quadratic CPU and memory), which is
  fixed only in 11.0.1. An npm `overrides` entry in `frontend/package.json` moves all three to 11.0.4,
  whose `Minimatch` class and `minimatch()` function, the only parts they use, are unchanged. It is a
  dev dependency and never reaches the built SPA. Remove the override once those packages depend on
  minimatch 11.
- **LiteLLM 1.103.10, from 1.100.4.** The agents' hashed lockfile
  (`agents/requirements-frozen.txt`) is regenerated by `scripts/gen-lockfile.sh`:
  - The `litellm<1.101.0` cap is gone from `agents/lockfile-constraints.txt`. It existed because
    litellm 1.92.0 shipped no macOS wheel; every release since 1.92.2 ships macOS x86_64 and arm64
    wheels again. `scripts/lock-date-packages.txt` admits litellm past the frozen snapshot date.
  - 1.103.10 is the newest litellm that allows a fixed `filelock`. litellm 1.104.0 through 1.108.0
    cap `filelock<4`, and every filelock 3.x carries 13 advisories (GHSA-v4x8-3wr5-3wq8 and others)
    fixed only in 4.2.1. A new security floor `filelock>=4.2.1` in the constraints file holds litellm
    there until a stable release allows filelock 4 (1.109.0rc1 does); a re-lock then moves it with no
    edit. The OpenAI SDK (2.54.0), the Agents SDK (0.20.0) and filelock (4.2.4) do not move.
  - The lockfile now lists litellm's own requirements that the earlier bump to 1.100.4 left out:
    `boto3`, `botocore`, `s3transfer`, `jmespath`, `python-dateutil`, `six`, `pydantic-settings`, and
    `h2` / `hpack` / `hyperframe` for `httpx[http2]`. Without them a hash-checked install from the
    lockfile failed (`pydantic-settings` not pinned).
  - The two litellm waivers in `.trivyignore` are removed: CVE-2026-114612 / GHSA-7hp6-4w63-5g45
    is fixed in 1.100.4, and GHSA-g5ff-637f-6q2m in 1.95.0.
- **The bundled SAST plugin is now `opengrep` 0.2.0, replacing `semgrep` (feature 0102).** Vulture may
  not redistribute Semgrep's proprietary engine, which the official Semgrep image carries, nor use the
  Semgrep Registry's rules, whose licence allows internal use only. The plugin now:
  - runs [Opengrep](https://github.com/opengrep/opengrep) 1.33.1 (LGPL-2.1), which the image build on
    your machine downloads from Opengrep's release and checks against a pinned sha256 per architecture,
    on a digest-pinned `python:3.12-slim` base, with the wrapper's packages hash-locked;
  - scans with bundled rules only, offline: Vulture's own, plus GitLab `sast-rules` (MIT and
    Apache-2.0 folders) and 0xdea (MIT), each file pinned by sha256 with its licence in
    `rules/RULESET_SNAPSHOT.json`. No `p/…` or `r/…` Registry pack can reach the engine;
    `config.rule_sets` (bundled set names) replaces `config.rule_packs`, which is ignored;
  - returns real code snippets (Semgrep CE without a login answered `requires login`), sends no usage
    metrics, and follows taint across functions within a file (`--taint-intrafile`). It still skips test
    code (`test/`, `tests/`, `*_test.go`), now as explicit excludes: `.semgrepignore` files are ignored,
    since the engine's default also matched a scan root's own ancestors.

  Findings carry `agent_type` and `provenance` `opengrep`; the results-page "tier not active" notice
  matches the `opengrep` plugin only, so an older audit's `semgrep` notice no longer shows the banner.

- **The folders Vulture skips by default are listed in one file, not in code.**
  `default.vultureignore` at the repository root, in `.vultureignore` syntax, replaces the walker's
  `SKIP_DIRS` list, the backend staging copy's list, the source file count's list and the opengrep
  plugin's excludes, which had drifted apart; the scanner, the backend and the plugin each build
  from their own directory and carry a byte-identical copy that their tests compare with it. A project brings a listed folder back with a
  negation in its root `.vultureignore` (`!build/` for every `build` directory, `!web/build/` for
  that one only); a `.gitignore` cannot. Only the version-control stores (`.git`, `.svn`, `.hg`,
  `.bzr`) and Python virtualenvs (by `pyvenv.cfg`) stay in code, and neither can be brought back.
  `docs/guides/vultureignore-howto.md` documents the rules with examples. What changes:
  - the staged copy a container plugin scans, and the opengrep plugin, now leave out what the agents
    leave out: test data (`fixtures`, `testdata`, `snapshots`), `.claude`, `.eclipse`, backup folders
    (`*-backup`, `*_old`, ...), `third_party`, `obj`, `htmlcov`, `.pulumi`, `playwright-report` and
    `test-results`, so opengrep reports fewer findings on a tree holding them. Both now include
    `out` and `.mvn`, which the agents never skipped; the agents now skip `.gradle` (a build cache);
  - the staged copy honours `!` negations in `.gitignore` and `.vultureignore`, as git and the
    scanner do, and its `.vultureignore` overrides every `.gitignore`;
  - backup folders match case-sensitively: `src-backup/` is skipped, `Src-Backup/` is scanned;
  - the source file count skips the same folders, so it is lower for a tree holding them.

- **CWE-22, CWE-918 and CWE-78 rows come from the AST layer on parsed files
  (feature 0102).** On a JavaScript, TypeScript, Go, Java, Rust, PHP or Python
  file that parses with no error, `cwe.input_validation.path_traversal`,
  `cwe.injection.ssrf` and `cwe.injection.command` are decided by data flow
  inside the file instead of line patterns; on C and C++ files only CWE-22 and
  CWE-78 are (CWE-918 stays regex there). What changes for consumers:
  - **Rows anchor at the sink line** (`line_start == line_end`), where the
    regex tier anchored at the line its pattern matched, so a row both tiers
    produce may move line on the first scan after the upgrade and whenever its
    file moves between tiers. The check id, category, title, severity and
    recommendation are unchanged, and lineage identity carries no line.
  - **Declines are visible.** A flow the layer does not report because a
    sanitiser or a guard covers it is streamed as an `ast_decline` thinking
    line, and every audit's skill phase ends with one `ast_decline_summary`
    line. A sink reached only by values of unknown origin is counted, not
    reported, except the CWE-78 command parameter heuristic (rows marked
    `validation.flow.heuristic = "command_param"`). That heuristic also reports
    a parameter that is the whole command of a command builtin of the
    language's own table (`new ProcessBuilder(cmd)`, Rust `Command::new(cmd)`,
    C `posix_spawn`).
  - **Shapes the regex tier flagged by pattern alone change on a parsed file.**
    A command sink reached only by a parameter no caller in the file binds
    (`Runtime.getRuntime().exec(cmd)`, PHP `passthru($cmd)`, `proc_open($cmd,
    …)`) is counted, not reported, unless the heuristic above names it; a
    command with a constant argument (`shell_exec("ls -la")`) is not reported,
    and no other check flags its presence (CWE-676 has not covered execution
    calls since feature 0060); a request value in a later argument after a
    literal program (`new ProcessBuilder("tar", "-C" + v)`) is no command
    injection. For SSRF a source is followed through the whole file, not a
    25-line window, and words near the sink (a `validate_url` call on another
    variable, an `allowed_hosts` list) no longer suppress a row — only a check
    of the sink's own argument does. Files that do not parse keep every regex
    behaviour.
  - **Precision rules.** The layer reads generic concept words structurally,
    never library names. A generic HTTP verb (`get`, `put`, `delete`,
    `request`, …) is an SSRF sink only with HTTP-client evidence (no receiver,
    a client or transport word on the receiver, or a URL-shaped argument), and
    never on a receiver bound to a collection, so a map read keyed by a request
    value (`users.get(req.cookies.token)`) does not report. A command key on a
    regex or data-store receiver (`re.exec(s)`, `db.exec(sql)`) runs no
    process, and a multi-word callee reaches a command key only through an
    exact leading key plus a process word on the callee, on its receiver or
    in the module its import names, so `cp.execFile(cmd)` after
    `const cp = require("child_process")` is a command sink. A container word
    (`params`, `payload`, `body`, `query`, `headers`, …) names a request
    source only on a request-rooted chain, in a function in handler context
    or through a framework's extractor type. A dominating call statement such
    as `assertInsideRoot(p)` (a validation verb plus a role word, taking the
    flowing value) guards its role, a call returning a containment-checked
    path is a sanitiser, and a same-file function that tests its parameter
    and exits early guards its callers. Such a check, or an early exit, before
    a sink guards it from any block enclosing the sink within its function,
    so a later `if` with no check of its own no longer hides it; neither
    reaches into a callback that holds the sink. A synchronous twin of a path
    API (`fs.mkdirSync`, `fs.existsSync`) is a CWE-22 sink, and a generic file
    verb (`open`, `copy`, `save`, …) is one only with file-system evidence: a
    file-system word on the callee or receiver chain or in the path of the
    module its import names, or a call to a language global such as Python's
    `open`. The parameter-name hint (`fileName`, `dest_path`) applies only to
    a function a caller in another file can reach: an exported one (a class
    exported by name contributes its methods, in TypeScript as in
    JavaScript), or a public top-level one nothing in the file calls. A
    program's own arguments (`process.argv`, `sys.argv`) are no external
    source, except the `argv` of a C/C++ `main`; elsewhere they report only
    through the command parameter heuristic, when shelled or built into a
    command. Measured skills-only against the previous release on two public
    codebases, rows on the three ids go from 9 to 12 on one (4 true positives
    added, 7 false positives removed, 6 false positives added) and from 149
    to 66 on the other (127 false positives removed, 44 added; every added
    row was read and none is a true positive, nor is any of the previous
    release's rows).
    The gaps that remain are listed in the CWE agent's `SKILLS.md`.
  - **Row sets change.** Multi-statement flows, call results and same-file
    helpers are now reported; regex rows the flow does not support are not.
    Under `VULTURE_LINEAGE_FIX_MODE=evidence` (the default) a deterministic row
    a scan no longer reports closes as FIXED, so the first scan of an existing
    target after upgrading marks such rows fixed; rows on files that fell back
    to the regex tier are held `unconfirmed`. On a parsed file CWE-36 and CWE-23
    still take a path line before CWE-22. The known gaps, including path APIs
    the layer has no sink key for, are listed in the CWE agent's `SKILLS.md`.
  - **No flag.** Ownership is decided per file by the parse outcome alone;
    rollback is a code revert of the CWE consumer heads and a redeploy. Deploy
    the backend before the agents, so its lineage guard is in place when an
    agent with the layer reports.

- **The CWE agent's GENERATE prompt states the computed coverage counts**
  (171 CWE-ID `category` literals across 24 dedicated skills, N=81
  corpus-verified) instead of the stale ~73 / N=10. These are prompt bytes for
  every model family: the `generate/cwe` manifest is at version 6, and a unit
  test pins the stated counts to the values the code computes.

- **The CWE agent's GENERATE prompt states N=83 corpus-verified CWE types
  (feature 0102).** The AST tier's corpus group makes CWE-22 and CWE-918
  VERIFIED (CWE-78 stays VERIFIED on more fixtures), and the prompt's computed
  count follows: `generate/cwe` manifest version 8, goldens re-captured.

- **Finding-text masking is precise, for every agent (feature 0098).** Every
  finding's `code_snippet` and `description` are masked for secret SHAPES
  before any egress. The shapes are now a high-confidence set: provider tokens
  (OpenAI/Anthropic `sk-` keys, whatever their random body holds, a hyphen
  among its first characters included, GitHub classic and
  fine-grained, Slack tokens and webhook URLs, AWS key ids and secret keys,
  Stripe, npm, GitLab, SendGrid, Hugging Face, Google), JWTs, `Bearer`/`Basic`
  followed by a credential-looking value on the same line (a header value
  after `Authorization` or in quotes included), URL userinfo in any scheme case
  (an empty user too, `redis://:<password>@`), a connection-string `Password=`
  or `AccountKey=`, private-key BODIES (not just the header, in a numbered
  window, below the BEGIN row, as a one-line escaped key or a concatenation,
  with LF or CRLF line ends), and a hex value only on a line that names a
  credential (`SECRET_KEY_BASE=<hex>`, `headers["X-Api-Key"] = "<hex>"`,
  `define("SECRET_KEY", "<hex>")`, `apiKey := ...`, `ENV API_KEY <hex>`).
  Commit SHAs, image digests, UUIDs, MD5/SHA constants, hashes named as such
  (`cache_key`, `password_hash`, `commit`), CSS class names, CamelCase
  identifiers and prose that mentions Bearer or basic authentication are no
  longer masked, and masking never joins two lines. Logs keep the broader set:
  everything the previous log pattern masked is still masked there. A row that
  a secret finding cites is masked in every other finding's window, whatever
  CWE the secret skill gave it (a password in a config file is CWE-260); a row
  the structured redactor cannot mask (a bare key-body or value row) is
  replaced whole; and a triple-quoted literal is masked as one value, with the
  code around it redacted as before, instead of garbling to
  `"***REDACTED***""***REDACTED***`. Live `finding` events carry only the
  finding's own cited rows, since a neighbour's secret row is masked only once
  the whole batch is known. The `result` snapshot, and the rows persisted from
  it, carry the full, masked window; a finding the backend keeps from the live
  events because its agent sent no snapshot (a stalled or timed-out agent)
  carries only its cited rows. Masking is linear in the input size.
- **Offline gate CLI contract (feature 0098), refined before release.**
  Compared with the gate as first merged:
  - a working directory inside a directory that an audit of the discovered root
    prunes (`<repo>/build/proj`), with every file passed under it, exits `2`
    with `errors[].stage == "root"` instead of passing with "Nothing to gate";
    `--root` gates such a project as its own root;
  - an empty directory argument is a usage error (exit `2`) unless it holds a
    `.git` entry or the enclosing repository's `.gitmodules` declares it in a
    `[submodule "..."]` section (read as git reads it: any key case, quoted
    values, trailing comments);
  - an empty `--root ""` (an unset variable) is a usage error (exit `2`), not
    root discovery;
  - a file over its read cap is staged as a stand-in of the cap plus one byte
    and never copied, so a name-only check still sees it: a served database
    over 16MB now blocks, as in the full audit;
  - the `not_scanned` reason names the scanner's own cause (`extension outside
    the scan set`, `minified or bundled artefact`, `ignored or pruned path
    (<dir>/)`, `exceeds the scanner's read size cap (not copied)`); a file a
    skill reads by name (`.env.*`, a key file) over the cap gives only the cap;
  - text output, the stderr notes and argparse's usage errors escape control
    and format characters (every bidi control, zero-width marks), line
    separators and undecodable characters;
  - a stdout closed at startup exits `2` before anything is scanned; stderr is
    advisory, so a stderr that cannot be written changes neither the exit code
    nor the stdout report;
  - once a signal has started the cleanup, a second SIGTERM, SIGHUP or Ctrl-C
    no longer interrupts the removal of the temporary copy, and a signal the
    caller ignores (`nohup`) stays ignored.
- **Feature 0096 — OWASP Top 10 categories are labels, not duplicate
  findings.** The OWASP agent no longer re-emits each CWE finding as a second
  `agent_type = owasp` row with its own lineage and `VLT-` ref. It returns its
  edition's CWE→category table (mapping v1), and the backend labels the final,
  deduplicated CWE-categorised findings of every scan agent. A weakness is now
  persisted, counted and triaged once. What changes for consumers, for audits
  run after the upgrade:
  - **Agent protocol**: the backend asks for a mapping with `accepts_mapping: 1`,
    a top-level field of the OWASP agent's `/run` body. It is never a config
    key: an older backend forwards user config to agents, so the agent ignores
    `config.accepts_mapping` and the backend strips it from every agent's
    config. The presence of a `mapping` member on the result marks mapping mode
    for the rest of the run; such a result persists none of its rows. See
    [docs/architecture/agent_protocol.md](docs/architecture/agent_protocol.md).
  - **REST** (`GET /api/audits/{id}`) and **CLI JSON** output no longer contain
    `agent_type = owasp` rows. Findings gain `compliance_labels`:
    `[{framework, edition, category_id, category_name, cwe}]`, where `cwe`
    names the CWE the label came from (a dedup survivor keeps the categories of
    the rows it absorbed; `CWE-089` is read as `CWE-89`). Lineage rows gain
    `compliance_labels` keyed `framework:edition` (e.g. `owasp:2025`). The CLI
    human summary adds per-category counts under an "OWASP Top 10:<edition>"
    heading.
  - **Counts drop by the removed copies.** The webhook payload is unchanged in
    shape, but its `findings_count` no longer includes OWASP copies; audit
    totals, severity counts and `vulture scan --exit-on` count each weakness
    once. On an OWASP audit the copies can be close to half of all rows.
    `--exit-on` now prints `Exit 1: <n> finding(s) at or above <severity>
    (--exit-on)` to stderr when it fails the build.
  - **Comparison**: `GET /api/audits/{id}/comparison` leaves the older audit's
    OWASP copy rows out of the diff when the newer audit is in mapping mode, and
    reports them as `excluded_legacy_copies`; the finding counts reconcile with
    the classification (previous = persistent + changed + fixed, current =
    persistent + changed + new).
  - **MCP**: `vulture_get_findings` and `vulture_search_findings` gain
    `framework`, `category` and `edition` filters (`framework="owasp"`,
    `category="A07"`). `agent_type` stays a literal agent filter, so
    `agent_type="owasp"` matches only audits run before this change. With
    `framework`, older OWASP rows match too, carrying one label marked
    `"legacy": true`.
  - **Target aggregate**: `GET /api/targets/{key}/aggregate` accepts
    `framework=owasp&category=A07&edition=2025`; the three go together, and a
    partial or malformed filter is rejected with 400. Every response carries
    `label_editions`, the editions and categories the target's lineage rows
    carry, which the target report offers as its filter. The filter returns
    only lineage rows that carry labels, and no row has any at upgrade (see
    Upgrade below), so an empty answer right after the upgrade does not mean
    "no OWASP findings".
  - **Coverage**: the `owasp_coverage` persisted on the audit (GET
    `/api/audits/{id}`, and the replay once the broadcast TTL has passed) is
    authoritative. It keeps the agent's `mapped_count`; `found_cwes` /
    `found_count` / `status` and `unmapped_cwes` / `unmapped_count` are
    recomputed from the persisted findings, so a CWE whose only finding was
    deduplicated away is no longer reported as found. Under a `categories`
    subset, each unselected category reports 0 found and carries
    `"selected": false`: not checked, not clean. If the backend rejects the
    mapping, or the manifest is for another edition, the found and unmapped
    values are cleared; an unreadable manifest is not stored. Only the OWASP
    agent's result can supply it. The copy on the streamed OWASP `result`
    event is provisional: the agent's own manifest, counted before dedup over
    every category, with no `selected` key. SSE consumers should re-read the
    audit once it is terminal.
  - **Coverage ignores false positives**: the served `owasp_coverage` leaves
    out findings whose own lineage row is marked `false_positive`, so a
    category found only through them reads `clean-or-undetected`, and an
    unmapped CWE is dropped once all its findings are marked. Each category
    gains `false_positive_count`. `accepted_risk` and `resolved` still count.
    It is worked out each time the audit is read and the stored manifest is
    not changed, so clearing the mark restores the count; audits run before
    labels, and reads where lineage or the findings cannot be loaded, are
    served as stored. The results page shows the count on each
    category and refreshes the card after a status change.
  - **Results page**: an OWASP chip per label and an OWASP category filter; a
    coverage category filters the table when some finding carries its label.
    Labels appear live during a run on provisional, pre-dedup rows that the
    persisted rows replace at the end. Audits run before the change still list
    their OWASP rows, but after the upgrade those rows show no VLT ref or triage
    status: migration 031 folded their lineage into the twin finding's row, or
    retired it. Use the twin's ref and timeline for their history.
  - **Audit cache**: a cached audit that still holds OWASP copy rows is a miss,
    so the request runs fresh instead of replaying the old shape. With an
    upgraded agent the fresh run produces labels.
  - **Plugins**: `matches_check_id_prefix` entries starting `owasp.` match only
    OWASP copy rows, which only an older OWASP agent still produces. Match the
    CWE ids with `matches_cwe` instead.
  - **Upgrade**: at first start, migration 031 (SQLite: a one-shot step) folds
    existing OWASP lineage rows into the lineage row of the finding each was
    copied from, with a `merged` event on both; rows with no twin are retired.
    Twins keep their status, notes and ticket. If a triaged OWASP row disagrees
    with its twin the migration aborts, naming every disagreeing pair, and the
    backend does not start until each pair's statuses match. To recover, start
    the previous release against the same database (it ignores the
    `compliance_labels` columns, the only change left behind), set the statuses
    through the UI or `PATCH /api/lineage/{id}` (the twin's, to keep the OWASP
    row's decision; the OWASP row's, to drop it), then start the new release
    again. To avoid the stop, check before upgrading for triaged
    (`false_positive`, `accepted_risk`, `resolved`) OWASP lineage rows whose
    twin (same target, same file, same title without the `[Axx] ` prefix) has a
    different status. Existing lineage rows get no OWASP labels: the new column
    starts empty, and the fold does not move a folded row's category onto its
    twin. A row gains labels only when an OWASP-enabled scan with an upgraded
    agent sights it again, so run one per target to populate the aggregate's
    `framework` filter; a row that is never sighted again (a fixed finding,
    say) stays unlabelled.
  - **Version skew**: an older backend with a newer agent keeps the previous
    copy-row behaviour (the agent's copy mode is retained for one release). A
    newer backend with an older agent still gets copy rows; they are persisted
    as findings but create, update and close no lineage rows, since the OWASP
    agent no longer owns lineage in any mode. Such audits carry no labels, count
    the copies, and are never served from the cache. Upgrade the OWASP agent
    together with the backend. See
    [docs/guides/owasp_agent.md](docs/guides/owasp_agent.md).
- **Removed a hardcoded admin backdoor password** that shipped in early
  commits (rejected by hash at startup; the literal was purged from git
  history in the 0036 Phase 4 release scrub). The seeded local
  dev user (`admin@vulture.local`) now uses
  `$VULTURE_LOCAL_DEV_PASSWORD` if set, or a CSPRNG-generated 16-byte
  hex password logged once at backend startup. The `/api/auth/local-session`
  endpoint uses a new password-less `IssueLocalAdminToken` helper.
- Unified all repo-URL references to `github.com/bobinson/vulture`.
- **Native install (Mode E) now auto-detects a system Python for agents.**
  `VULTURE_USE_SYSTEM_PYTHON` became a tri-state: **unset = AUTO** (the new
  default — when a hashed agent lockfile ships and a host Python ≥ 3.12 is
  present, the installer provisions the agent venv automatically so agents +
  skills run via `vulture start` out of the box); `1` = REQUIRE (loud-fail if
  either is absent); `0` = DISABLE (force CLI-only). `--require-hashes`
  dependency verification and the `>=3.12` gate stay enforced on every install
  path; a hashless lockfile under AUTO warns and degrades to CLI-only rather
  than aborting. See
  [docs/features/0055_native_installer_hardening](docs/features/0055_native_installer_hardening/).
- **Honest install messaging.** Rewrote the CLI-only note (removed the false
  "CLI + skills still work" — skills run inside the agents): it now states that
  agent/LLM scanning needs a local Python ≥ 3.12 or Docker, while the CLI and
  web UI are installed and work. The post-install summary and quickstart adapt
  to whether agents were actually installed.

### Removed

- **Intel Mac (darwin-amd64) releases.** v0.0.21 is the last release with an Intel Mac tarball.
  cryptography ships no Intel macOS wheel after 48.0.1, so that build held every macOS install at
  48.0.1, under three advisories that could only be waived (PYSEC-2026-3552/3553/3554), and the
  lockfiles carried a macOS-only cap that Dependabot reported against each of them.
  - `release.yml` builds linux amd64/arm64 and darwin arm64, and `sign` and `release` expect 3
    tarballs and 22 assets. `vendor-pbs.yml`, `vendor-cosign.yml`, `build-release.sh` and
    `check-lockfile-installable.sh` no longer carry the Intel Mac target.
  - `install.sh` refuses an Intel Mac, naming the last release that has a build for it. A shell
    running under Rosetta on Apple Silicon reports x86_64; the installer detects it
    (`sysctl.proc_translated`) and installs the arm64 build, which runs there natively.
  - The cap is gone from `agents/lockfile-constraints.txt`, and with it `gen-lockfile.sh`'s check
    that the split survived: every lockfile pins cryptography 50.0.2 for every platform. Its
    waivers are gone from `.pip-audit-ignore` and `.trivyignore`, and the security digest no
    longer audits the cap. `scripts/tests/test_release_platforms.sh` replaces
    `test_lockfile_platform_split.sh` and fails if any of it comes back.
- **The Semgrep Registry tier of the bundled plugin (feature 0102):** the `p/security-audit` default, the
  `r/solidity` Solidity namespace with its `VULTURE_SEMGREP_DISABLE_SOLIDITY_REGISTRY` switch, the
  `SEMGREP_APP_TOKEN` / `--pro` path, `rules/rule_to_cwe.json` (Registry rule IDs; CWE now comes from each
  rule's own metadata) and the plugin's `VULTURE_SEMGREP_AUDIT_ROOT` / `VULTURE_SEMGREP_VENDORED_RULES`
  test hooks.

- **The `next_middleware_matcher` CWE skill and category (feature 0097).** Its
  Next.js matcher-bypass detection is one instance of the access_control
  route-matcher arm and is reported as
  `check_id: cwe.access_control.guard_excluded_by_request_attr` (CWE-807). A
  consumer filtering on the `next_middleware_matcher` category or on
  `cwe.next_middleware_matcher.bypass` must filter on that check id instead.

### Fixed

- **The agents' `list_files` tool on Python 3.13 and later:** a pattern ending in
  `**` (such as `src/**`) returned no file. It now lists every file below, as
  `Path.rglob` does since Python 3.13.
- **A file name that is not valid UTF-8 no longer fails an audit (feature
  0108).** A server audit or a `vulture check` over such a file failed at the
  last step with `UnicodeEncodeError`. It now finishes. The finding ids of
  files with valid names do not change.
- **0110 live CBOM scans: four defects found scanning OpenStack 2025.1 and a
  large private repository.**
  - **An audit with no source is refused unless it only names discover or
    prove.** `POST /api/audits` (and a pipeline's scan stage) used to accept an
    empty `source_id` with any agent: each agent then scanned its own working
    directory, and the run was stored as `completed`, scope `full`, score 100.
    It is now a 400 (`source_id is required: only discover and prove run
    without a source`); an empty `types` list (the default scanners) needs a
    source too. The agents' shared runner also refuses an empty or blank
    source path: one `ERROR:` line, no result, run `failed`.
  - **A pipeline with only a target URL runs discover, then prove.** Asking
    for `prove` used to add a scan stage even with no source; that scan read
    the agents' own folder, and its findings were fed to discover. Without a
    source, prove now needs discover alone: discover maps the live target and
    prove probes the endpoints it found. A `scan` stage without a source is
    refused with a 400 before anything is stored (it was a 500).
  - **One unreadable folder no longer fails a whole source.** The file count
    behind `POST /api/sources` stopped at the first folder it could not read
    (a database backup owned by another user) and answered 500. A folder below
    the root that cannot be read is now skipped, as the scanner skips it; an
    unreadable root still fails.
    Staging (the copy of a source a container plugin scans) had the same
    fault, for folders and for files: it now skips a folder or file it may
    not read; an unreadable root, and any error but permission, still fail.
  - **A folder the scanner cannot read is reported, not skipped in silence.**
    Before, a folder it was not allowed to list was skipped and the run still
    said complete; a folder it could not even search (mode 000) crashed the
    whole run on its `pyvenv.cfg` or `.gitignore` lookup. Now every agent's
    result carries `unreadable_dirs`, a `WARNING:` line names the folders, and
    `degraded_reason` says so (the results page shows it). Each such folder is
    also a pruned prefix, so lineage never marks a finding beneath it fixed.
    The CBOM agent lists each in `incomplete_sources` (`unreadable`), and its
    readiness is `partial` with score 0, as for any incomplete inventory (the
    run is not failed); its CycloneDX document says `incomplete`, and
    `vulture check` lists each folder as not scanned.
  - **CBOM: a PEM marker with no encoded body is not key material.** A
    `-----BEGIN CERTIFICATE-----` in a string constant, a regular expression
    or placeholder text was listed as an `unknown` certificate or key, with a
    finding and an `incomplete_sources` entry (5 of the 10 `UNKNOWN` findings
    on OpenStack). Such a block now gives nothing. A body counts when one of
    its lines is base64 alone or it holds a base64 run of 16 or more
    characters, so damaged, truncated or elided material is still `unknown`.
  - **CBOM: a PEM block never holds another BEGIN marker.** A list of
    marker constants (`b"-----BEGIN CERTIFICATE-----", b"-----BEGIN PKCS7-----",
    ...`) was paired with an END marker hundreds of lines later, and the code
    between was read as an `unknown` certificate (pqhunter); a truncated test
    block was likewise merged with the whole block after it. Each END marker
    now closes only the last BEGIN since the END before it (RFC 7468), so
    those give nothing, and the whole block is still read, at its own line.
  - **CWE: private keys are read with the shared PEM parser.** The CWE
    secret scan had its own PEM regex, with three flaws: a key written on one
    line with escaped `\n` (JSON, a string literal) kept its key material in
    the finding's snippet, unredacted; a pair of marker constants with code
    between them was a critical "Hardcoded private key"; and a key after a
    list of marker constants was reported at the first constant. It now uses
    `shared.crypto.pem`, the CBOM agent's parser, whose body rule
    (`has_body`) moved there from the CBOM agent; each block also carries
    the line of its END marker.
    The CWE weak-key check (`crypto_check`, an inline key's RSA size) takes
    its block from the same parser, so all three readers agree on what a
    block is; a block whose END label is not its BEGIN label is no longer
    read.
  - **CBOM: a legacy encrypted private key is typed by its label.**
    `Proc-Type: 4,ENCRYPTED` under `RSA PRIVATE KEY` is now an RSA key (`EC`
    and `DSA` likewise), size unread, so its `encrypted` entry stays. PKCS #8
    `ENCRYPTED PRIVATE KEY` names no family and stays `unknown`.

- **0110 live LLM check: four defects that kept an LLM run from working.**
  Found running the LLM tier against a local model (strata) on juice-shop and
  this repository.
  - **The context window is now asked from the model's own API, for every
    provider.** With `VULTURE_LLM_CTX_SIZE` unset, the broker asks the API in
    the background, with the same base URL and key as the LLM calls and through
    the same egress checks: `GET {base}/models` for OpenAI-style servers
    (local, remote gateways and OpenAI), `GET {base}/v1/models/{id}` for
    Anthropic, `GET {base}/models/{id}` for Gemini. A local OpenAI-compatible
    server is still asked LM Studio's listing first. The first field present
    wins: `loaded_context_length`, `max_model_len`, then the provider's
    published limit (`context_length`, `max_input_tokens`, `inputTokenLimit`).
    LM Studio's `max_context_length` and llama.cpp's `n_ctx` are still not read
    (they name an advertised maximum, not the loaded window). An answer may be
    larger than any built-in table entry (up to 16M tokens). With no window in
    the answer, the table, then the family guess, then the default answer as
    before. A rejected key (401/403) stops the asking, and so does a listing
    larger than 16 MiB; after a context overflow, a published limit that does
    not lower the window that overflowed is not used again (a loaded window
    is re-measured and kept, as before).
    Before, cloud and remote models were never asked, and a local server
    without LM Studio's listing (strata, vLLM) was sized at a 32K guess. This
    replaces 0074's "cloud and remote are never probed" rule.
  - **The backend's per-agent timeout now covers the agent's own ceiling.**
    Unset, `VULTURE_AGENT_PROXY_TIMEOUT_SEC` is now
    `VULTURE_AGENT_MAX_AUDIT_SECONDS + VULTURE_LLM_CALL_TIMEOUT_SEC` (1339 s
    with nothing set), never below 600 s. Before, the 600 s default cut agents
    off mid-sweep. An explicit value is kept as given and still warns when too
    low.
  - **The LLM preflight reads the right field.** It read `status.healthy`,
    which does not exist, so every check reported "unreachable", and
    `VULTURE_LLM_PREFLIGHT=enforce` skipped the LLM tier on every run.
  - **Each native install has its own L5 cache.** The launcher now gives the
    agents `VULTURE_L5_CACHE_PATH=<VULTURE_HOME>/l5_cache.db` (unless set).
    The default install keeps the file it has, so its stored evidence quotes
    are kept; any other install stops sharing that file. Dev mode is unchanged.
  - **The default turn limit per LLM call is now 50** (was 12). At 12, every
    batch on a local reasoning model stopped with `MaxTurnsExceeded`, so a
    default run added no LLM findings; with the limit raised, the same chaos
    scan of juice-shop added 43. `VULTURE_LLM_MAX_TURNS` still overrides it.

- **A project kept under a folder named `tests`, `build`, `data`, `.cache`
  and the like is no longer treated as test or build code.** Two path checks
  read the whole absolute path, so the folders above the project counted: a
  project at `~/tests/app` had every file skipped as a test by the skills and
  the LLM tier, and one at `/srv/data/app` or `~/.cache/x` had every finding
  demoted by L1. Both now read only the part of the path below the scan root.
  Other path classifiers (fixture, generated, docs) still read the whole path;
  `vulture check` already avoids them by choosing a neutral temp folder.

- **One install no longer stops another install's plugin containers.** Plugin
  containers are named `vulture-agent-<plugin>` by every install, and two
  installs on one machine share one docker daemon, so at start the plugin
  supervisor stopped any such container its own install did not use, including
  another install's running plugin; with that plugin enabled it would have
  force-removed it. The supervisor now labels each container it starts with
  its install's owner id (`vulture.owner`, a hash of the database location),
  and never stops or removes a running container without its own label. Upgrade
  note: a plugin with `restart: always` or `unless-stopped` keeps running
  through a restart, unlabelled, so after upgrading it is reported as held by
  another install; free it once with `docker rm -f vulture-agent-<plugin>`.
  Scope: this covers native installs, which keep their data in different
  places. Two docker compose stacks would get the same id (both backends see
  the same DSN), but the compose backend has no docker CLI or socket and runs
  no plugins.

- **A finding report page no longer sorts a target's whole lineage.** A new
  index (migration 034 on Postgres; created at start on SQLite) holds one
  target's unmerged rows in the page's order, so a page is read in index
  order instead of sorting every row of the target first.
  `TestPGTargetPageUsesIndex` and `TestSQLiteTargetPageUsesIndex` fail
  without it.

- **Upgrading the native install no longer deletes your data.** Re-running
  `install.sh` over an existing `~/.vulture` swapped in the new release and
  then deleted the old folder, taking the database (`data/`), `config/.env`
  (so a new JWT secret signed everyone out), `token` and plugin choices with
  it, although the upgrade guide said `.env` was kept. The installer now
  copies every entry the release does not ship into the new install before
  the old one is removed; an aborted upgrade still restores the old install
  whole. Tested by `scripts/tests/test_install_upgrade_state.sh` (run in CI).

- **A lineage row's severity now follows the latest scan.** A row kept the
  severity of the scan that first raised it, so a finding accepted at medium
  that later rose to high still showed medium. Now every row a scan touches
  gets one severity per scan, for every agent. If a rule-based
  (deterministic) finding resolves to the row, the row takes the worst
  rule-based severity, up or down. If only LLM findings resolve to it, the
  severity can only rise, never fall (lowering an LLM row is a human call).
  When the dedup merged one of the agent's own rule findings into an LLM
  finding, the row follows that rule finding, not the model; another agent's
  merged rule finding never decides it. A row that existed before the scan
  and changes severity gets one `severity_changed` lineage event (notes
  `<old>-><new>`), shown in the finding's timeline as "Severity changed" with
  the old and new severity (for example medium → high), in all six locales; a
  row the scan creates takes its severity silently.
  Status, title and category are never changed. Postgres migration 033 lets
  `lineage_events` accept the new event type (SQLite needs nothing).

- **The Apple Silicon release tarball builds again.** Its release job ran on the `macos-14`
  runner image, which GitHub retired on 2026-11-02, so the job was refused before it started
  and the release never reached signing. It now runs on `macos-15`. The bundled agent
  dependencies are the same wheels as before (all tagged for macOS 11 or earlier), so the
  tarball still runs on macOS 14.
- **LLM error classification reads the error body, not only the message.** openai 3.x puts
  only the body's `message` field in the exception text and leaves `code`, `type` and
  `x_retriable` on the exception, so the broker's permanent-fault signal
  (`provider_bad_request`, `x_retriable: false`) and the overflow codes were no longer seen:
  a permanent 502 was treated as a retryable transport failure and ended the L5 judge's
  fallbacks. The classifier and the judge's size check now read the parsed body as well, the
  same for every SDK version. The release lockfile still pins openai 2.x; agents installed
  from their package metadata, as CI does, already got 3.x.
- **Four CWE rules report the construct they name, not its words.** A CWE+OWASP self-scan
  reported 13 CRITICAL rows on lines that do not do what the rule describes, from four rule
  defects:
  - CWE-269 matched the English phrase "run(s) as root" in messages, a docstring and a SQL
    `strip_runmode(...) AS root` alias. It now reports only a `--privileged` / `--user root` /
    `--user=root` flag after `run`/`exec` (newly also the `=` spelling); the phrase is not
    reported.
  - CWE-89's f-string, `.format(`, `%` and `Sprintf` clauses carried no SQL evidence, so an HTTP
    method (`f"DELETE {ep} returned 200"`) and English log messages were SQL injection. They now
    need a SQL sink within 3 lines or SQL shape, as the template-literal clauses already did, with
    sinks named by what a call does (PHP `mysqli_query(`, Java `executeQuery(`, C# `new
    SqlCommand(`) and only a display consumer on the line itself vetoing. `.format(` must be called
    on the SQL literal (Go `time.Now().Format(` in a parameterised query's arguments no longer
    counts). A Go `fmt.Sprintf` whose verbs take only numbers, literals or strings built from
    literals in the same function is not reported. CWE-564 now defers to CWE-89 only where CWE-89
    actually emits. `VULTURE_CWE_SQL_REQUIRE_SINK=false` (existing, one release) lifts the
    evidence gates; it does not restore the `.format(` receiver or the Sprintf test.
  - CWE-94 matched `eval(`/`exec(` in comments, docstrings and strings. A match now counts only
    where the new shared code view (`shared.tools.code_view`, a linear, column-preserving lexer
    for Python, JS/TS, Ruby, PHP and Go) shows it as code; interpolated code stays code. Known
    gaps are listed in the CWE agent's SKILLS.md.
  - CWE-312 treated `"..."` and `"********"` as stored secrets; a value now needs a letter or
    digit.

  Measured offline on 17 public codebases: these rules' 1,022 rows became 646, none added. Every
  removed row was read: English messages, docstrings, comments, HTML/CSS, placeholders, constant
  Go SQL; the only removed `eval(` calls sit inside a string later handed to `new Function(`, which
  is still reported. The rules also cut each line at 2000 characters before matching and their regexes are linear,
  so their cost per line is bounded on hostile input (CWE-312's setter clause was cubic on a long
  line, and it re-searched the whole file for every row it emitted).

- **The LLM broker queues a burst instead of refusing it, and the L5 judge stops multiplying
  failures.** When every provider slot (16 per provider) was busy, the broker answered
  `rate_limited` at once: an 8-agent scan against one local model received 2,552 such answers in
  4.5 minutes while the model itself was idle, CWE's generate phase aborted after 9 of 10 batches,
  and most L5 judge batches ended `judge_error`. A request now waits for a slot, in arrival order.
  At most four waiters per slot queue, none longer than one `VULTURE_LLM_CALL_TIMEOUT_SEC`; beyond
  either the broker still answers `rate_limited`, now with `Retry-After`. The broker's own per-call
  deadline starts when a request is admitted, so queueing does not cut into the time the provider is
  given (a caller's own timeout still includes the wait). A caller that leaves while queued gets
  `request_aborted` on the completion and embedding endpoints, which the circuit breaker never
  counts. Budget leases are sized from the call timeout to outlive the queue and the call, instead
  of a fixed two minutes that a single default-length call outlived, and a failed request returns
  its reservation at once: only a success is ever charged, so holding it only blocked a capped
  budget. The judge no longer runs its response-mode, token-budget and strict-JSON fallbacks after a
  transport failure (rate limited, connection refused, reset or unreachable, a 5xx other than the
  broker's permanent codes); a malformed answer or a timeout still walks them, since a smaller
  request is what recovers a verdict when size was the cause. A rate-limited judge batch now costs
  at most the SDK's three attempts instead of about 27.
- **Every look at the scanned tree applies the audit's exclusions.** SSDF's evidence searches
  (threat model, design review, security and fuzz tests, Dockerfiles, CI and issue templates,
  post-mortems), discover's source plugins, the route model that refutes authorization findings, the
  generate phase's `read_file` / `list_files` / `search_pattern` and the L5 judge's tools walked the
  tree on their own and ignored SKIP_DIRS, every `.gitignore` and `.vultureignore`. A vendored
  `architecture.md` inside `.venv` hid a real "No design review evidence found", an ignored file
  could refute a real finding, the generate tools could read a gitignored `.env`, and a search of a
  subdirectory dropped the root's ignore rules. They now read the shared walker's cached listing
  (`tree_files`, `tree_dirs`, `present`), always from the scan root, and stay complete when that
  listing hits `VULTURE_MAX_FILES`. The model-facing tools also refuse SKIP_FILES names, a file
  named like a skipped directory and the dotenv family (`.env`, `.env.*`, `.envrc`; the secret scan
  still reports what they hold), and any path not spelled as its directory lists it (on a
  case-insensitive filesystem `.GIT/config` would otherwise open `.git/config`). A missing path gets
  the same "excluded" answer an existing one gets whenever a rule would hide it, and the answer says
  that an excluded path is not evidence of absence. `list_files` keeps `rglob` pattern semantics
  (`src/**/*.py`). The judge
  now reads `.vscode/tasks.json`, as the walker does, and discover plugins no longer find nothing
  when the checkout sits under a directory named `build`.
- **A CWE signature row is reported in every file it fires in.** The catalog tier reported each
  CWE in at most 8 files, in path order, and its deterministic signatures (`cwe.sig.*`) shared that
  cap. Files walked earlier therefore pushed real findings out: on juice-shop, the challenge
  snippets under `data/static/codefixes/` displaced the NoSQL injections in
  `routes/trackOrder.ts` and `routes/updateProductReviews.ts`, and adding an unrelated file could
  make a reported row disappear. Signatures are no longer capped. The keyword rows and Class/Pillar
  rollups keep the cap; it never fills on juice-shop, openclaw, pygoat or Vulture's own tree. The
  cap was also hiding two imprecise signatures, now fixed. `cwe.sig.xpath` read every
  `re.compile(...)` built by concatenation as an XPath query; a regex compile (`re`, `regex`, Java
  `Pattern`) is no longer a sink. `cwe.sig.loginj` fired on any log call that interpolated a value
  when a word such as `params`, `user` or `input` appeared within four lines; the logged code itself
  must now use the untrusted value, directly or through a variable assigned from one on the lines
  above, and words in the message text do not count.
- **Directories named `data`, `bin`, `env` or `mocks` are scanned.** The walker pruned these names
  at any depth, so source under them (a Next.js `app/api/data/route.ts`, a Go `internal/data`
  package, `config/env/*.js`, `bin/*.sh`) was never read by any agent or tool. Projects name their
  own code with these words; output kept under them is excluded by the project's `.gitignore`, and
  a Python virtualenv is now recognised by its `pyvenv.cfg` and pruned whatever it is called. Names
  a tool gives its own tree (`node_modules`, `dist`, `build`, `target`, `.venv`, `coverage`, ...)
  and test data (`fixtures`, `testdata`, `snapshots`) are still pruned. A tree with such
  directories reports more findings.
- **Repository-wide findings cite the repository, not the scan path.** SSDF's 29 repository-wide
  checks and SOC2's `soc2.monitoring.absent` / `soc2.data_retention.missing_policy` carried the
  absolute scan root as `file_path`, so moving the checkout made them look new (and the old ones
  fixed) to v1 fingerprints and comparisons. They now report `file_path: "."` and line 0, the token
  the backend already uses for the root, so `fingerprint_v2` and lineage are unchanged; the v1
  `fingerprint`, and a triage label keyed on it, changes once for these rows. Before a
  finding leaves the agent, any path equal to the scan root becomes `"."` too (model rows that cite
  the root), the agent's dedup key spells the root the same way, and the window stage records these
  rows as `no_code_location` instead of `unreadable`.
- **Line rules read the code they report on.** On a self-scan: CWE-681 matched `int(` inside
  `fmt.Sprint(err)` and `keys.isdisjoint(found)`, and reported Python's `int(x)`, which has no width
  to lose; a conversion is now a call of the type itself, and Go's bare `int(x)` is reported only
  for an operand declared wider in the same function. CWE-113 read `requestid.Header` and
  `*http.Request` as user input; header calls and input words are now whole name segments
  (`userInput` and `req.query` still count). CWE-1004 / 614 / 1275 and ASVS V3.3.1 / 3.3.2 / 3.3.4
  judged `http.SetCookie(w, sessionCookie(r, token))` on its line although `sessionCookie` sets every
  attribute, and ASVS judged every multi-line cookie call on its first line: both agents now read
  the call through its closing paren plus the routine of the same file that builds the cookie,
  called in the call's arguments or assigned to a variable it passes
  (`shared.tools.cookie_attributes`). An attribute set from a value counts (`Secure: https`),
  `HttpOnly: false` no longer counts as set, and a SameSite enum member naming Strict or Lax
  (`http.SameSiteStrictMode`) is Strict or Lax; a regex whose `re.compile(` call opens on the line
  above (`r"Set-Cookie:..."`) is a pattern, not a cookie call. CWE-778 `auth_decision` reported the word
  "forbidden" inside docstrings; multi-line strings and block comments are now masked first
  (outside JavaScript, TypeScript and Ruby, whose regex literals the mask cannot read).
- **Seven more CWE rules judge the construct they report.** CWE-404: a `.close()` / `.Close()` could
  never count as cleanup (a `\b` after `)`); a close of the opened handle anywhere in its routine
  now does, a close of another handle does not. CWE-476: the dereference search stops at the end of
  the value's block, and a comma-ok result tested before use (`if !ok {` that exits, `!ok ||`,
  `ok &&`) is a guard. CWE-662: a channel operation or WaitGroup `Done` / `Wait` in a goroutine's own
  body is synchronisation. CWE-252: Go files only, and an explicit `_ =` discard is reported low as
  explicitly discarded (check id and title unchanged). CWE-125: index arithmetic is reported for
  C/C++ only, as Go checks every index. CWE-369: a division in a Go `const`, a Rust `const` /
  `static` item or a C++ `constexpr` variable is evaluated by the compiler. CWE-200: a JWT whose
  header names no `alg`, or whose signature is under 16 bytes or readable text, is a fixture. CWE-20:
  a returned request value is judged at its same-file call sites, and Python guards (`if not x`,
  `x is None`, `isinstance(`, `raise`) count.
- **Chaos and SOC2 rules match the construct, not the word.** Chaos `blast_radius`: the `global`
  trigger is the statement (Python `global x`, PHP `global $x`), not the word in comments, strings
  or `npm install --global`, and isolation evidence that excuses a finding counts only in code.
  SOC2 `change_management`: rsync and scp are reported only as commands that copy to another host
  (`user@host:path`, `host:`, `$HOST:path`, `"$USER"@"$HOST":`, `${{ secrets.H }}:`, `{{ host }}:`,
  `%s@%s:`, `host + ":" + dest`, `rsync://`, `host::module`, `-e ssh`), at low when the destination
  is one variable; `mkdirSync`, local staging copies, comments and echoed instructions are not
  deployments, and a remote `scp` no longer needs the word "deploy". SOC2 `access_logging`: a
  `create_` / `update_` / `delete_` definition counts only with an actor in scope, a parameter
  (user, request, session, account, caller, …) or one its body uses (`self.request.user`,
  `current_user`), and is reported at its `def` line instead of line 1.
- **CWE-209 judges a response helper by its definition, not its name.** A call such as
  `writeInternalError(w, r, op, err)` or `sendError(res, err)` was reported whenever an error
  reached any argument, because a helper defined in another file was judged by its name alone.
  A helper that logs the error and answers a fixed message, the remediation CWE-209 asks for,
  was therefore reported at every call, and a codebase that adopted it saw no fewer rows (this
  repository's own: 43 of its 44). The helper's only definition in the scanned tree now decides,
  as a same-file definition already did: the call is reported when the error reaches a parameter
  that definition writes to the response, and a call inside it to another routine of its file
  writes only what that routine writes. A leak inside the helper is reported there, once. Where
  no single definition matches the call by position (none, several, keyword arguments, a
  variadic tail), the name decides as before. No other target changed (juice-shop, openclaw,
  pygoat: identical rows).
- **Nested `.gitignore` files are honoured, as git honours them.** The scanner read only the
  `.gitignore` at the scanned root, so a package's own `.gitignore`, or a cache directory that
  ignores itself (Hypothesis writes `*` into `.hypothesis/.gitignore`), was audited as source.
  Every `.gitignore` in the tree now applies to the paths beneath its own directory, with its
  patterns relative to that directory and the deepest matching file deciding; one inside an
  ignored directory is never read. The shared file walk the skills scan through, the pattern
  search, the judge's file tools, the offline gate and the staged copy a container plugin scans
  all apply them, and a directory they prune is reported in `pruned_dirs`, so lineage reads it
  as not looked at rather than fixed. So do the checks that look for particular files by name and
  the model's file tools (next entry). The root `.vultureignore` still overrides every `.gitignore`, and
  `VULTURE_IGNORE_GITIGNORE=true` now disables nested ones too. Two smaller changes come with it:
  an ignore file is no longer read through a symlink (git does not follow one either), and an
  edited ignore file applies to the agent's next audit instead of after a restart.
- **The bundled plugin's image is built on your machine and never published.** The briefly published
  `ghcr.io/bobinson/vulture-plugin-semgrep` images were built on Semgrep's own image, which carries
  Semgrep's engines, one of them proprietary; the package is deleted. The manifest names a local image
  (`vulture-plugin-opengrep:0.2.0`), and the backend never pulls a bundled plugin that ships a
  Dockerfile: it uses the local image or builds it from that Dockerfile. The native-install tarball now
  ships the plugin's build context (Dockerfile, `requirements.txt`, `pyproject.toml`, `src/`, bundled
  rules), never an image. The build runs the engine once (`opengrep --version`), so an image whose engine
  cannot start fails to build: unpinned, fastapi 0.162 had lifted `opentelemetry-api` past the Semgrep
  base's exporters and the 0.1.1 image's engine could not start while `/health` still answered.
- **Host-network plugins are reachable on macOS.** Docker on macOS runs in a Linux VM, so a plugin on
  `--network host` (the bundled semgrep plugin) listened on the VM's localhost while the backend dialled the
  Mac's, and `vulture.sh dev` started a plugin it could never reach. When the backend runs on darwin, a
  host-network plugin now runs on the default bridge with its port published on loopback only
  (`-p 127.0.0.1:<port>:<port>`), which keeps it off every other interface. Derived from the backend's OS, so
  there is no new setting; Linux keeps host networking unchanged, and the `host-network` trust ack is still
  required.
- **CWE-799 (`anonymous_message_send`): two false-positive classes (feature 0074).** A handler that
  verifies a shared secret against the REQUEST (an event trigger's or webhook's secret or hook token, e.g.
  `if (!requireValidHookSecret(req, res)) return;`, or a verification bound to a name a later branch exits on)
  is now treated as authenticated, as a signature check already was. Only a check OF the secret, given the
  request itself, counts: validating a submitted value (a secret-sharing or password-policy check, a body-bound
  DTO, `validateSecretMessage(req)`), a logged result, a verification after the send and an anti-forgery
  secret still gate nothing. A parameter whose type is a query RESULT — a compound `...Query` type that is
  indexed into (a generated GraphQL result), followed by `Result` / `Row`, or declared by a helper its own file
  calls without passing request input in that argument position — is no longer read as HTTP query input; an
  entry point's `...Query` parameter, query bindings and every parameter name still are. Measured on one
  evaluation target: 13 rows to 6, the 7 removed all false positives; no change on 20 other local trees, and
  no row lost on the 51 true-positive probe rows two adversarial review passes wrote.
- **CWE-778 (`cwe.insufficient_logging.*`) reports security-relevant failures, not every quiet handler
  (feature 0101).** The rule reported any `catch`/`except` that did not log. A non-empty handler is now excused
  when it hands the error on (returns it, stores it in a field or a name that outlives the try, collects or
  reports it, or passes it to a callback parameter of its routine) AND the operation it guards is not
  security-relevant. The guarded text runs from the try body up to the routine declaration and includes the
  exception type; it is matched against one security vocabulary of word roots (auth, session, token, crypt,
  signature, permission, …), which the opt-in `SECURITY_SCOPE` arm now shares. An unresolved try, an empty body,
  a conversion to a value without the error, a failure flag and a negating verb (`ignoreFailures()`) are never
  excused. `auth_decision` no longer fires on a keyword that NAMES an outcome (`export const UNAUTHORIZED = 401`,
  enum members, a literal `when` mapping, a regex alternation, a bare `case` label); `promise_swallow` excuses a
  teardown as the last call of a non-security chain, or a null-guarded fallback. Measured on the two
  adjudicated real targets at their adjudicated commits: 246 to 152 rows (false positives 211 to 117) and 82 to
  56 (70 to 45), with every adjudicated true positive kept; the self-scan 485 to 466. The aggregate row's
  `metric_version` is `0101.1`.
- **CWE-770 (`cwe.resource.unbounded_alloc`) reports input-driven, uncapped accumulation (feature 0101).** The
  rule reported a Python `.append` inside any loop; 86% of its self-scan rows were appends inside a loop over a
  finite in-memory collection. A row now needs a growing receiver (any language: growth verbs, self-growth
  operators, writes to an in-memory buffer), a lifetime beyond one iteration, a driver (a loop fed by a socket,
  stream, request, queue, stdin or a child process's output, or an input-event callback such as
  `req.on('data', …)`), and no cap on that receiver (a size comparison that exits or trims, a bounding guard, a
  bounded container, or a cap wrapper such as `islice`/`io.LimitReader` on the source). An unbound iteration
  source is classified by the last word of its name, a stated heuristic. `SIZE_LIMIT` now applies to the Go
  `make([]T, 0)` arm only, over code with comments stripped. Scope and known gaps are listed in the CWE agent's
  `SKILLS.md`. Measured: self-scan 343 rows to 5 (all 18 adjudicated false positives removed; 3 of the 5 are the
  unchanged Go arm); a large public multi-language codebase 9 to 25, every row reviewed (the 9 removed iterate
  in-memory data; the 25 accumulate a network stream, a partial line from a peer, a child process's output or
  stdin, with no cap).
- **CWE-209 (`cwe.info_exposure.error_disclosure`) reports the error value reaching a peer (feature 0101).**
  The Node pattern matched any identifier whose NAME started with `err`/`error`/`ex`, so a catalogue helper
  (`errorEnvelope(Catalog.X)`) or an `{ error: err.code }` field was reported. The rule now resolves which value
  reaches a response write: a caught error's message, stack, string form or raw object (through any call that
  does not project it, and back through assignments, destructuring and parameters in the routine) is reported;
  a code/status/name projection, a catalogue constant or a projection helper is not. Non-peer writes (stderr,
  files, loggers, builders, mail, queues), sinks inside comments or strings, and prose files are skipped. CWE-550
  still replaces 209 on its line. Measured on one adjudicated real target at its adjudicated commit: 100 rows to
  13, false positives 86 to 1. Seven of its file-level true-positive rows are no longer reported on the carrier
  line they were filed against; in five of the six files the leak line their verdict cites is itself reported,
  and the sixth cites a result-object `.error` field, which is deliberately not treated as raw error text. On
  the second adjudicated target (2 rows to 5) its one true-positive row is likewise not reported on its filed
  line, while the leak lines its verdict cites are. A public reference application goes from 9 rows to 13; the
  4 new rows are genuine.
- **Consequences of the three CWE rule changes above (feature 0101).** No `check_id`, category, severity, finding
  field or environment variable changed. Under `VULTURE_LINEAGE_FIX_MODE=evidence` (the default) a deterministic
  row closes as FIXED when a scan no longer reports it, so the first scan of an existing target after upgrading
  marks the removed rows fixed; rows triaged `false_positive` keep that status. With `VULTURE_LLM_TIER3` off
  (the default) the LLM sweep covers files a skill finding flags, so files flagged only by these rules leave
  the sweep: on the latest archived scans, 96 of 307 CWE-flagged files of the self-scan and 56 of 179 of one
  real target. The CWE GENERATE prompt's CWE-778/770/209 definitions now state the same concepts, so the model
  does not re-emit the removed class (`generate/cwe` manifest version 7).

- **Plugin audits no longer fail with "requested agents did not run" because the staging root is root-owned.**
  The plugin staging root (`VULTURE_SUPERVISOR_AUDITS_DIR`, default `/tmp/vulture-audit-inputs`) is a bind-mount
  source for plugin containers, and Docker creates a missing mount source as root. A non-root dev backend could
  then never stage into it, so every plugin (e.g. semgrep) was skipped with `mkdir …: permission denied`. In local
  mode the backend now creates the root itself, as its own user, before the supervisor starts any container, and
  logs a clear startup message naming the directory and the remedy when an existing root is not writable.

- **"Copy All as Issues" copies what the table shows.** The export now follows
  every active filter — hidden false positives, severity, agent, tier, OWASP
  category, hidden suspicious — across all pages and in table order, instead of
  the audit's unfiltered finding list. The button shows how many findings it
  will copy.
- **Install-mode UI/URL reporting.** Added a `localdev.UIPort` helper so the
  CLI reports the correct UI address — in install mode the backend serves both
  the API and the embedded SPA on one port (the phantom `23000` is gone).
  `vulture start`, `vulture scan` ("View results"), `vulture status`, and the
  launcher banner now print the backend port as the UI, with no bogus separate
  "frontend" row/line in install mode and an Agents line only when agents are
  actually started.
- **`vulture scan` agent-health guard.** Before relying on results, `scan` now
  probes each configured agent `/health`; if none are reachable it prints a
  loud, actionable warning (the scan will produce no findings — install Python
  3.12+ and reinstall, or use Docker) and continues, so submissions to a
  remote/centralized server still work.
- **`vulture doctor`.** In install mode a missing bundled-Python path is now a
  WARN (exit 2), not a hard FAIL — a CLI-only install is a documented-valid
  state; the fix hint points to installing Python 3.12+ or using Docker.

### Security

Seven fixes ship together in this release (feature 0102). Three are security
advisories, whose identifiers are added here when the advisories are published;
the other four are hardening. Only the latest release receives security fixes
([SECURITY.md](SECURITY.md)), so the remediation for every entry is to upgrade.
Several defaults now refuse what an earlier release allowed: read the upgrade
notes before upgrading a centralized (Mode B or C) server or a `docker compose`
stack, which runs centralized with its shipped defaults (`VULTURE_LOCAL_MODE=false`).

- **Plugin `/run` accepted unauthenticated requests, and every plugin received the
  shared agent token (CWE-306, CWE-862).**
  - **Advisory:** GHSA pending.
  - **Affected:** v0.0.1 through v0.0.21, wherever a container plugin runs: the
    bundled semgrep plugin 0.1.0 once enabled through `VULTURE_PLUGINS`, mainly on
    local and native installs (the stock compose backend image has no Docker CLI
    and starts no plugins). The plugin's `POST /run` answered any caller that could
    reach its port. On Linux the plugin uses host networking, so any local process,
    or a web page open in a local browser through DNS rebinding, could run Semgrep
    over the audit inputs staged at that moment and read the findings; in v0.0.1
    through v0.0.11 the plugin listened on every interface, not only loopback.
    Separately, the backend sent its shared `VULTURE_AGENT_TOKEN` to every `/run`
    target, plugins included, so code running in any plugin container held the
    token that opens the in-tree agents' `/run`, which can scan any path the agents
    can read.
  - **Fix:** the shared token now goes only to the backend's own in-tree agents. Each
    plugin receives a token derived for it alone,
    `hex(HMAC-SHA256(key, "vulture-plugin-run-token/v1:<name>"))`, where the key is
    the shared token or, when none is configured, a random key drawn at each start.
    A plugin that reuses an in-tree agent's name or claims the in-tree tier gets a
    derived token too. The token reaches the container through its environment,
    never a command line, and the Docker CLI that starts plugins no longer inherits
    backend credentials or dynamic-linker and interpreter injection variables. The
    semgrep plugin 0.1.1 requires the token on `/run` (403 without it), refuses a
    non-loopback `Host` on a loopback connection (403), answers 415 to a body not
    declared as JSON and 400 to invalid JSON. The in-tree agents compare their token
    over bytes, so a malformed header is a 403, never a 500. The plugin contract
    documents the rules; checking the token is a SHOULD for a plugin, so
    `api_version` (1.0), the manifest schema and the conformance checks are
    unchanged.
  - **Upgrade notes:** the bundled plugin is now `opengrep` 0.2.0 (see Changed), whose
    image the backend builds on your machine as `vulture-plugin-opengrep:0.2.0`; the
    backend no longer starts the `semgrep` plugin. Enable it as `opengrep`
    (`VULTURE_PLUGINS=opengrep`, `--plugins opengrep`, or the UI): a list still naming
    `semgrep` matches nothing (the backend warns that it ignores the name), and a
    `semgrep` enablement stored in `state.toml` does not carry over. This plugin's
    findings get new fingerprints (they include the agent type), so its lineage
    restarts once. A plugin started by hand behind a backend with a shared token
    needs the derived value (the contract shows how to compute it); with no token
    set, its `/run` is open and logs a warning. A third-party plugin should check
    `X-Vulture-Agent-Token` against its own `VULTURE_AGENT_TOKEN`, and one that used
    the token to call in-tree agents is now refused. In local mode a Linux
    host-network plugin still shares the machine's loopback and has the trust of a
    local process; the plugin contract's `host-network` acknowledgement row says so.
    A `docker compose` stack takes the in-tree agents' shared code from the
    `vulture-agent-base` image, which `docker compose up --build` does not rebuild:
    to pick up the new token comparison, rebuild it first:
    `docker build -t vulture-agent-base:latest -f agents/Dockerfile.base agents/`.

- **Local-path source ingest revealed which server paths exist, and a symlink
  spelling escaped the source root (CWE-22, CWE-203, CWE-59).**
  - **Advisory:** GHSA pending.
  - **Affected:** v0.0.1 through v0.0.21 in centralized mode. `POST /api/sources`
    with `type=local` examined the requested path before applying the local-path
    policy, so a principal allowed to create sources learned whether any server path
    existed and whether it was a readable directory, even where local ingest was
    refused. In v0.0.15 through v0.0.21, with `VULTURE_SOURCE_ROOT` set, a path that
    used `..` after a symlink inside the root could be accepted although it resolved
    outside the root, and the server then scanned that directory. Stored local
    sources were never re-checked when an audit ran. Releases before v0.0.15 did not
    confine local ingest in centralized mode at all.
  - **Fix:** one local-path policy now governs ingest, the folder browser and the
    dispatch of every audit. In centralized mode without a root, ingest is refused
    before the path is looked at (400 `local paths are disabled on this server: …`).
    With a root, a path must be absolute, contain no `..`, be at most 4096 bytes and
    be spelled under the root; it is then resolved and confined, and every path that
    is outside, missing, unreadable or unresolvable gets the same 400
    `path not permitted: must be an existing directory inside the source root`.
    Only a path inside the root gets an error that names it. Resolving a very long
    path no longer costs quadratic time.
  - **Upgrade notes:** every audit now re-checks its stored local source against the
    policy before any agent runs. An audit of a source the policy refuses fails with
    `source refused by the local-path policy`, and nothing is scanned. Such sources
    exist when a database used in local mode is served centralized, when the root is
    narrowed, or when a source was stored through a spelling an earlier release
    accepted. Before upgrading, list them with the query in
    [docs/guides/central_server_deployment.md](docs/guides/central_server_deployment.md),
    "Stored local sources" (SQLite and Postgres, with a dry-run script for what the
    query cannot see), and re-ingest them under their canonical path. In centralized
    mode `VULTURE_SOURCE_ROOT` is required for local ingest (as since v0.0.15), and
    now also for the folder browser and for audits of stored local sources; a
    read-only server refuses all three whatever its value. Point the root at a
    dedicated directory. A path spelled through an outside symlink that points into
    the root is refused: submit the canonical path. The backend now opens the root
    to confine a path, so its user needs read and search permission on the root, not
    only search: a root it can only traverse, which earlier releases accepted, is
    refused. A root it cannot use (missing or unmounted, not a directory, or not
    openable) is the server's fault, not the caller's: local ingest and the folder
    browser answer 500, an audit of a stored local source fails with
    `source root unavailable` before any agent runs, and a root that is already
    unusable at startup is named, by its setting, in an ERROR log line
    (`source_root_unavailable`).

- **The folder browser listed server directories to any signed-in user in
  centralized mode (CWE-22, CWE-548).**
  - **Advisory:** GHSA pending.
  - **Affected:** v0.0.1 through v0.0.21. In centralized mode with
    `VULTURE_SOURCE_ROOT` unset, `GET /api/filesystem/browse` listed the names and
    sizes of entries in any directory the backend could read outside a small system
    denylist, to any authenticated principal, viewers and API keys included, and on
    a read-only (Mode C) viewer. That covered the temporary clones of other users'
    private git sources. With a root set, viewers and API keys could still browse
    inside it.
  - **Fix:** browse follows the local-path policy above. It is refused (403) in
    centralized mode without a root, and on a read-only server whatever the root.
    With a root, it is confined to it, and every outside path gets the same refusal
    (`access denied: path outside source root`), including one that resolves into a
    denylisted tree. The directory is then stat'd and listed through the root
    (`os.Root`), so a link swapped in after the check cannot make browse list a
    directory outside it. Browse requires a member or admin; viewers and API keys
    get 403 `requires member or admin role`. Local mode is unchanged.
  - **Upgrade notes:** a centralized server, or a `docker compose` stack with its
    shipped defaults, that used the folder browser without `VULTURE_SOURCE_ROOT` now
    gets a 403 there; set the root to a dedicated directory. Do not place it under a
    denylisted tree (`/var`, `/usr`, `/etc`, …), which browse refuses even inside the
    root, nor at the checkout (it holds `.env`) or the clone temp directory. Under
    `docker compose` the backend sees host files only at `/mnt/source`, the mount of
    `VULTURE_SOURCE_DIR` (by default the checkout): set
    `VULTURE_SOURCE_ROOT=/mnt/source` and point `VULTURE_SOURCE_DIR` at a dedicated
    host directory, since a host path as the root refuses every path.

- **Browser sessions moved out of `localStorage` into an HttpOnly cookie
  (CWE-922).**
  - **Advisory:** none (hardening).
  - **Affected:** v0.0.1 through v0.0.21. The web UI kept its 24-hour session JWT
    in `localStorage`, where any script running in the page could read it and use
    it from anywhere; the Settings page also saved the API key typed there.
  - **Fix:** a sign-in that sends `X-Vulture-CSRF: 1` receives an HttpOnly,
    SameSite=Strict cookie (`__Host-vulture_session` with `Secure` over HTTPS,
    `vulture_session` over plain HTTP) and no token in the body. The UI stores no
    credential (it deletes the old `vulture_token` key, and strips a saved API key
    from its settings, on load) and sends `X-Vulture-CSRF: 1` on every request; a
    cookie-authenticated unsafe request without that header is refused (403). The
    cookie is ignored on a request whose `Sec-Fetch-Site` is `same-site` or
    `cross-site`, and `X-Vulture-CSRF` is not an allowed CORS header. New
    `POST /api/auth/logout` deletes the cookie (204); the JWT itself is not revoked
    and expires with the session. `/api/api-keys` and `/api/admin/users` accept only
    a Bearer credential, so a browser session cannot mint an API key or an account.
    `GET /api/auth/me` answers 401 unless the request presented a credential, which
    changes only local mode's implicit user. Bearer clients (CLI, CI, scripts) are
    unaffected: a sign-in without the header returns the token in the body as before.
    This stops a script from carrying the session off the machine; it does not stop
    a script injected into the page from using the session while the page is open.
  - **Upgrade notes:** reload open browser tabs after upgrading. A tab loaded
    before the upgrade may be refused with
    `cookie-authenticated requests must send X-Vulture-CSRF; reload the page`, and
    users sign in once more (local mode signs in again by itself). Behind a TLS
    proxy, forward `X-Forwarded-Proto`, or the cookie is issued without `Secure`.
    Serve Vulture on a hostname no other service uses, on any port: cookies are not
    isolated by port. Cookies are host-only, so users sign in separately on a
    read-only viewer's hostname. Browser sessions are same-origin only: a UI build
    whose `VITE_API_URL` names another origin is unsupported, and every API request
    from it now fails the CORS preflight; the dev proxy, the nginx `/api/` route
    and the embedded UI are all same-origin. The rate limits on `/api/audits` and
    `/api/findings/` now key on the authenticated principal instead of the
    `Authorization` header, so all sessions and tokens of one user share one bucket.

- **The SSH host-key store left the shared temp directory (CWE-379, CWE-252).**
  - **Advisory:** none (hardening).
  - **Affected:** v0.0.15 through v0.0.21. Key-based git clones pinned host keys
    in `/tmp/vulture-ssh/known_hosts`, which another local account could create or
    pre-seed first, and a failure to create the directory was ignored, in which
    case host keys were never pinned. Releases before v0.0.15 did not verify SSH
    host keys at all.
  - **Fix:** the default store is `<directory of VULTURE_DB_PATH>/ssh/known_hosts`
    (`/data/ssh/known_hosts` in the container, also when the database is Postgres).
    Before every key clone, and before the private key is written, the backend
    checks that the `ssh` directory is a real directory it owns (one open to group or
    others is tightened to `0700`), that the data directory is not
    world-writable without the sticky bit, that `known_hosts` is absent or a
    single-link regular file it owns, and that the path holds no character ssh would
    interpret. Anything else fails the clone closed with a 500; the backend log line
    for its request id names the cause and the remedy. A file named by
    `VULTURE_GIT_SSH_KNOWN_HOSTS` is used as given, unchecked.
  - **Upgrade notes:** pins kept in `/tmp/vulture-ssh/known_hosts` are not imported,
    so under the default `accept-new` each git host is accepted once more on its
    first key clone. With `VULTURE_GIT_SSH_STRICT=yes`, which the backend also forces
    when the installed OpenSSH is older than 7.6, every key clone fails until the new
    store is seeded with each git host's key: follow "Seeding the store" in
    [docs/guides/central_server_deployment.md](docs/guides/central_server_deployment.md),
    "SSH host-key store". In the container `/data` is not a volume, so the store
    starts empty whenever the backend container is recreated; to keep pins, or on a
    container with an arbitrary UID or a read-only filesystem, mount an
    operator-managed file and set `VULTURE_GIT_SSH_KNOWN_HOSTS` to it. The store
    no longer follows `VULTURE_DATA_DIR`: an install that set it, and so kept its
    pins in `$VULTURE_DATA_DIR/ssh/known_hosts`, now uses the directory of
    `VULTURE_DB_PATH` (the same file only when the two directories agree); set
    `VULTURE_GIT_SSH_KNOWN_HOSTS` to the old file to keep its pins.

- **Internal error text no longer reaches API responses (CWE-209).**
  - **Advisory:** none (hardening).
  - **Affected:** v0.0.1 through v0.0.21. 500 responses, and some 400 and 409
    responses, echoed internal error chains: database engine and query fragments,
    server paths, git output, and the resolved addresses of refused git and webhook
    hosts.
  - **Fix:** every 500 body is `{"error":"internal error","request_id":"<id>"}`,
    and the cause is logged once (`http_internal_error`) under that id. A 4xx body
    no longer echoes an internal error chain: it carries caller input or a fixed
    message. A refused git or webhook host and a failed clone get fixed 400
    messages that read the same for an internal host as for one that does not
    resolve (`clone: git host is not permitted or cannot be
    resolved`, `invalid webhook_url: host is not permitted or cannot be resolved`,
    `clone: git clone failed: the repository is unreachable or the credentials were
    rejected`), with the `request_id` as well. The id is also the `X-Request-ID`
    response header; a client's own `X-Request-ID` is adopted only when it is 1-64
    characters of `A-Z a-z 0-9 . _ -`.
  - **Upgrade notes:** a client that read the cause from an error body now gets the
    generic text; to trace one, grep the backend log for its `request_id` (see
    "Tracing an error to its cause" in
    [docs/guides/central_server_deployment.md](docs/guides/central_server_deployment.md)).
    Some statuses change class. An invalid `webhook_url` on `POST /api/audits` is
    a 400 (was 500). A server-side fault while ingesting a source
    (`POST /api/sources`: the database, the work directory, the SSH key or
    host-key store, or a git clone that could not start git or was stopped because
    the request was cancelled or ran past the 10-minute ingest limit) is a 500 with
    a `request_id` (was 400); a clone that git itself fails keeps its fixed 400.
    On register and on an
    admin's account creation, only a duplicate email is a 409; a failure to store
    the account is a 500 (was 409). The CLI reports any 4xx or 5xx as an error, as
    before; only the status it prints changes.

- **Release pipeline: least privilege and a real CVE gate (CWE-829).**
  - **Advisory:** none (hardening). No compromised release is known.
  - **Affected:** the release workflow that built v0.0.1 through v0.0.21. It piped
    Trivy's install script, fetched without a checksum, into a shell inside a
    workflow whose every job held the signing (OIDC) token and write permissions;
    ran an unpinned `npx audit-ci` after building the web UI and before uploading
    it for embedding in the signed binary; and persisted checkout credentials. Its
    Trivy step scanned the compressed tarballs, which Trivy does not look inside, so
    the `*.vulns.json` reports attached to those releases inspected nothing.
  - **Fix:** Trivy is installed by `scripts/install-trivy.sh` from the upstream
    release tarball, verified against a committed SHA-256. The workflow grants
    nothing by default and each job declares its own permissions: the OIDC token
    exists only in `sign`, which checks out no code and signs only bytes whose
    digests the build legs recorded; write access exists only in `release`; no
    checkout keeps its credentials; the unused `attestations: write` is gone.
    `audit-ci` and `pip-audit` are pinned, and `audit-ci` runs in the read-only
    `scan` job, after the web UI is embedded and its digest recorded. Every
    third-party action in every workflow is pinned to a commit SHA. The `scan` job
    first runs a blocking CVE gate (`scripts/release-cve-gate.sh`): Trivy, run in
    the gate's own work directory with no inherited environment or configuration
    (so no file in the checkout but the dated waivers applies), scans each
    extracted tarball for HIGH and CRITICAL vulnerabilities and secrets, plus each
    bundled wheel's own SBOM, and nothing is signed unless every tarball passes.
    `*.vulns.json` is now that gate's report.
  - **Release notes for maintainers:** a finding with no fix needs a dated waiver
    in `.trivyignore`, one `<ID> exp:YYYY-MM-DD # <reason>` line, at most 90 days
    ahead, approved by the security code owner; CI and the gate refuse any other
    shape, and Trivy stops honouring an entry on its date, which turns the gate red
    again. Waived findings are not listed in `*.vulns.json`, so read `.trivyignore`
    beside it. This release carries nine such waivers; the two for the darwin-only
    `cryptography` pin expire on 2026-11-21, so a tag after 2026-11-20 needs them
    renewed or the pin replaced. A tarball without the bundled Python runtime now
    fails the gate. Dry-run the gate before every tag ("Dry-run the release CVE
    gate" in [docs/guides/release_process.md](docs/guides/release_process.md)).

- **opentelemetry-api: denial of service through quadratic-time `traceparent` parsing
  (CWE-1333).**
  - **Advisory:** GHSA-mf5v-w3w3-f6cg (CVE-2026-126360), medium.
  - **Affected:** the agents' lockfiles pinned `opentelemetry-api` 1.45.1 (vulnerable: <= 1.45.1).
  - **Fix:** `opentelemetry-api` 1.45.2. It postdates the lock date, so
    `scripts/lock-date-packages.txt` admits it and the lockfiles reproduce (`make freeze-deps`).

### Planned

- Mode-B (centralized server) hardening pass — see
  [docs/features/0036_public_release_hardening](docs/features/0036_public_release_hardening/)
  Phase 3 (or follow-up feature 0037).
- Frontend agent auto-discovery: replace hardcoded UI lists in
  `frontend/src/components/results/FindingsTable.tsx` with config
  derived from `GET /api/agents`.
- Continuous-integration gates: `actionlint`, `govulncheck`,
  `pip-audit`, `npm audit`.
- SBOM publication as a GitHub release artifact (gating released in
  feature 0044's `release.yml`; pending first tag-push to validate).

## [0.1.0] - 2026-06-05

> Date and tag pinned at release time. See feature 0036 Phase 4.

### Added

- Initial public release.
- Go backend (orchestrator, JWT/API-key auth, PostgreSQL/SQLite
  persistence, Server-Sent Events streaming).
- Ten Python audit agents:
  - `chaos_engineering` — retry, circuit-breaker, timeout, fallback,
    blast-radius patterns.
  - `owasp` — OWASP Top 10 (injection, auth, crypto, misconfig,
    access control, etc.).
  - `soc2` — SOC 2 CC6/CC7/CC8 clauses, configurable per-clause.
  - `cwe` — full CWE 4.19.1 catalog (1,400+ weakness types) with
    taxonomic rollup and `path_equivalence` skill.
  - `prove` — formal provenance/finding verification.
  - `xss` — cross-site scripting scanner.
  - `ssdf` — NIST SP 800-218 SSDF v1.1 practice groups.
  - `discover` — endpoint discovery and attack-surface mapping.
  - `do178c` — DO-178C avionics safety checks.
  - `asvs` — OWASP ASVS v5.0.0 (345 requirements across 17 chapters
    and 3 verification levels).
- React SPA frontend (Vite + Tailwind v4) with native EventSource
  SSE streaming and i18n support for `en`, `es`, `de`, `fr`, `ja`,
  `pt`.
- CLI binary (`vulture scan / login / list / watch`) for headless
  audit execution.
- Memory system with cross-audit intelligence via pgvector
  embeddings (OpenAI `text-embedding-3-small` or Ollama
  `nomic-embed-text`).
- Four documented deployment modes:
  - Mode A — developer laptop (`make docker-up`).
  - Mode B — centralized server.
  - Mode C — read-only viewer.
  - Mode D — CI client.
- Two-phase audit pipeline: deterministic skill-based pattern
  matching across the entire codebase, followed by optional
  LLM-driven deep analysis with automatic deduplication against
  prior findings.
- Configurable LLM provider via LiteLLM (OpenAI, Anthropic, Gemini,
  local models via Ollama / LM Studio / vLLM).

### Documented

- Apache-2.0 license throughout (repository, all 10 agent
  pyproject.toml manifests, frontend package.json).
- `NOTICE`, `THIRD_PARTY_LICENSES.md`, and per-data-directory
  `LICENSE.md` files for redistributed third-party content
  (MITRE CWE, OWASP ASVS, NIST SSDF).
- `SECURITY.md`, `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`, PR
  template, bug-report and feature-request issue templates,
  security-advisory contact link.

[Unreleased]: https://github.com/bobinson/vulture/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/bobinson/vulture/releases/tag/v0.1.0
