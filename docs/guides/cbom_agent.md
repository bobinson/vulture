# CBOM Agent: Cryptography Inventory and Post-Quantum Readiness

The CBOM agent (`cbom`) lists the cryptography a repository uses and checks
each item for post-quantum readiness. CBOM means Cryptography Bill of
Materials. The agent writes the list as a CycloneDX 1.6 document, raises
findings for the items that matter, and gives a readiness score.

The yardstick is NSA Cybersecurity Advisory PP-26-4956, "Immediate Actions to
Push Toward Post-Quantum" (December 2026, Ver 1.0). The advisory's Table I
lists the CNSA 2.0 algorithms and Table II the CNSA 1.0 algorithms. Its first
action is: "Record which algorithms each system uses for key establishment,
signatures, and certificates". This agent does that for the code in a
repository.

Why it matters: an attacker can record encrypted traffic today and decrypt it
once a large quantum computer exists ("harvest now, decrypt later"). RSA-2048
and ECDH P-256 are fine against today's computers, so the CWE agent does not
report them. A post-quantum migration must still find every one of them. The
CBOM agent finds them.

---

## What it does, and what it does not do

It does:

- List libraries, algorithm uses in code, keys, certificates and TLS settings.
- Give every item a CNSA class and a quantum status.
- Raise findings for key establishment, signatures, certificates and protocols.
- Score readiness over those four uses only.
- Write a CycloneDX 1.6 document (libraries plus crypto assets) and a CSV
  derived from it.

It does not:

- Use an LLM. It runs skills only. The LLM phase, the L5 judge and the memory
  lookup are always off for this agent, whatever `VULTURE_USE_LLM` or the
  audit config says.
- Use the network. Everything it needs ships with it.
- Block a build by default. `vulture check --types cbom` exits 0 unless you
  pass `--exit-on` (see [Offline: `vulture check`](#offline-vulture-check)).
- Report weak hashes and ciphers as findings. MD5, SHA-1, DES and AES-128 are
  listed in the document, the CSV and the readiness counts, but raise no
  finding by default. The CWE agent reports broken hashes and ciphers with its
  own context rules. So a `cbom`-only run shows MD5 only in the document.
- Read key bytes into any output. For a key it records the type and size only.
- Depend on any other agent, or make another agent wait for it.

## It is opt-in

`cbom` is an **explicit-only** agent. It runs only when you name it:

- in the UI, by ticking **CBOM (PQC readiness)** on the new-audit page. It
  carries the "optional" badge and is never ticked for you;
- on the command line, with `--types cbom` (or a list that holds `cbom`).

No default type list includes it: not `vulture scan` with no `--types`, not
the CI client, not the native binary, not the pipeline. `GET /api/agents`
marks it with `"explicit_only": true`, and the CLI usage lines print it as
`opt-in: cbom`. The Dashboard average score leaves `cbom` out, so a low
readiness score never lowers the average of your other audits.

---

## What it finds

One skill, `crypto_inventory`, runs five detectors. All of them read files
through the shared walker, so the default ignore file, every `.gitignore` and
your `.vultureignore` apply, as for every agent. Test files and generated
files are not inventoried.

| Detector | Reads | Finds |
|---|---|---|
| `libraries` | Lock files and manifests: `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `package.json`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `requirements*.txt`, `Cargo.lock`, `composer.lock`, `packages.lock.json`, `go.sum`, `go.mod`, `Gemfile.lock`, `gradle.lockfile`, `*.jar` | Library components with a purl. Known crypto libraries (from a bundled catalog) carry the property `vulture:crypto_library=true`. |
| `algorithms` | Source code: Python, JavaScript, TypeScript, Java, Kotlin, Go, C#, PHP, Ruby, Rust | Algorithm uses (RSA, ECDH, ECDSA, EdDSA, ML-KEM, ML-DSA, AES modes, hashes, ...) with the key size, curve or parameter set when it is on the line. Key generation, signing and verifying, encryption, key parsing, JWT algorithm names, PHP libsodium and `openssl_*` calls. |
| `keys` | `.pem`, `.crt`, `.cer`, `.der`, `.key`, `.pub` files, and PEM blocks inside text files | Keys and certificates: type, size, curve, validity dates, CA or not. |
| `tls` | Server config files (`.conf`, `.cnf`, `.cfg`: nginx, Apache) and TLS settings in Go, Java, .NET, Node.js, PHP, Python and Ruby code | Enabled protocol versions, cipher suites and key-exchange groups. |
| `owners` | The first `CODEOWNERS` found at `.github/CODEOWNERS`, `CODEOWNERS` or `docs/CODEOWNERS` | The owners of each file with an item. They go into findings and the document. |

The exact rules (what counts as a use, how a curve or a key's use is
inferred, how a vendored copy of a crypto library is recognised) are in the
agent's skill reference,
[agents/cbom/cbom_agent/skills/SKILLS.md](../../agents/cbom/cbom_agent/skills/SKILLS.md).

A few rules worth knowing:

- **A value not on the line is unknown.** `rsa.GenerateKey(rand.Reader, bits)`
  has no visible size, so the item is "RSA, size not visible". It is never
  guessed.
- **A key whose use is not shown counts as key establishment.** If the code
  only makes or loads a key, the agent looks for a use of the same family in
  the same file, then in files that name the key file, then in the same
  directory. If all the uses it finds agree, it takes that use and says so in
  the finding ("use inferred from `<path>:<line>`"). Otherwise it treats the
  key as key establishment, the stricter reading.
- **A CA bundle raises one finding.** A file with two or more CA certificates
  (a trust bundle) raises one finding for the file, with the count per class.
  Every certificate is still in the document and the readiness counts.
- **A vendored crypto library is listed, and still scanned.** A folder below
  the root whose own manifest names a known crypto library is listed once as
  that library (`vulture:vendored_path`), and its files are scanned like the
  rest of your code: no folder is skipped.
- **Lines over 400 characters are skipped.** The file's other lines are still
  read, and the file is listed as partly scanned.

---

## How items are classified

Every item gets two labels from one policy file,
`agents/cbom/cbom_agent/data/pqc_policy.json` (policy id
`nsa-pp-26-4956-v1`). The policy quotes the advisory, which ships with the
agent as `agents/cbom/cbom_agent/data/pp-26-4956.txt`.

### The function (what the crypto is used for)

| Function | In scope for the score | Examples |
|---|---|---|
| `key_establishment` | yes | RSA encryption, ECDH, X25519, ML-KEM, DH |
| `signature` | yes | RSA, ECDSA, EdDSA, ML-DSA, LMS/XMSS signatures |
| `certificate` | yes | X.509 certificates in the repository |
| `protocol` | yes | A TLS configuration site |
| `symmetric` | no | AES, ChaCha20, DES |
| `hash` | no | SHA-256, SHA-384, MD5, SHA-1 |
| `kdf`, `mac`, `drbg` | no | key derivation, HMAC, random generators |

### The CNSA class (what the advisory says)

| Class | Meaning | Ready? |
|---|---|---|
| `cnsa2` | In CNSA 2.0 (Table I), general purpose: ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512 | ready |
| `hybrid_approved` | A TLS 1.3 hybrid key exchange whose post-quantum part is ML-KEM-1024 and whose classical part is CNSA 1.0 or better (for example `SecP384r1MLKEM1024`) | ready |
| `cnsa2_restricted` | In CNSA 2.0 for specific uses only: LMS/XMSS (firmware and software signing), SHA3-384/512. Always raises an info finding: "confirm the use" | ready |
| `cnsa1_interim` | In CNSA 1.0 (Table II): ECDH/ECDSA P-384, RSA and DH of 3072 bits or more; also P-521 and TLS 1.2. Classical and quantum-vulnerable; a fallback, not an approval | not ready |
| `not_approved` | Not approved in CNSA 2.0 or CNSA 1.0: RSA-2048, P-256, X25519, ML-KEM-768, `X25519MLKEM768`, pre-standard Kyber/Dilithium | not ready |
| `broken` | Classically broken (from outside the advisory): RSA under 2048 bits, TLS 1.0/1.1, SSL, MD5, SHA-1, DES | not ready |
| `unknown` | The family or the size is not visible | not ready (when in scope) |
| `not_covered` | A function the advisory has no table row for | left out |

A TLS setting takes the **worst** class of all its parts: every enabled
version, group and cipher suite. TLS 1.2 is never better than
`cnsa1_interim`. TLS 1.3 with no visible group list is `unknown`, because
library defaults are never assumed. A minimum version with no maximum enables
every later version.

### The quantum status

Each item also carries `quantum`:

- `shor_vulnerable`: a quantum computer breaks it (RSA, ECC, DH, DSA).
- `pq`: post-quantum (ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS, pre-standard
  Kyber/Dilithium).
- `symmetric`: symmetric ciphers and hashes.

---

## Findings

Findings are raised for items whose function is `key_establishment`,
`signature`, `certificate` or `protocol`, and for every `cnsa2_restricted`
item. Symmetric and hash items are inventory only (you can change this with
`finding_functions`, below). There is one finding per check, file and line.

**Finding id.** The `check_id` is `cbom.<function>.<family>`, for example
`cbom.key_establishment.rsa`, `cbom.signature.ecdsa`, `cbom.protocol.tls`. A
CA bundle is `cbom.certificate.bundle`. The title names only what is on the
line ("RSA-2048 key", "TLS 1.2, TLS 1.3 enabled"). The class, the advisory
quote and the advice go into the description and the recommendation. So a
policy update, or new evidence in another file, never changes a finding's
identity: its lineage, its triage and its SARIF alert stay the same.

**Category.** A size-only problem (RSA or DH too small) is `CWE-326`. A broken
algorithm or old protocol version is `CWE-327`. Everything else is
`pqc.<function>` (for example `pqc.protocol`). A CBOM `CWE-326` or `CWE-327`
finding merges with the CWE agent's finding of the same CWE on the same line.
`pqc.*` findings never merge with another agent's row, and the OWASP labeler
does not label them.

**Severity.** The defaults below are Vulture's choice, not advisory text. Key
establishment and protocols are one step more severe than signatures of the
same class, because of harvest now, decrypt later.

| Class | Key establishment, protocol | Signature, certificate |
|---|---|---|
| `broken` | high | high |
| `not_approved` | high | medium |
| `not_approved`, but post-quantum (ML-KEM-768, ML-DSA-65, Kyber, ...) | low | low |
| `cnsa1_interim` | medium | low |
| `unknown`, quantum-vulnerable ("size not visible") | low | low |
| `unknown` protocol (groups or suites not visible) | low | - |
| `cnsa2_restricted` | info | info |
| `cnsa2`, `hybrid_approved`, `not_covered` | no finding | no finding |

If `finding_functions` adds `symmetric` or `hash`, those items use the
signature column, so MD5 is high and SHA-256 medium.

---

## Readiness score

The score covers in-scope items only (key establishment, signature,
certificate, protocol). One unit is one crypto asset in one file, so a call
repeated in a file counts once.

```
score = ready / (ready + not_ready) * 100, rounded half up
```

- Ready: `cnsa2`, `hybrid_approved`, `cnsa2_restricted`.
- Not ready: `cnsa1_interim`, `not_approved`, `broken`, `unknown`.
- `not_covered` is left out.
- A failed or partial run always scores **0**. It is never "ready".
- A complete run with nothing in scope scores **100** in the data, with
  `in_scope_total: 0`.

**When the UI shows "n/a".** The CBOM score ring reads **n/a** when the run's
status is `complete` and `in_scope_total` is `0`: the run finished and found
no key-establishment, signature, certificate or TLS use, so there is nothing
to score. The readiness card then says "No key-establishment, signature,
certificate or TLS use found". A `failed` or `partial` run shows its **0**.
If you read the score through the API or the JSON output, check
`in_scope_total` before you trust a 100.

The score is stored as `scores.cbom` on the audit (server) and as
`engines[].inventory.score` in `vulture check --output json`. The readiness
block carries no second score.

### The `pqc_readiness` block

The agent's `result` carries a `pqc_readiness` block. `GET /api/audits/{id}`
serves it as `pqc_readiness`; `vulture check --output json` has it at
`engines[].inventory.pqc_readiness`. Every key below is always present.

| Key | Meaning |
|---|---|
| `status` | `complete`, `partial` (stopped early: deadline, timeout or cancel) or `failed` (no inventory was built) |
| `scope` | `full` (the whole repository) or `changed-files` (a `vulture check` change set) |
| `policy` | `{id, sha256}` of the policy file used (`sha256` is the hash of `pqc_policy.json`). `null` when the policy file failed to load |
| `in_scope_total` | `ready + not_ready` |
| `ready`, `not_ready` | In-scope units per bucket |
| `counts` | `{<class>: n}` over every unit, in scope or not (so MD5 shows in `counts.broken`) |
| `by_function` | `{<function>: {<class>: n}}`, every unit |
| `quantum` | `{shor_vulnerable, pq, symmetric}`, every unit |
| `shor_vulnerable_key_establishment` | In-scope key-establishment and protocol units that are `shor_vulnerable`: your harvest-now-decrypt-later exposure |
| `libraries` | Number of distinct libraries found |
| `incomplete_sources` | Files not fully read, `{path, reason, detail?}`, the first 50 |
| `incomplete_sources_total` | The full number of such files |
| `document` | `included`, `dropped_for_size`, `not_built` or `not_stored` (the server could not save it) |

When the policy file fails to load, `policy` is `null`, `counts` and
`by_function` are `{}`, and every other number is 0.

Example (from the demo repository used below):

```json
{
  "status": "complete",
  "scope": "full",
  "policy": {"id": "nsa-pp-26-4956-v1", "sha256": "b7f288bc…"},
  "in_scope_total": 3,
  "ready": 0,
  "not_ready": 3,
  "counts": {"broken": 0, "not_approved": 2, "cnsa1_interim": 1, "cnsa2_restricted": 0,
             "hybrid_approved": 0, "cnsa2": 0, "unknown": 0, "not_covered": 0},
  "by_function": {"key_establishment": {"not_approved": 1, "cnsa1_interim": 1, "...": 0},
                  "protocol": {"not_approved": 1, "...": 0}},
  "quantum": {"shor_vulnerable": 3, "pq": 0, "symmetric": 0},
  "shor_vulnerable_key_establishment": 3,
  "libraries": 0,
  "incomplete_sources": [],
  "incomplete_sources_total": 0,
  "document": "included"
}
```

---

## The CycloneDX document and the CSV

Each run builds one CycloneDX 1.6 JSON document:

- `components`: libraries (`type: library`, with a purl) and crypto assets
  (`type: cryptographic-asset`: algorithms, certificates, protocols, keys).
- `evidence.occurrences` on each asset: the file and line of every use, and
  `owners=@team` when `CODEOWNERS` names an owner.
- `properties` on each asset: `vulture:pqc_class`, `vulture:quantum`,
  `vulture:policy_row`, and `vulture:function_source` /
  `vulture:parameter_source` when a use or a curve was inferred.
- `dependencies[].provides` links a crypto library to the assets it most
  likely provides.
- `metadata.properties`: `vulture:scope` (`full` or `changed-files`),
  `vulture:status`, `vulture:policy`, and one `vulture:incomplete_source` per
  file not fully read.
- `compositions`: `incomplete` whenever anything was incomplete (a failed or
  partial run, a file not fully read, a size trim, or a change-set scope);
  otherwise `complete`.

Two runs on the same tree give the same document, except `serialNumber` and
`timestamp`.

**Size limit.** The agent keeps its part of the `result` message under 8 MiB.
Over that it trims, in order: occurrences beyond the first 20 per asset, then
non-crypto transitive libraries, then the whole document
(`pqc_readiness.document` = `dropped_for_size`). Findings are never dropped.

### Download from the server

```
GET /api/audits/{id}/cbom              -> the document, application/vnd.cyclonedx+json
GET /api/audits/{id}/cbom?format=csv   -> CSV download, vulture-cbom-<id>.csv
```

Any other `format` value is a 400. The endpoint has the same access rules as
`GET /api/audits/{id}` and works on a read-only viewer. With no document it
answers 404:

```json
{"error": "no cbom document", "reason": "not_requested"}
```

| `reason` | Why |
|---|---|
| `not_requested` | The audit did not run `cbom` |
| `not_built` | No document was built: a failed or partial run, or a result that never arrived |
| `dropped_for_size` | The document was over the size limit and was dropped |
| `not_stored` | The server could not save it (the audit still completed with all its findings, and its `degraded_reason` says "cbom document not stored") |

```bash
curl -fsS -H "Authorization: Bearer $VULTURE_TOKEN" \
  "$VULTURE_API_URL/api/audits/$AUDIT_ID/cbom" -o cbom.cdx.json
curl -fsS -H "Authorization: Bearer $VULTURE_TOKEN" \
  "$VULTURE_API_URL/api/audits/$AUDIT_ID/cbom?format=csv" -o cbom.csv
```

### The CSV

One row per use (crypto-asset occurrence). The same code
(`backend/pkg/cbomcsv`) builds it for the server and for `vulture check`.

```
algorithm,primitive,class,quantum,key_size,file,line,library,library_version,owner
ECDH P-384 (key_establishment),key-agree,cnsa1_interim,shor_vulnerable,,app/keys.py,4,,,
RSA-2048 (key_establishment),pke,not_approved,shor_vulnerable,2048,app/keys.py,5,,,
TLS 1.2 (protocol),,not_approved,shor_vulnerable,,deploy/nginx.conf,2,,,
```

A cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return gets a
leading `'`, so a spreadsheet does not run it as a formula.

---

## How to run it

### From the UI

1. Open **New Audit** and choose the source.
2. Tick **CBOM (PQC readiness)** in the audit types (marked "optional"). It
   is never ticked for you.
3. Start the audit. The live view shows the readiness card as soon as the
   agent's result arrives.
4. On the results page you get:
   - the **Post-quantum readiness** card: score, status, scope, counts by
     class and by use, and the number of key exchanges open to harvest now,
     decrypt later;
   - **Download CycloneDX** and **Download CSV** next to **Export Report**.
     When the audit has no document, both buttons are disabled and the reason
     is shown.

### With `vulture scan` (server)

These commands use the CLI client (the `cli/` binary, Mode D), which takes
`--types`, `--wait` and `--output`. The native install's own `vulture scan`
takes no `--types` and runs the default set, so it never runs `cbom`: in a
native install, tick CBOM in the UI or use `vulture check`.

```bash
# CBOM only
vulture scan /path/to/project --types cbom

# CBOM next to the default scanners
vulture scan /path/to/project --types cwe,cbom

# CI client: wait, then save the document or the CSV
vulture scan https://github.com/org/repo.git --types cbom --wait \
  --server https://vulture.example.com --api-key "$VULTURE_API_KEY" \
  --output cyclonedx > cbom.cdx.json
```

`--output cyclonedx` and `--output csv` download the document after the
audit. Use `--wait` when you redirect stdout: without it the live progress
is printed to stdout too. They need `cbom` in `--types`; without it the client stops with exit 2
before it sends anything. A `--exit-on` given to `scan` counts every
finding, CBOM findings included. See [cli_usage.md](cli_usage.md).

### Offline: `vulture check`

`vulture check` runs the CBOM engine on your machine. It needs no server, no
API key and no network, and it reads the working tree.

```bash
cd my-repo
vulture check --types cbom
```

```
PQC readiness: 0/100 (status complete)
Engine cbom: complete

Findings: 3
  [HIGH] RSA-2048 key
      app/keys.py:5  cbom.key_establishment.rsa  CWE-326
      RSA-2048: not approved in CNSA 2.0 or CNSA 1.0. RSA-2048: use not shown in the code, treated as key establishment.
      fix: CNSA 2.0 target (...): ML-KEM-1024 (FIPS PUB 203) ...
  [HIGH] TLS 1.2, TLS 1.3 enabled
      deploy/nginx.conf:2  cbom.protocol.tls  pqc.protocol
      ...
  [MEDIUM] ECDH P-384 key establishment
      app/keys.py:4  cbom.key_establishment.ecdh  pqc.key_establishment
      ...
```

The report starts with a verdict line (`PASS`, `BLOCKED`, `NO_FILES` or
`ERROR`), then the readiness and the findings, each with its file and line,
`check_id`, category, the reason and the fix.

- It scans the **whole repository** by default, with the same ignore rules as
  a server audit. `--changed` (staged files), `--base REF` (files changed
  since the merge base with `REF`) or named files check a change set instead;
  the readiness is then "of the N changed files", not a repository score.
- It **alerts only**: exit 0 whatever it finds. Add `--exit-on <severity>` to
  fail on findings at or above that severity (exit 1). Exit 2 means the check
  itself failed.
- `--output FORMAT[=PATH]` writes `text`, `json`, `sarif`, `html`, `md`,
  `cyclonedx` or `csv`. Repeat it to write several; at most one goes to
  stdout.

```bash
vulture check --types cbom --output text \
  --output cyclonedx=cbom.cdx.json --output csv=cbom.csv --output sarif=cbom.sarif
```

Full flag list and exit codes: [cli_usage.md](cli_usage.md#vulture-check).
CI examples: [ci_integration.md](ci_integration.md#offline-check-vulture-check).

---

## Configuration

The agent's `/info` `config_schema` has these keys. Set them in the audit
`config` of `POST /api/audits`, under the agent's name, for example
`{"cbom": {"detectors": ["keys", "tls"]}}`. The new-audit page in the UI
does not show these options; it runs the defaults.

| Key | Values | Default |
|---|---|---|
| `categories` | `["crypto_inventory"]` (the one skill) | `["crypto_inventory"]` |
| `detectors` | any of `libraries`, `algorithms`, `keys`, `tls`, `owners` | all |
| `ecosystems` | lock-file parsers: `cargo`, `composer`, `gem`, `golang`, `maven`, `npm`, `nuget`, `pypi` | all (empty list) |
| `finding_functions` | any of `key_establishment`, `signature`, `certificate`, `protocol`, `symmetric`, `hash`, `kdf`, `mac`, `drbg` | `key_establishment`, `signature`, `certificate`, `protocol` |
| `severity_overrides` | `{"<class>.<function>": "high" \| "medium" \| "low" \| "info" \| "none"}`; `none` raises no finding | `{}` |

Examples:

```json
{"cbom": {"finding_functions": ["key_establishment", "signature", "certificate", "protocol", "hash"]}}
{"cbom": {"severity_overrides": {"cnsa1_interim.signature": "info"}}}
```

`cnsa2_restricted` items are reported whatever `finding_functions` says.

An invalid value (an unknown detector, ecosystem, function, class or
severity, or the wrong type) is not an error: that key falls back to its
default, a progress note names the key, and the run goes on. Keys of other
agents in the same config are ignored.

`vulture scan` has no `--config` flag, so it uses the defaults; so does
`vulture check`.

---

## When a run fails or stops early

A failed or partial run is never "ready".

| Case | What you see |
|---|---|
| The skill fails, or a data table is broken | `ERROR: cbom inventory failed: <ExceptionClass>`; status `failed`, score 0, no findings |
| The audit deadline is close | `ERROR: cbom inventory incomplete: deadline`; status `partial`, score 0, the items found so far |
| The runner timed out before the skill returned | `ERROR: cbom inventory incomplete: timeout`; status `partial`, score 0, no items |
| The audit was cancelled | `ERROR: cbom inventory incomplete: cancelled` if a result is still sent |
| One file cannot be read (a bad lock file, an encrypted key, long lines, a bad `CODEOWNERS` line) | The file is listed in `incomplete_sources` with its reason; the document says `incomplete`; other files are not affected |

A failed or partial run also marks its result as truncated, so lineage never
closes a CBOM finding as "fixed" because of a run that did not finish.

In `vulture check`, an engine failure is exit 2, never a pass.

---

## Limits (not covered yet)

- **Java Maven `pom.xml`** is not read (Gradle lock files and jars are).
- **C and C++** code and package managers (Conan, vcpkg, CMake FetchContent,
  Meson, Bazel, `.gitmodules`, vendored headers) are not read.
- **SSH and IPsec/IKE configuration files** (`sshd_config`, `ssh_config`,
  IKE configs) are not read as protocol assets. SSH and IKE algorithm names
  are classified only where code names them.
- **Wi-Fi and identity credentials**, signing pipelines and trust-store
  settings are not covered.
- **Live traffic**: a code scan cannot see what a running system negotiates.
- **Library defaults are never assumed.** A TLS setting with no visible group
  or suite list is `unknown`, which counts as not ready.
- **A vendored crypto library without its own manifest** cannot be told apart
  from app code and is scanned as app code.
- **Java and Node certificate signing calls** are not read as a use of the
  signing key (Go and Python ones are).
- **Container images, OS packages and compiled binaries** are not scanned.
- **secp256k1 through JS/TS libraries** (ethers, viem, `@polkadot/*`, the
  Blockdaemon TSM SDK, `@noble/*`, `elliptic`, `secp256k1`, `siwe`) is counted
  only in a file that imports the library. A file that reaches it through its
  own wrapper module is missed; an import inside a comment still counts.
  Browser-wallet signing (`.signMessage(` and the like) is not inventoried; the
  server's check (`verifyMessage(`, SIWE `.verify(`) is a verify use. ECDH
  through `elliptic` or `secp256k1` (ECIES) is reported as ECDSA. A curveless
  ECDSA item (a TSM `sign` call) takes the one ECDSA curve seen in its file,
  else the one seen by these libraries' rows in its directory (an older row's
  curve, such as a JWT `"ES256"` label, never decides it). `hardhat`, the
  ethers v5 packages (`@ethersproject/*`) and Deno `npm:` imports count as
  imports. A SIWE `.verify(` counts only on a `SiweMessage`. sr25519, Keccak-256, WebCrypto (`crypto.subtle`), JS
  password hashing and key derivation, and other ecosystems' Ethereum libraries
  are not covered.
- `vulture check` runs the offline engines `cwe` and `cbom`
  (`--types cwe,cbom` runs both; a site both report is shown once, naming both).

## See also

- [agents/cbom/cbom_agent/skills/SKILLS.md](../../agents/cbom/cbom_agent/skills/SKILLS.md):
  the detection rules in full.
- [docs/architecture/agent_protocol.md](../architecture/agent_protocol.md),
  "CBOM result": the wire format and the storage.
- [cli_usage.md](cli_usage.md) and [ci_integration.md](ci_integration.md).
