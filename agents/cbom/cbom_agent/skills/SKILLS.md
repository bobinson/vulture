# CBOM (PQC readiness) — Skills

The cbom agent lists the cryptography a repository uses (a CBOM: Cryptography Bill of
Materials), checks every item against the NSA PP-26-4956 matrix, and reports how ready the
code is for post-quantum cryptography. It writes a CycloneDX 1.6 document beside the
findings.

**Skills only.** There is no LLM phase, no L5 judge and no memory lookup. `run_audit` turns
them off after building the shared runner arguments (`use_llm`, `validate_use_llm` and
`llm_tier3` are always `False`, `prior_context` is always empty), whatever the request or
`VULTURE_USE_LLM` says. There are no `@function_tool` wrappers and no `skill_tools`.

**Opt-in.** The agent runs only when an audit names `cbom`; no default audit type list
includes it (registry `ExplicitOnly`).

## The one skill: `crypto_inventory`

`SKILL_MAP = {"crypto_inventory": crypto_inventory}` (`cbom_agent/skills/__init__.py`).

`crypto_inventory(source_path)`:

1. Reads the run's config and the whole-audit deadline. The stop time is
   `deadline - max(5 s, 10% of the time left)`; with no deadline there is no stop time.
2. Loads the policy (`data/pqc_policy.json`), the pattern tables
   (`data/algorithm_patterns.json`, `data/tls_patterns.json`) and the library catalog
   (`data/crypto_libraries.json`). A broken table fails the skill here, before any file is
   read.
3. Runs `cbom_agent.core.analyze.analyze` over every file the shared walker lists (the
   same ignore rules as every agent: default ignore file, `.gitignore`, `.vultureignore`).
   Past the stop time, or once the audit is cancelled, no new file is read and the
   inventory is marked incomplete.
4. Runs `cbom_agent.core.assemble.assemble` to classify the items and build the findings,
   the readiness block and the score.
5. Returns `{"findings": [...], "inventory": <Inventory>}`. The runner reads only
   `findings`.

The same `analyze` and `assemble` serve `vulture check --types cbom` (the offline engine,
`cbom_agent/offline_engine.py`), so a server audit and an offline check agree.

## Detectors

| Detector | What it reads | What it finds |
|---|---|---|
| `libraries` | Lock files and manifests (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `package.json`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `requirements*.txt`, `Cargo.lock`, `composer.lock`, `packages.lock.json`, `go.sum`, `go.mod`, `Gemfile.lock`, `gradle.lockfile`, `*.jar`) | Library components with purls; a catalogued crypto library carries the property `vulture:crypto_library=true`. A crypto item is linked to a library only when its detection row names that library as provider (`cryptography` for `rsa.generate_private_key`, `node-forge` for `forge.*`, `paragonie/sodium_compat` for `ParagonIE_Sodium_Compat::crypto_*`) and the library is in the inventory; a Java JCA call links to a catalogued JCA provider in the inventory (Bouncy Castle); language built-ins (Python `hashlib`/`hmac`/`ssl`, Go `crypto/*`, Node `crypto`, PHP `sodium_*`/`openssl_*`), JWT algorithm names, keys and TLS settings are never linked. A directory below the scanned root whose own manifest (`composer.json` / `package.json` `name`, `pyproject.toml` `[project]` or `[tool.poetry]` `name`, `Cargo.toml` `[package]` `name`, `go.mod` `module`) names a catalogued crypto library of that ecosystem is a vendored copy: its files are still read like any other (no folder is skipped), and the library is listed once, with the manifest's version and the property `vulture:vendored_path=<dir>`, so the app's calls link to it. The outermost such directory wins; the scanned root's own manifest, and a manifest that only depends on a crypto library, vendor nothing. A copy without its manifest cannot be told apart and is read as app code |
| `algorithms` | Source code (Python, JavaScript, TypeScript, Java, Kotlin, Go, C#, PHP, Ruby, Rust) | Algorithm uses (RSA, ECDH, ECDSA, EdDSA, ML-KEM, ML-DSA, AES modes, hashes, ...) with key size, curve or parameter set when visible: key generation, signing and verifying (Go `ecdsa.Sign`/`Verify`, `rsa.SignPSS`, `ed25519.Sign`; Python `ec.ECDSA`, `padding.PSS`; Node `createSign` / `createVerify` / `crypto.sign` / `crypto.verify` and PHP `openssl_sign` / `openssl_verify` with an OpenSSL name: `sha256WithRSAEncryption` and `RSA-SHA256` are an RSA signature, `ecdsa-with-SHA384` an ECDSA signature, each also giving its hash; a bare hash name (`'sha256'`) gives the hash only; the names are in the policy alias table with their source), RSA encryption, key parsing (`x509.ParseECPrivateKey`; `x509.ParsePKCS8PrivateKey` / `ParsePKIXPublicKey` only when a type check such as `.(*ecdsa.PrivateKey)` follows within 8 lines, which gives the family), Go `elliptic.P256()` curves, PHP libsodium (`sodium_crypto_*` and `ParagonIE_Sodium_Compat::crypto_*`: sign is EdDSA Ed25519, box/kx/scalarmult is X25519, aead is AES-256-GCM, ChaCha20-Poly1305 or AEGIS, secretbox/stream is XSalsa20 or XChaCha20, generichash is BLAKE2b, pwhash is Argon2 or scrypt) and `openssl_*` (`openssl_sign`/`verify` is a signature whose key family is not visible, with the `OPENSSL_ALGO_*` hash; seal/open and public_encrypt/private_decrypt are RSA; `openssl_pkey_new` only with `OPENSSL_KEYTYPE_*` on the line), secp256k1 ECDSA through JavaScript/TypeScript blockchain and custody libraries, counted only in a file that imports the library (`imports`; a Deno `npm:` specifier and an `@version` count too): ethers, also through `hardhat` and the ethers v5 packages `@ethersproject/wallet`, `signing-key`, `hdnode` and `transactions` (`new Wallet(`, `new ethers.Wallet(`, `Wallet.createRandom(`, `SigningKey(`, v5 `HDNode.fromMnemonic(`), viem (`privateKeyToAccount(` and the other account makers), `verifyMessage(` / `verifyTypedData(` / `recover*Address(` / `verifySiweMessage(` (ethers or viem) and `siwe` `.verify(` as a verify use (only on a `SiweMessage`: a name, a typed name or a member name such as `this.msg` assigned from `new SiweMessage(` before the call, on an earlier line or to its left, or the call chained on the construction; `jwt.verify(` is not one), `@polkadot/keyring` (`new Keyring({ type: 'ethereum' })`, `ecdsa`; the type may sit up to 4 lines below the call, inside its options object), `@polkadot/util-crypto` (`secp256k1Sign` / `Verify` / `PairFromSeed`), the Blockdaemon TSM SDK (`ECDSA().generateKey(` with the curve from `curves.SECP256K1` / `P256` / `P384` / `P521` on the line, `ECDSA().sign(`), `@noble/curves` and `@noble/secp256k1` (`secp256k1.` / `secp.` sign, verify and key calls), `elliptic` (`new EC('secp256k1')`, `new elliptic.ec(...)`, `new (require('elliptic').ec)(...)`, or a constructor of any name in a file that imports `elliptic`, as an alias `const Ec = require('elliptic').ec`; curve from the argument) and `secp256k1` (`ecdsaSign` / `ecdsaVerify`); a bare quoted `'secp256k1'` is an ECDSA label (not on an import line, a side-effect import included, nor on a line holding `namedCurve`, `ECDH` or `new `). Browser-wallet signing (`.signMessage(`, `.signTransaction(`, `.signTypedData(`) is not inventoried. And JWT algorithm names as string literals (`"ES256"` is ECDSA P-256; `HS*` are MACs and are not listed) and as Go library constants (`jwt.SigningMethodRS256` / `PS*`, `jose.RS256`, `jwa.PS384` are an RSA signature; `SigningMethodES256` / `jose.ES384` / `jwa.ES512` ECDSA P-256 / P-384 / P-521; `SigningMethodEdDSA` / `jose.EdDSA` / `jwa.EdDSA` EdDSA; whole words only, never linked to a library). A match is not a use when it starts on the name a line defines or in that definition's parameter list (`function name(`, `public static function name(`, `def name(`, `func name(`, `func (r *T) name(`, `fn name(`, `fun name(`; a one-line body after it, and an anonymous function, still count), or inside a string literal (`defined('OPENSSL_ALGO_SHA256')`; quotes known for PHP, Python, Ruby, JavaScript, TypeScript, Go, Java, Kotlin, Scala, C#, Rust). A JWT name row reads the quoted literal from its opening quote, so it still counts. A hash on a line that also holds `hmac.New(`, `createHmac(`, `hmac.new(`, `hash_hmac(`, `Mac.getInstance("Hmac` or `HMAC(` is not counted as a hash; Go `hmac.New(` is an HMAC (a MAC, out of scope), with the hash as its parameter when it is on the line (`hmac.New(sha1.New, k)` is HMAC SHA-1) |
| `keys` | `.pem`, `.crt`, `.cer`, `.der`, `.key`, `.pub` files, and PEM blocks inside text files | Keys and certificates (type, size, curve, validity dates, CA or not); key bytes are never kept. A key-named file counts only with key structure: a PEM marker, DER (a SEQUENCE tag with a well-formed length; a one-byte length must also fit the file and open with an INTEGER or SEQUENCE) or an OpenSSH prefix. Anything else (a text secret named `*.key`) is skipped: no item, no finding, no `incomplete_sources` entry. A PEM block whose body holds no encoded material (no line that is base64 alone and no base64 run of 16 or more characters: a marker in a string constant, a regular expression or placeholder text) is skipped the same way. A BEGIN marker with another BEGIN before the next END starts no block (RFC 7468: a block holds no other marker), so a list of marker constants, or a truncated block before a whole one, gives nothing; the whole block is read at its own line. An indented block (documentation) is read as is. A legacy encrypted key (`Proc-Type: 4,ENCRYPTED`) under `RSA PRIVATE KEY`, `EC PRIVATE KEY` or `DSA PRIVATE KEY` takes the family its label names, size unread, with an `encrypted` entry. Any other encrypted key (PKCS #8 `ENCRYPTED PRIVATE KEY`), and a damaged, truncated or elided real key, is an `unknown` item |
| `tls` | Server config files (`.conf`, `.cnf`, `.cfg`: nginx, Apache) and TLS settings in code (Go, Java, .NET, Node.js, PHP, Python, Ruby) | Protocol versions, cipher suites and key-exchange groups |
| `owners` | The first `CODEOWNERS` found at `.github/CODEOWNERS`, `CODEOWNERS`, `docs/CODEOWNERS` | Owners of each file with an item, added to findings and occurrences |

Test files and generated files are not inventoried; the test is made on the path relative to
the scanned root, so a repository checked out under a directory named `tests` is still read.

## Findings

One finding per `(check_id, category, file, line)`: each line that uses a raising item is
its own finding. The `check_id` is
`cbom.<function>.<family>` (for example `cbom.key_establishment.rsa`, `cbom.hash.md5`).
Severity comes from the policy's class-by-function table. By default only key
establishment, signature, certificate and protocol items raise findings; hash and
symmetric items are listed in the document only. `cnsa2_restricted` items always raise a
finding.

A file holding two or more CA certificates (basicConstraints CA: roots and intermediates),
such as a vendored trust bundle, raises one finding for the file instead: `check_id`
`cbom.certificate.bundle`, title `CA bundle: N certificates`, the count per class and of
SHA-1-signed certificates in the description, the worst severity, the first certificate's
line, and a reference to every certificate asset. Every certificate stays its own asset and
counts in the readiness block as before. A single certificate, or leaf certificates, keep one
finding each.

A curveless ECDSA, ECDH or EdDSA use (`ecdsa.Sign(...)`, `ec.ECDH()`, `"EdDSA"`) takes the
curve when every curve seen for that family in the same file, else in the same directory (its
parent only), is the same one; otherwise it stays unknown. In the directory, an item of a 0111
row (JS/TS secp256k1 libraries, `file_evidence`) and an older item never decide for each
other: a TSM `sign` takes the curve of a TSM key beside it, never of a JWT `"ES256"` label. The inventory keeps what was seen on the line;
the inference is applied when assets are built. Such a use joins the asset of that curve,
the asset carries one `vulture:parameter_source` property per inferred place
(`inferred_file <path>:<line>` or `inferred_dir <path>:<line>`), and its finding's
description says the curve was inferred; the title names only what is on the line.

An item that only makes or loads a key (a key generation or key parsing call, a key file, a
PEM key in a source file) does not show what the key is used for, so by default it counts as
key establishment. It takes the function of the uses of its family that were seen, in this
order: the same file; for a key file, the source files whose string literals name it (the
literal, without a leading `./`, is the key's path from the root, or ends it on whole path
segments, as `'keys/jwt.pub'` does for `config/keys/jwt.pub`); the same directory (its parent
only). The first place that saw any use decides, and only when all its uses agree; mixed uses,
or none, keep key establishment. A use seen on a line never changes, an inferred use is never
evidence for another item, and a key size is never inferred. The asset carries
`vulture:function_source` (`inferred_file`, `inferred_ref` or `inferred_dir`, then the item's
`<path>:<line>`), the readiness counts and the finding's severity follow the inferred
function, and its description says `use inferred from <path>:<line>` with the place of the use.
When nothing decides, the description says `use not shown in the code, treated as key
establishment`. Every line of the description names the item with one label: when a curve is
inferred, the use line names it with that curve as the class line does (`ECDSA P-256: use not
shown in the code, ...`).

An inferred fact (a curve or a use) never moves a finding's identity (D36). Lineage and triage
find a stored finding by its `check_id`, `category`, `title`, file and agent, so these, the
grouping key and whether the finding exists at all come from the item as read on its own line.
A key whose use is not on its line keeps `check_id` `cbom.key_establishment.<family>` (the safe
default), the default's category, and the title `<label> key` (for example `RSA-2048 key`)
whether its use is inferred, mixed or unseen; a line that also shows a use is titled with that
function. Inference changes only the severity (the line's own when the inferred function has
none, for example after a `severity_overrides` entry of `none`), the description, the
recommendation, the references, the CBOM asset and the readiness counts. So a signing call
added or removed in another file changes the key finding's severity, not its row, and its
SARIF `ruleId` and fingerprints stay the same.

A call outranks a label. Each use seen is either a call (a sign, verify or encrypt call, a JWT
library constant such as `SigningMethodRS256`, `jwt.sign(..., { algorithm: 'RS256' })`) or a
label: a bare quoted algorithm name (a JWT `alg` such as `"RS256"`) on a line that calls no
JWT library sign / verify / encode / decode method (`Algo: "RS256"`, `'RS256'` in SQL text,
`const ALG = 'RS256'`). The detection rows that read a quoted name carry `label: true`, and
the item keeps the result (`use_label`). The places above are walked for calls first; labels
count only when no place in reach (same file, files naming the key, same directory) saw a
call, so a call in the directory is cited before a label in the key's own file. The reach is
never widened, mixed calls stay mixed, and the curve of a curveless use still comes from a
label.

For a use taken from a file that names a key file (`inferred_ref`), the first literal in that
file that names the key is recorded too: the description adds `That file names this key at
<path>:<line>`, and the asset carries `vulture:function_ref` (`<key path>:<line> named at
<path>:<line>`).

Signing a certificate is a signature use of the signing key. Go
`x509.CreateCertificate(rand, template, parent, pub, signer)` and Python `cryptography`
`<builder>.sign(signer, hashes.<H>())` (one line, or the last line of a chained builder) are
read. The Python row names the `signer` group. The Go row (`call_signer`) matches the call's
opening parenthesis only and takes the call's last argument as the signer, read forward to the
parenthesis that closes the call: the arguments may span lines (gofmt's layout), up to 20
lines from the call's first line; comment lines are skipped, a bracket or comma inside a
string is not code, and a line over the 400-character cap ends the read. Only the call's own
text is read, so a second call on the same line (`must(x509.CreateCertificate(..., ca),
key)`, `...; log.Println(err, key)`) is never taken for it, and the last argument must be a
bare name (`ca.key`, `signerFor(key)` give nothing). The hit is kept only when an earlier line
of the same file assigns that name (`key, err := rsa.GenerateKey(...)`, `key =
rsa.generate_private_key(...)`, or the variable a PKCS#8 key is parsed into when a type check
confirms it RSA) from a row that only makes or loads a key, and no later detected line has
assigned the name again (`key, _ := ecdsa.GenerateKey(...)`); it then takes that key's family,
never its size, and a key made in the same file takes the signature use from that line, the
line where the call starts. A certified public key that is not the signer, an unresolved
signer, a call that does not close within the bound, a commented-out or quoted call, and
Python's other `.sign(` forms (padding, ECDSA, Ed25519) give nothing.

One key, one finding: a signing line whose signer resolved is an occurrence of the key's own
asset (the asset of the key's line, whatever function it has, including key establishment
when the key also encrypts), not an item of its own: it adds no asset, no finding and no
readiness unit. The key keeps its single finding, with the identity of its own line (D36) and
its inferred signature use citing the signing line. A signature call that is not certificate
signing (`rsa.SignPKCS1v15`) is still its own RSA signature item with no size. Java and Node
certificate signing are not read.

A certificate whose serial number is zero or negative (RFC 5280 forbids it) is still listed,
and no warning is raised. `cryptography` warns when it parses such a serial; the inventory
never reads the serial, so the certificate is parsed from a copy whose serial's first byte is
made positive (same length, every other byte unchanged); a PEM block is rebuilt around it with
its markers kept. `cryptography` also warns on every FFDH key object it builds, so an FFDH key
(a key file in PEM or DER, public or PKCS #8 private, or a certificate's key) is never built:
it is recognised by its algorithm OID (dhpublicnumber or dhKeyAgreement) and its size is the bit
length of the prime p, read from the DER. No warning filter is ever changed, so scans running
at the same time in one process cannot affect each other's warnings (round 3d).

## Result keys

The agent adds these keys to the runner's `result` event (through the runner's
`result_extra` option); it never sends a `result` event of its own.

- `score`: the readiness score: ready in-scope units out of all in-scope units, rounded half
  up; 100 when nothing is in scope; 0 unless the inventory is complete.
- `pqc_readiness`: status (`complete`, `partial`, `failed`), policy id and hash, counts by
  class, by function and by quantum exposure, the files not fully read
  (`incomplete_sources`, first 50, plus a total), and the document state (`included`,
  `dropped_for_size`, `not_built`; the backend sets `not_stored` when it could not save a
  document the agent sent).
- `cbom_document`: the CycloneDX 1.6 document, or `null`.
- On a failed or partial inventory only: `scan_truncated: true` (so lineage never marks a
  finding fixed from a run that did not finish) and `degraded_reason`.

## Configuration (`/info` `config_schema`)

| Key | Values | Default |
|---|---|---|
| `categories` | `["crypto_inventory"]` | `["crypto_inventory"]` |
| `detectors` | any of `libraries`, `algorithms`, `keys`, `tls`, `owners` | all |
| `ecosystems` | lock-file ecosystems: `cargo`, `composer`, `gem`, `golang`, `maven`, `npm`, `nuget`, `pypi` | all (empty list) |
| `finding_functions` | any of the policy's functions | `key_establishment`, `signature`, `certificate`, `protocol` |
| `severity_overrides` | `{"<class>.<function>": "high" \| "medium" \| "low" \| "info" \| "none"}` (`none` = no finding) | `{}` |

The config is checked when a run starts. An invalid value of one of these keys (an unknown
detector, ecosystem, function, class or severity, or a value of the wrong type) falls back to
that key's default, a thinking note names the key, and the run goes on. Other keys in the
audit config (`use_llm`, `validate`, ...) are not this agent's and are ignored.

## Failure modes

| Case | What the run shows |
|---|---|
| The skill raises, or a policy or pattern table is invalid | The runner's `Skill crypto_inventory failed: ...` line, then `ERROR: cbom inventory failed: <ExceptionClass>`; status `failed`, score 0, no findings, `scan_truncated`, `degraded_reason`; a document with incomplete compositions when the policy loaded |
| Stop time reached | `ERROR: cbom inventory incomplete: deadline`; status `partial`, score 0, the items found so far |
| Runner deadline before the skill returns | The runner's `[partial results]` line, then `ERROR: cbom inventory incomplete: timeout`; status `partial`, score 0, no items |
| Audit cancelled | `ERROR: cbom inventory incomplete: cancelled` if a result is still sent; status `partial` |
| A folder cannot be listed (permission denied) | The folder is listed in `incomplete_sources` as `unreadable` (detail `folder`), status `partial` and score 0 (it may hold the keys that matter), the document's compositions say `incomplete`, and the runner's `WARNING:` line, `unreadable_dirs` and `degraded_reason` name it. No `ERROR:` line and no `scan_truncated`: the rest of the tree is inventoried as usual. The offline engine gives the same status |
| A lock file, jar, YAML lock, key or certificate cannot be read, a line is over 400 characters, a `CODEOWNERS` line is bad | The file is listed in `incomplete_sources` with the reason, a thinking note names it, the document's compositions say `incomplete`; other files and findings are unaffected. For lines over 400 characters the entry is `long_lines_skipped` with the file's count as `detail`; the file's other lines are read, so `vulture check` reports it as partly scanned |
| The document is over the size budget (8 MiB with the findings) | Trimmed in order: occurrences beyond the first 20 per asset, then non-crypto transitive libraries, then the whole document (`document: dropped_for_size`). Each step is a thinking note and a `compositions` entry. Findings are never dropped |
| The runner's `score_override` or `result_extra` call raises | The runner logs it and sends the result without `pqc_readiness` and `cbom_document` |
