# Third-Party Licenses

Vulture itself is licensed under the Apache License 2.0 (see [LICENSE](LICENSE)).
This document records every body of third-party content redistributed in this
repository, the upstream license that governs it, and the modifications, if any,
that have been applied. The summary form of these notices is in [NOTICE](NOTICE);
this file is the authoritative long form.

For runtime *dependencies* (Go modules, Python packages, npm packages),
see the dependency manifests:
- Go backend: [`backend/go.mod`](backend/go.mod), [`cli/go.mod`](cli/go.mod)
- Python agents: [`agents/*/pyproject.toml`](agents/)
- Frontend: [`frontend/package.json`](frontend/package.json)

All current runtime dependencies use permissive OSI-approved licenses (Apache-2.0,
MIT, BSD-3-Clause, BSD-2-Clause). No GPL/AGPL/SSPL or non-OSI licenses are pulled
in by the lockfiles as of the v0.1.0 release.

**One exception, scoped:** the optional bundled Opengrep plugin
(`plugins/opengrep/`) ships a Dockerfile whose build, on the user's machine,
downloads the Opengrep engine (LGPL-2.1) from Opengrep's own release; Vulture
never publishes that image or the engine. The engine runs as a separate process
in its own container and communicates with Vulture exclusively over HTTP/SSE —
no static linking, no in-process loading. The Apache-2.0 Vulture code is
therefore not a derivative work of Opengrep. See section 4 below for the full
attribution and the rationale, and for the permissively licensed rule sets the
plugin bundles.

---

## 1. MITRE CWE™ (Common Weakness Enumeration)

**What:** A community-developed list of common software and hardware weakness types,
maintained by The MITRE Corporation.

**Upstream version vendored:** CWE 4.19.1.

**Upstream URL:** https://cwe.mitre.org/

**License / terms:** [CWE Terms of Use](https://cwe.mitre.org/about/termsofuse.html).
Copyright © 2006-2025 The MITRE Corporation. All rights reserved. The CWE Terms of
Use permit redistribution provided that the MITRE copyright notice and attribution
to MITRE are retained and made visible to users of derivative works.

**What we redistribute:**
- `agents/cwe/cwe_agent/data/cwe_catalog.json` — a flat lookup JSON derived from
  the upstream `cwec_v4.19.1.xml`. Field names preserve the upstream attribute
  vocabulary; copyright attribution is preserved at the catalog-file level via
  [`agents/cwe/cwe_agent/data/LICENSE.md`](agents/cwe/cwe_agent/data/LICENSE.md).

**What we do NOT redistribute (replaced by pointer files):**
- The raw upstream XML (`cwec_v4.19.1.xml`).
- The human-readable PDF (`cwec_v4.19.1.pdf`).
- The XSD schema (`cwe_schema_latest.xsd`).

The pointer files under [`docs/features/0014_cwe_version_4.19.1/`](docs/features/0014_cwe_version_4.19.1/)
and [`docs/features/0010_cwe_audit/`](docs/features/0010_cwe_audit/) document the
upstream URLs, versions, and SHA-256 checksums needed to fetch a local copy if you
want to regenerate `cwe_catalog.json` from scratch or audit the transformation.

**Modifications applied:** XML → JSON transformation; `Observed_Examples` extracted
into a structured field; `tech_words` synonym index added; taxonomic rollup helpers
added for Class/Pillar parents. None of the modifications alter, omit, or
contradict the upstream weakness descriptions.

---

## 2. OWASP Application Security Verification Standard (ASVS) v5.0.0

**What:** A list of application security verification requirements maintained by
the OWASP Foundation, organized into 17 chapters and three verification levels.

**Upstream version vendored:** ASVS 5.0.0.

**Upstream URL:** https://github.com/OWASP/ASVS

**License / terms:** Creative Commons Attribution-ShareAlike 4.0 International
([CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/)). Copyright ©
The OWASP Foundation and contributors.

CC BY-SA 4.0 obligations on the redistributed data files:
1. **Attribution** — credit the OWASP Foundation and link to ASVS upstream.
2. **License notice** — provide a link to CC BY-SA 4.0.
3. **Indication of changes** — declare what was modified.
4. **ShareAlike** — derivative works of the ASVS *content* must be licensed under
   CC BY-SA 4.0 (or a later compatible CC version). This applies to the data
   files in `agents/asvs/asvs_agent/data/` only; the rest of Vulture (Apache-2.0
   code) is not a derivative of ASVS content.

**What we redistribute** (under CC BY-SA 4.0; see also
[`agents/asvs/asvs_agent/data/LICENSE.md`](agents/asvs/asvs_agent/data/LICENSE.md)):
- `agents/asvs/asvs_agent/data/asvs_source.json` — direct upstream extraction.
- `agents/asvs/asvs_agent/data/asvs_catalog.json` — reorganized lookup form.
- `agents/asvs/asvs_agent/data/asvs_cwe_crosswalk.json` — LLM-assisted mapping
  from each ASVS req_id to one or more CWE IDs (the upstream v5.0.0 dropped the
  CWE column; this is our reconstruction). Considered a derivative.
- `agents/asvs/asvs_agent/data/asvs_detectability.json` — per-requirement
  classification into `static` / `runtime` / `policy`. Considered a derivative.

**Modifications applied:** transformation to lookup JSON; addition of CWE
crosswalk; addition of detectability classification. The text of each requirement
is preserved verbatim where included.

---

## 3. NIST SP 800-218 — Secure Software Development Framework (SSDF)

**What:** NIST's recommended set of secure software development practices.

**Upstream version vendored:** SSDF v1.1.

**Upstream URL:** https://csrc.nist.gov/Projects/ssdf

**License / terms:** Works of the U.S. federal government are public-domain in
the United States (17 USC §105). NIST publications carry no copyright restriction
on use, reproduction, or redistribution.

**What we redistribute:**
- `agents/ssdf/ssdf_agent/practice_groups/` — the SSDF practice groups (PO, PS,
  PW, RV) and per-practice rules used by the SSDF agent.

**Modifications applied:** the SSDF text is parsed into structured Python
modules; section numbers and identifiers are preserved.

---

## 4. Opengrep engine and bundled rules (bundled plugin)

**What:** Opengrep, a multi-language static-analysis engine (the community fork
of Semgrep CE; not affiliated with or endorsed by Semgrep, Inc.). Vulture ships a
bundled reference plugin (`plugins/opengrep/`) that wraps the Opengrep CLI behind
the Vulture plugin contract.

**Upstream version used:** 1.33.1, not vendored — the plugin's image build, on the
user's machine, downloads `opengrep_manylinux_{x86,aarch64}` from Opengrep's
release and checks it against a pinned sha256 (each asset's keyless signature,
from Opengrep's `rolling-release.yml` workflow, was verified when the digests were
pinned). No Opengrep source or binary is committed to this repository, shipped in
a release, or published in an image. Nothing of Semgrep's (image, packages,
binaries or rules) is used.

**Upstream URL:** https://github.com/opengrep/opengrep

**License / terms:** GNU Lesser General Public License v2.1
([LGPL-2.1](https://www.gnu.org/licenses/old-licenses/lgpl-2.1.html)).

**Separate-process rationale (why Apache-2.0 Vulture code is not a derivative
work of LGPL-2.1 Opengrep):**

1. Opengrep is invoked as a **separate process** running in its own container.
   Vulture does not link Opengrep's libraries into its own address space.
2. Communication is over the network: Vulture POSTs an audit request to the
   plugin's `/run` endpoint and consumes an SSE stream. No shared memory, no
   FFI, no dynamic library load.
3. The plugin wrapper at `plugins/opengrep/src/wrapper.py` is Apache-2.0
   Vulture code; it executes the Opengrep CLI via `subprocess.run`.
4. The LGPL-2.1 distribution obligations apply to whoever distributes Opengrep
   (Opengrep's release), not to Vulture, which distributes no part of it.

**Bundled rule sets (redistributed, permissive licences only):** see
`plugins/opengrep/rules/RULESET_SNAPSHOT.json` for every file's source, commit,
sha256 and licence, and each set's `LICENSE` and `SOURCE.md`.

| Set | Upstream @ commit | Licence | What is bundled (unmodified) |
|---|---|---|---|
| `gitlab` | [GitLab sast-rules](https://gitlab.com/gitlab-org/security-products/sast-rules) @ `9c375dc49a7cd431e2b95c2620af651ef1d096a4` | MIT, © 2011-present GitLab Inc.; the 26 `go/` files marked "Apache 2.0 (c) gosec" derive from [gosec](https://github.com/securego/gosec) (Apache-2.0, `LICENSE-APACHE-2.0`) | 263 rule files from `csharp/ go/ java/ javascript/ python/ scala/` in `plugins/opengrep/rules/third_party/gitlab/` |
| `0xdea` | [0xdea/semgrep-rules](https://github.com/0xdea/semgrep-rules) @ `60d33a2ab635e529fc7aad9328005c9ba8ac99d3` | MIT, © 2022 raptor (Marco Ivaldi) | 47 rule files from `rules/c/` in `plugins/opengrep/rules/third_party/0xdea/` |

Files whose provenance could not be shown to be the set's own (e.g. rules
matching semgrep-rules, or naming its former owner) are left out and listed in
each set's `SOURCE.md`. elttam/semgrep-rules is not bundled: although MIT, its
LICENSE names Semgrep as the copyright holder.

Never bundled or fetched: the Semgrep Registry (`p/…`, `r/…`) and the
semgrep-rules repository (Semgrep Rules License v1.0: internal use only), the
archived opengrep-rules fork (LGPL-2.1 with the Commons Clause), and copyleft or
non-commercial rule sets.

---

## 5. Runtime dependencies (summary)

The full transitive list is generated by the package managers (`go list -m all`,
`pip-licenses`, `npm ls`); a current SBOM may be attached to the GitHub release.

Direct dependencies of note:

**Go backend / CLI:**
- `github.com/google/uuid` — BSD-3-Clause
- `github.com/lib/pq` — MIT
- `golang.org/x/crypto` — BSD-3-Clause
- `modernc.org/sqlite` — BSD-3-Clause

**Python agents (via `agents/shared/pyproject.toml`):**
- `fastapi`, `pydantic`, `openai-agents`, `litellm`, `tiktoken` — MIT
- `uvicorn`, `httpx`, `sse-starlette` — BSD-3-Clause

**Python agents — AST layer, feature 0102 (via `agents/shared/pyproject.toml`;
version as locked in `agents/requirements-frozen.txt`):**
- `tree-sitter` 0.26.0 — MIT — AST layer, feature 0102
- `tree-sitter-javascript` 0.25.0 — MIT — AST layer, feature 0102
- `tree-sitter-typescript` 0.23.2 — MIT — AST layer, feature 0102
- `tree-sitter-python` 0.25.0 — MIT — AST layer, feature 0102
- `tree-sitter-go` 0.25.0 — MIT — AST layer, feature 0102
- `tree-sitter-java` 0.23.5 — MIT — AST layer, feature 0102
- `tree-sitter-rust` 0.24.2 — MIT — AST layer, feature 0102
- `tree-sitter-php` 0.25.1 — MIT — AST layer, feature 0102
- `tree-sitter-c` 0.24.2 — MIT — AST layer, feature 0102
- `tree-sitter-cpp` 0.23.4 — MIT — AST layer, feature 0102

**Frontend:**
- `react`, `react-dom`, `react-router-dom`, `i18next` — MIT
- `vite`, `vitest`, `@playwright/test` — MIT
- `tailwindcss` — MIT

**Copyleft status (corrected 2026-06-24).** The Python / Go / npm *application*
dependencies in the lockfiles are permissive (MIT / BSD / Apache-2.0). The earlier
blanket "no copyleft present" statement was **inaccurate and is withdrawn**: the
bundled Semgrep plugin is LGPL-2.1 (see NOTICE), and the **bundled native-install
runtime** (§6) ships a GPL-3.0 component on macOS.

---

## 6. Bundled native-install runtime (Mode E tarballs)

`release.yml` bundles a python-build-standalone (PBS) CPython 3.14 runtime into
every native-install tarball (`runtime/python/`), so the components below are
**redistributed in the release binaries** and must be attributed. Inventory
verified 2026-12-18 against the pinned build `cpython-3.14.11+20261215`
(SHA-matched to `scripts/pbs-shas-20261215.txt`).

| Component | Version | License | Where |
|-----------|---------|---------|-------|
| CPython | 3.14.11 | PSF License Agreement | the interpreter |
| OpenSSL | 3.x | Apache-2.0 | `_ssl`, `_hashlib` |
| SQLite | 3.x | public domain | `_sqlite3` |
| zlib | 1.4 | zlib | `zlib` |
| xz / liblzma | 5.x | 0BSD / public domain | `_lzma` |
| bzip2 | 1.0.8 | bzip2 (BSD-like) | `_bz2` |
| libffi | — | MIT | `_ctypes` |
| expat | 2.11.0 | MIT | `pyexpat` |
| Zstandard | 1.6.0 | BSD-3-Clause (dual BSD / GPL-2.0; used under BSD) | `_zstd` (new in Python 3.14) |
| mimalloc | — | MIT | the interpreter (memory allocator, part of CPython) |
| libmpdec | 4.0.0 | BSD-2-Clause | `_decimal` |
| ncurses | 6.5 | MIT/X11-style | `_curses` |
| **libedit** | — | BSD-2-Clause | `readline` — **NOT** GNU readline (no GPL) |
| Tcl/Tk | 9.0 | Tcl/Tk (BSD-style) | `_tkinter` (`libtcl9*.so`) |
| ~~Berkeley DB / GNU gdbm~~ | — | — | **REMOVED** — these backed `_dbm` (`dbm.ndbm`): Berkeley DB on Linux, **GPL-3.0 GNU gdbm on macOS**. `_dbm.*.so` is now **stripped on every platform** at build. See ✅ below. |

> **✅ Resolved (2026-06-24) — `_dbm` is stripped at build.** The macOS PBS
> `_dbm.cpython-312-darwin.so` statically linked **GNU gdbm (GPL-3.0)** as its ndbm
> backend (Linux used Berkeley DB / Sleepycat). Since nothing in Vulture uses
> `dbm.ndbm` (`dbm.open()` falls back to the pure-Python `dbm.dumb`),
> `build-release.sh` now **removes `_dbm.*.so` from the bundled runtime on every
> platform** via `strip_copyleft_modules` (`scripts/lib/runtime_strip.sh`), and
> `assert_no_copyleft_native` **hard-fails the build** if any GPL/AGPL native code
> remains. Result: **every release tarball is permissive-only** — verified against
> the real macOS `_dbm.so`, guarded by `scripts/tests/test_runtime_strip.sh`.

PBS `install_only` archives ship only CPython's own `LICENSE.txt` — not the
upstream libraries' license texts. Source those from the full PBS build's
`licenses/` manifest (or upstream) and vendor them for completeness.

---

## 7. CycloneDX and SARIF JSON schemas (CBOM agent, feature 0110)

**What:** the JSON schemas the CBOM agent's tests use to validate the documents
Vulture writes: the CycloneDX 1.6 BOM schema with the two schemas it references,
and the OASIS SARIF 2.1.0 schema.

| File (under `agents/cbom/cbom_agent/data/schemas/`) | Upstream | License |
|---|---|---|
| `bom-1.6.schema.json` | CycloneDX specification, `$id` `http://cyclonedx.org/schema/bom-1.6.schema.json` | Apache-2.0 (its `$comment`: "CycloneDX JSON schema is published under the terms of the Apache License 2.0.") |
| `jsf-0.82.schema.json` | CycloneDX specification, `$id` `http://cyclonedx.org/schema/jsf-0.82.schema.json`; JSF was developed by Anders Rundgren as part of the OpenKeyStore project | Apache-2.0 (its `$comment` says so) |
| `spdx.schema.json` | CycloneDX specification, `$id` `http://cyclonedx.org/schema/spdx.schema.json` (SPDX license list v1.0-3.23) | Apache-2.0 (the CycloneDX specification repository's license; the file has no header) |
| `sarif-2.1.0.schema.json` | OASIS SARIF 2.1.0 errata 01, `https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json` | OASIS copyright notice and IPR Policy (below); the file has no header |

**Upstream URLs:** https://github.com/CycloneDX/specification ·
https://docs.oasis-open.org/sarif/sarif/v2.1.0/

**Modifications applied:** none by Vulture; the files are vendored from the
upstream URLs above.

**OASIS terms (applies to `sarif-2.1.0.schema.json`):** the schema is part of
the OASIS SARIF 2.1.0 standard, Copyright © OASIS Open, All Rights Reserved. It
is redistributed under the copyright notice in the "Notices" section of the
SARIF 2.1.0 specification (https://docs.oasis-open.org/sarif/sarif/v2.1.0/) and
the OASIS Intellectual Property Rights Policy
(https://www.oasis-open.org/policies-guidelines/ipr/). That notice allows the
document to be copied and distributed provided the copyright notice and that
section are kept with it; read the specification's Notices section for its
exact terms. The schema file itself has no header, so this entry carries the
attribution.

---

## 8. NSA Cybersecurity Advisory PP-26-4956 (CBOM agent, feature 0110)

**What:** NSA Cybersecurity Advisory PP-26-4956, "Immediate Actions to Push
Toward Post-Quantum", December 2026, Ver 1.0. Its Appendix Tables I and II
(CNSA 2.0 and CNSA 1.0 algorithms from CNSS Policy 15) and action text are the
source of the CBOM agent's policy table.

**License / terms:** a work of the U.S. federal government, so public domain in
the United States (17 USC §105). The advisory's own "Purpose" section says its
information "may be shared broadly to reach all appropriate stakeholders".

**What we redistribute:**
- `agents/cbom/cbom_agent/data/pp-26-4956.txt` — the `pdftotext` output of the
  published PDF. Its sha256 (`26efafb2…83b9`) is recorded as `source_sha256`
  in the policy `meta` (`agents/cbom/cbom_agent/data/pqc_policy.json`), and the
  policy rows quote it verbatim.

**Modifications applied:** text extraction from the PDF only; the wording is
unchanged.

**Endorsement:** the advisory carries a "Disclaimer of endorsement". Vulture's
use of it, and of NSA's name, does not imply endorsement of Vulture by NSA or
the U.S. Government.
