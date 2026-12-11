"""Value types of the CBOM core (design §5.2, plan "Interfaces").

All types are plain stdlib dataclasses so the offline runner can import them under
`python -I` without the server stack. `CryptoItem`, `Library` and `NotScanned` are frozen and
hashable; `Inventory` is frozen too (its lists are built first, then handed over).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class CryptoItem:
    """One use of cryptography at one place, or a combination of parts.

    - `family`: lower-case algorithm family as the policy rows name it (`rsa`, `ecdh`,
      `ml-kem`, `sha-384`, `tls`, `hybrid`, ...); `unknown` when the algorithm is not visible.
    - `parameter`: key size in bits (`"2048"`), curve (`"P-384"`), parameter set (`"1024"`,
      `"87"`), DH group (`"modp3072"`, `"ffdhe2048"`), TLS version (`"1.3"`, `"SSL3.0"`);
      `None` when not visible.
    - `primitive`: CycloneDX primitive (`pke`, `signature`, `kem`, `key-agree`, `ae`,
      `block-cipher`, `stream-cipher`, `hash`, `mac`, `kdf`, `drbg`) or `None`.
    - `function`: detector's function when it knows it (`key_establishment`, `signature`,
      `certificate`, `protocol`, `symmetric`, `hash`, `kdf`, `mac`, `drbg`) or `None`; the
      policy resolves the final one (`Policy.function_of`).
    - `source_kind`: where it was seen: `code`, `config`, `key`, `certificate`, `ca_root`
      (self-signed CA certificate, rule C2), `library`.
    - `path`: root-relative POSIX path; `line`: 1-based line, 0 when there is no text line.
    - `evidence`: the short matched text (never key bytes).
    - `library`: purl of the library that provides it, when known.
    - `parts`: the parts of a combination (TLS setting, hybrid, certificate).
    - `use_seen`: False when the item only makes or loads a key (a key generation or parsing
      row, a key file, a PEM key), so its use is not visible where it was found; assembly may
      then infer the use from the uses seen nearby (D34).
    - `use_label`: True when the item was read from a bare quoted algorithm name on a line
      that calls nothing (a struct field `Algo` set to RS256, RS256 in SQL text): a label,
      not a call. When a key's use is inferred, a label counts only where no call is in
      reach (D34).
    - `signed_with`: on a certificate-signing line whose signer resolved to a key made or
      loaded in the same file, the line of that key; 0 otherwise. Assembly makes the signing
      line an occurrence of the key's own asset, not an item of its own (round 3d).
    """

    family: str
    parameter: str | None
    primitive: str | None
    function: str | None
    source_kind: str
    path: str
    line: int
    evidence: str = ""
    library: str | None = None
    parts: tuple[CryptoItem, ...] = ()
    details: tuple[tuple[str, str], ...] = ()
    """Extra facts as sorted `(key, value)` pairs. Keys: `ca` (`true` on a CA certificate,
    basicConstraints CA; absent otherwise), `not_valid_before`, `not_valid_after` (ISO 8601,
    certificates), `mode` (cipher mode, e.g. `ecb`), `oid`, `suites` (comma-separated TLS
    suite names), `versions` (space-separated TLS versions)."""
    use_seen: bool = True
    use_label: bool = False
    signed_with: int = 0
    file_evidence: bool = False
    """True for an item whose curve and use are evidence only within its own file (a row's
    `file_evidence`, D34): an item in another file never takes them."""


@dataclass(frozen=True, slots=True)
class Library:
    """One resolved dependency from a lock file or manifest (purl without credentials)."""

    ecosystem: str
    name: str
    version: str | None
    purl: str
    path: str
    scope: str = "unknown"
    """`direct`, `transitive` or `unknown` (CycloneDX size budget step 2, design §5.11)."""
    crypto: bool = False
    """True when the library is in the `crypto_libraries.json` catalog."""
    vendored: str | None = None
    """The directory holding a vendored copy of the library (root-relative), when the library
    was found as a copy below the scanned root rather than in a lock file (D33 b)."""


@dataclass(frozen=True, slots=True)
class NotScanned:
    """A file the inventory could not read completely, and why.

    `reason` is a short code (`first_party_only` for a manifest read without its lock file, which
    gives the CycloneDX composition `incomplete_first_party_only` and is not an incomplete
    source; `long_lines_skipped`, `parse_error`, `encrypted`, `too_large`,
    `deadline`, ...); `detail` an optional count or exception class name (never its message).
    """

    path: str
    reason: str
    detail: str | None = None


@dataclass(frozen=True, slots=True)
class Inventory:
    """What one `analyze()` run found.

    - `owners`: root-relative POSIX path -> owners from CODEOWNERS (`("@team", ...)`); a path
      without owners is absent.
    - `complete`: False when the run stopped early (deadline) or a detector failed.
    - `long_lines_skipped`: lines over the 400-character cap, summed over all files; the
      per-file counts are `NotScanned(path, "long_lines_skipped", str(n))` entries.
    - `key_refs`: key file path -> the places `(source path, line)` of the string literals
      that name it (D34), sorted.
    """

    items: list[CryptoItem]
    libraries: list[Library]
    owners: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    not_scanned: list[NotScanned] = field(default_factory=list)
    complete: bool = True
    long_lines_skipped: int = 0
    key_refs: Mapping[str, tuple[tuple[str, int], ...]] = field(default_factory=dict)
