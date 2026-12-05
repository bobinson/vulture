"""Names the detectors share: curves, key-exchange groups and roles (design §5.5).

The alias table lives in the policy file (one dict maps curve names, OIDs, TLS group, SSH and
IKE names to `(family, parameter)`); this module reads it through the loaded policy, once per
process. Every lookup is a whole token, case-insensitive (dict access).
"""

from __future__ import annotations

from cbom_agent.core.model import CryptoItem
from cbom_agent.core.policy import KE, SIG, UNKNOWN, Policy, load_policy, norm

EC = "ec"
# Short spellings that are not alias-table names: `P384`, `CurveP384`, `elliptic.P384`.
_SHORT_CURVES = {"p192": "P-192", "p224": "P-224", "p256": "P-256", "p384": "P-384", "p521": "P-521"}
_PREFIXES = ("tls.", "elliptic.", "curve")
# family -> (function, CycloneDX primitive) of a key or group whose use is not visible: a
# key that can establish keys counts as key establishment (§5.5, harvest now, decrypt later).
ROLES: dict[str, tuple[str, str | None]] = {
    "rsa": (KE, "pke"), "ecdh": (KE, "key-agree"), "x25519": (KE, "key-agree"),
    "x448": (KE, "key-agree"), "dh": (KE, "key-agree"), "ml-kem": (KE, "kem"),
    "kyber": (KE, "kem"), "hybrid": (KE, "kem"), "ecdsa": (SIG, "signature"),
    "eddsa": (SIG, "signature"), "dsa": (SIG, "signature"), "ml-dsa": (SIG, "signature"),
    "dilithium": (SIG, "signature"), UNKNOWN: (KE, None),
}


def policy() -> Policy:
    """The vendored policy (`load_policy` reads it once per process)."""
    return load_policy()


def bare(token: str) -> str:
    """A token without quotes, a trailing `()` and the `tls.` / `elliptic.` / `Curve` prefixes."""
    text = token.strip().strip("'\"").removesuffix("()")
    for prefix in _PREFIXES:
        if text.lower().startswith(prefix):
            text = text[len(prefix):]
    return text


def alias(token: str) -> tuple[str, str | None] | None:
    """`(family, parameter)` of a curve, group or OID token, else None."""
    name = bare(token)
    found = policy().alias(name)
    if found is None and norm(name) in _SHORT_CURVES:
        return EC, _SHORT_CURVES[norm(name)]
    return found


def curve(token: str) -> str:
    """Canonical curve name (`P-384`) when known, else the token as written."""
    found = alias(token)
    return found[1] if found and found[1] else token


def part(family: str, parameter: str | None, source_kind: str, path: str, line: int,
         evidence: str = "", parts: tuple[CryptoItem, ...] = ()) -> CryptoItem:
    """An item whose function and primitive follow from its family (`ROLES`)."""
    function, primitive = ROLES.get(family, ROLES[UNKNOWN])
    return CryptoItem(family, parameter, primitive, function, source_kind, path, line, evidence,
                      parts=parts)


def group_part(token: str, path: str, line: int) -> CryptoItem:
    """A key-establishment part for one configured group (`ec` curves become `ecdh`)."""
    name = bare(token)
    family, parameter = alias(name) or (UNKNOWN, None)
    family = "ecdh" if family == EC else family
    parts = tuple(part(f, p, "config", path, line) for f, p in policy().alias_parts(name))
    return part(family, parameter, "config", path, line, name[:64], parts)
