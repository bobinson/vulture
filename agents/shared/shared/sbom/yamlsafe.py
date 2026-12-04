"""One safe YAML reader for lock files (design §5.3, F8).

An anchor or alias is refused before anything is built (lock files need none, and an alias
is how a billion-laughs document grows). Construction uses the safe loader only, with the C
parser when libyaml is present.
"""

from __future__ import annotations

from typing import Any

import yaml

from shared.sbom.component import ManifestRefused

LOADER: type = getattr(yaml, "CSafeLoader", yaml.SafeLoader) if yaml.__with_libyaml__ else yaml.SafeLoader
# An anchor is written `&name` and an alias `*name`: a text with neither character holds
# neither, so the event pass is skipped for it (same verdict, half the work).
_MARKERS = ("&", "*")


def _has_anchor(event: yaml.Event) -> bool:
    return isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None) is not None


def _refuse_anchors(text: str) -> None:
    for event in yaml.parse(text, Loader=LOADER):
        if _has_anchor(event):
            raise ManifestRefused("yaml_anchor")


def load(text: str) -> Any:
    """The document, built by the safe loader; refuses any anchor or alias."""
    if any(marker in text for marker in _MARKERS):
        _refuse_anchors(text)
    return yaml.load(text, Loader=LOADER)
