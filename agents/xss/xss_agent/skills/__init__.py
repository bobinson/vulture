"""XSS vulnerability scanner skills.

The skill functions are imported here. The ``*_tool`` names and ``SKILL_TOOLS``
are built on first access (``shared.lazy_exports``), so importing this
package never loads the Agents SDK.
"""

from shared.lazy_exports import lazy_exports
from xss_agent.skills.dom_xss_check import check_dom_xss
from xss_agent.skills.header_injection_check import check_header_injection
from xss_agent.skills.reflected_xss_check import check_reflected_xss
from xss_agent.skills.stored_xss_check import check_stored_xss
from xss_agent.skills.template_injection_check import check_template_injection

# Tool name -> the skill module that builds it, in SKILL_TOOLS order.
_HOMES: dict[str, str] = {
    "check_reflected_xss_tool": "reflected_xss_check",
    "check_stored_xss_tool": "stored_xss_check",
    "check_dom_xss_tool": "dom_xss_check",
    "check_template_injection_tool": "template_injection_check",
    "check_header_injection_tool": "header_injection_check",
}

SKILL_MAP = {
    "reflected_xss": check_reflected_xss,
    "stored_xss": check_stored_xss,
    "dom_xss": check_dom_xss,
    "template_injection": check_template_injection,
    "header_injection": check_header_injection,
}

__all__ = [
    "SKILL_MAP",
    "SKILL_TOOLS",
    *sorted([*(fn.__name__ for fn in SKILL_MAP.values()), *_HOMES]),
]

__getattr__, __dir__ = lazy_exports(globals(), _HOMES, {"SKILL_TOOLS": tuple(_HOMES)})
