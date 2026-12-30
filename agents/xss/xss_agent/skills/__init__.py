"""XSS vulnerability scanner skills.

The skill functions are imported here. The ``*_tool`` names and ``SKILL_TOOLS``
are built on first access (``shared.lazy_exports``), so importing this
package never loads the Agents SDK.
"""

from shared.lazy_exports import lazy_skill_exports
from xss_agent.skills.dom_xss_check import check_dom_xss
from xss_agent.skills.header_injection_check import check_header_injection
from xss_agent.skills.reflected_xss_check import check_reflected_xss
from xss_agent.skills.stored_xss_check import check_stored_xss
from xss_agent.skills.template_injection_check import check_template_injection

SKILL_MAP = {
    "reflected_xss": check_reflected_xss,
    "stored_xss": check_stored_xss,
    "dom_xss": check_dom_xss,
    "template_injection": check_template_injection,
    "header_injection": check_header_injection,
}

# Each skill's ``<fn>_tool`` comes from its own module; SKILL_TOOLS keeps SKILL_MAP's order.
__all__, __getattr__, __dir__ = lazy_skill_exports(globals(), SKILL_MAP)
