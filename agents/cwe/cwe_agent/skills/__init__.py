"""CWE weakness audit skills.

The skill functions are imported here. The ``*_tool`` names and ``SKILL_TOOLS``
are built on first access (``shared.lazy_exports``), so importing this
package never loads the Agents SDK.
"""

from cwe_agent.skills.access_control_check import check_access_control
from cwe_agent.skills.auth_check import check_authentication
from cwe_agent.skills.buffer_check import check_buffer_handling
from cwe_agent.skills.catalog_detector import check_catalog_generic
from cwe_agent.skills.concurrency_check import check_concurrency
from cwe_agent.skills.configuration_check import check_configuration
from cwe_agent.skills.crypto_check import check_cryptography
from cwe_agent.skills.dangerous_function_check import check_dangerous_function
from cwe_agent.skills.data_handling_check import check_data_handling
from cwe_agent.skills.dependency_check import check_dependency_security
from cwe_agent.skills.divide_by_zero_check import check_divide_by_zero
from cwe_agent.skills.error_handling_check import check_error_handling
from cwe_agent.skills.info_exposure_check import check_information_exposure
from cwe_agent.skills.injection_check import check_injection
from cwe_agent.skills.input_validation_check import check_input_validation
from cwe_agent.skills.insufficient_logging_check import check_insufficient_logging
from cwe_agent.skills.memory_safety_check import check_memory_safety
from cwe_agent.skills.path_equivalence_check import check_path_equivalence
from cwe_agent.skills.plaintext_transmission_check import check_plaintext_transmission
from cwe_agent.skills.resource_check import check_resource_management
from cwe_agent.skills.secret_scan import check_secrets
from cwe_agent.skills.uncaught_exception_check import check_uncaught_exception
from cwe_agent.skills.weak_entropy_check import check_weak_entropy
from cwe_agent.skills.web_security_check import check_web_security
from cwe_agent.skills.workspace_autorun_check import check_workspace_autorun
from shared.lazy_exports import lazy_exports

# Tool name -> the skill module that builds it, in SKILL_TOOLS order.
_HOMES: dict[str, str] = {
    "check_injection_tool": "injection_check",
    "check_buffer_handling_tool": "buffer_check",
    "check_authentication_tool": "auth_check",
    "check_cryptography_tool": "crypto_check",
    "check_input_validation_tool": "input_validation_check",
    "check_resource_management_tool": "resource_check",
    "check_information_exposure_tool": "info_exposure_check",
    "check_access_control_tool": "access_control_check",
    "check_error_handling_tool": "error_handling_check",
    "check_concurrency_tool": "concurrency_check",
    "check_web_security_tool": "web_security_check",
    "check_configuration_tool": "configuration_check",
    "check_dependency_security_tool": "dependency_check",
    "check_data_handling_tool": "data_handling_check",
    "check_memory_safety_tool": "memory_safety_check",
    "check_path_equivalence_tool": "path_equivalence_check",
    "check_divide_by_zero_tool": "divide_by_zero_check",
    "check_dangerous_function_tool": "dangerous_function_check",
    "check_insufficient_logging_tool": "insufficient_logging_check",
    "check_uncaught_exception_tool": "uncaught_exception_check",
    "check_weak_entropy_tool": "weak_entropy_check",
    "check_plaintext_transmission_tool": "plaintext_transmission_check",
    "check_catalog_generic_tool": "catalog_detector",
    "check_secrets_tool": "secret_scan",
    "check_workspace_autorun_tool": "workspace_autorun_check",
}

SKILL_MAP = {
    "injection": check_injection,
    "buffer_handling": check_buffer_handling,
    "authentication": check_authentication,
    "cryptography": check_cryptography,
    "input_validation": check_input_validation,
    "resource_management": check_resource_management,
    "information_exposure": check_information_exposure,
    "access_control": check_access_control,
    "error_handling": check_error_handling,
    "concurrency": check_concurrency,
    "web_security": check_web_security,
    "configuration": check_configuration,
    "dependency_security": check_dependency_security,
    "data_handling": check_data_handling,
    "memory_safety": check_memory_safety,
    "path_equivalence": check_path_equivalence,
    "divide_by_zero": check_divide_by_zero,
    "dangerous_function": check_dangerous_function,
    "insufficient_logging": check_insufficient_logging,
    "uncaught_exception": check_uncaught_exception,
    "weak_entropy": check_weak_entropy,
    "plaintext_transmission": check_plaintext_transmission,
    "catalog_generic": check_catalog_generic,
    "secrets": check_secrets,
    "workspace_autorun": check_workspace_autorun,
}

__all__ = [
    "SKILL_MAP",
    "SKILL_TOOLS",
    *sorted([*(fn.__name__ for fn in SKILL_MAP.values()), *_HOMES]),
]

__getattr__, __dir__ = lazy_exports(globals(), _HOMES, {"SKILL_TOOLS": tuple(_HOMES)})
