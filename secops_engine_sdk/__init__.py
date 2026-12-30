"""Google SecOps Workflow Engine & SDK.

All code lives under this package: ``secops_engine_sdk.engine``, ``.adapters``, ``.agents``,
``.clients`` and ``.runbooks``. Common entry points are re-exported lazily so that
``import secops_engine_sdk`` stays cheap::

    from secops_engine_sdk import SecOpsEngine, GoogleSecOpsAdapter
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

__version__ = "0.3.0"

if TYPE_CHECKING:
    from secops_engine_sdk.adapters.google_secops import GoogleSecOpsAdapter, SecOpsApiError
    from secops_engine_sdk.engine.auth import CredentialProvider
    from secops_engine_sdk.engine.config import SecOpsConfig, SecOpsConfigurationError, load_config
    from secops_engine_sdk.engine.facade import SecOpsEngine
    from secops_engine_sdk.engine.registry import WorkflowCapability, WorkflowRegistry, registry

__all__ = [
    "__version__",
    "SecOpsEngine",
    "GoogleSecOpsAdapter",
    "SecOpsApiError",
    "SecOpsConfig",
    "SecOpsConfigurationError",
    "load_config",
    "CredentialProvider",
    "WorkflowCapability",
    "WorkflowRegistry",
    "registry",
]

# name -> (module, attribute)
_LAZY_EXPORTS = {
    "SecOpsEngine": ("secops_engine_sdk.engine.facade", "SecOpsEngine"),
    "GoogleSecOpsAdapter": ("secops_engine_sdk.adapters.google_secops", "GoogleSecOpsAdapter"),
    "SecOpsApiError": ("secops_engine_sdk.adapters.google_secops", "SecOpsApiError"),
    "SecOpsConfig": ("secops_engine_sdk.engine.config", "SecOpsConfig"),
    "SecOpsConfigurationError": ("secops_engine_sdk.engine.config", "SecOpsConfigurationError"),
    "load_config": ("secops_engine_sdk.engine.config", "load_config"),
    "CredentialProvider": ("secops_engine_sdk.engine.auth", "CredentialProvider"),
    "WorkflowCapability": ("secops_engine_sdk.engine.registry", "WorkflowCapability"),
    "WorkflowRegistry": ("secops_engine_sdk.engine.registry", "WorkflowRegistry"),
    "registry": ("secops_engine_sdk.engine.registry", "registry"),
}


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(importlib.import_module(target[0]), target[1])
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
