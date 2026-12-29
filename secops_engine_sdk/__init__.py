"""Canonical top-level namespace package for Google SecOps Workflow Engine & SDK.

Provides clean, collision-free imports (`from secops_engine_sdk import SecOpsEngine`)
while preserving top-level compatibility across `engine`, `adapters`, `agents`,
`clients`, and `runbooks`.
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

__version__ = "0.2.0"

if TYPE_CHECKING:
    from adapters.google_secops import GoogleSecOpsAdapter, SecOpsApiError
    from engine.auth import CredentialProvider
    from engine.config import SecOpsConfig, SecOpsConfigurationError, load_config
    from engine.facade import SecOpsEngine
    from engine.registry import WorkflowCapability, WorkflowRegistry, registry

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
    "adapters",
    "agents",
    "clients",
    "engine",
    "runbooks",
]

_SUBMODULES = frozenset({"adapters", "agents", "clients", "engine", "runbooks"})


def __getattr__(name: str) -> Any:
    if name in _SUBMODULES:
        mod = importlib.import_module(name)
        globals()[name] = mod
        return mod
    if name == "SecOpsEngine":
        from engine.facade import SecOpsEngine as val
    elif name in ("GoogleSecOpsAdapter", "SecOpsApiError"):
        from adapters import google_secops as _gs
        val = getattr(_gs, name)
    elif name in ("SecOpsConfig", "SecOpsConfigurationError", "load_config"):
        from engine import config as _cfg
        val = getattr(_cfg, name)
    elif name == "CredentialProvider":
        from engine.auth import CredentialProvider as val
    elif name in ("WorkflowCapability", "WorkflowRegistry", "registry"):
        from engine import registry as _reg
        val = getattr(_reg, name)
    else:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    globals()[name] = val
    return val
