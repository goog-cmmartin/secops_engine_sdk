"""SecOps agent runtime: the engine, stores, fleet, dispatcher, scheduler and lifecycle.

``SecOpsRuntime.build()`` constructs every long-lived object once, in dependency
order. Front ends (the web console today, a headless ``secops fleet run`` and CLI
governance commands next) share this one wiring instead of each building their own.
"""

from secops_engine_sdk.agents.runtime.engine import (
    DisconnectedSecOpsAdapter,
    SecOpsEngineUnavailableError,
    build_engine,
)
from secops_engine_sdk.agents.runtime.runtime import SecOpsRuntime

__all__ = [
    "DisconnectedSecOpsAdapter",
    "SecOpsEngineUnavailableError",
    "SecOpsRuntime",
    "build_engine",
]
