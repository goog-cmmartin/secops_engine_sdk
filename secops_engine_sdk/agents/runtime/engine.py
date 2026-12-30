"""Engine construction for the agent runtime: live when configured, explicit errors otherwise."""

import logging
from typing import Any, Tuple

from secops_engine_sdk.adapters.google_secops import GoogleSecOpsAdapter
from secops_engine_sdk.engine.facade import SecOpsEngine
from secops_engine_sdk.engine.registry import WorkflowRegistry

logger = logging.getLogger(__name__)


class SecOpsEngineUnavailableError(RuntimeError):
    """Raised when an operation requires live SecOps connectivity that is not configured."""


class DisconnectedSecOpsAdapter:
    """Adapter attached when live Google SecOps credentials or tenant parameters are absent.

    Every adapter call raises ``SecOpsEngineUnavailableError`` naming the missing
    configuration; nothing returns placeholder data.
    """

    def __init__(self, reason: str):
        self.reason = reason

    def __getattr__(self, name: str) -> Any:
        def _unavailable(*args: Any, **kwargs: Any) -> Any:
            raise SecOpsEngineUnavailableError(
                f"Google SecOps live engine is unavailable ({self.reason}). Cannot call adapter.{name}()."
            )
        return _unavailable


def build_engine() -> Tuple[SecOpsEngine, bool]:
    """Instantiates a live SecOpsEngine via GoogleSecOpsAdapter, or a disconnected engine.

    Returns ``(engine, connected)``. A disconnected engine still lists its
    capabilities (in its own registry, not the shared catalog), but its adapter
    raises ``SecOpsEngineUnavailableError`` on every call.
    """
    try:
        live_adapter = GoogleSecOpsAdapter()
        return SecOpsEngine(adapter=live_adapter), True
    except Exception as e:  # noqa: BLE001 - any configuration failure means "disconnected"
        logger.info("Live GoogleSecOpsAdapter not configured (%s); attaching disconnected adapter.", e)
        return (
            SecOpsEngine(adapter=DisconnectedSecOpsAdapter(str(e)), custom_registry=WorkflowRegistry()),
            False,
        )
