"""Shared CLI plumbing."""

from secops_engine_sdk.engine import SecOpsEngine


def make_engine() -> SecOpsEngine:
    """Builds the engine for one CLI command (single construction point; tests patch this)."""
    return SecOpsEngine()
