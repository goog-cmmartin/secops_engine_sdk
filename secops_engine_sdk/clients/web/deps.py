"""FastAPI dependencies for the web console."""

from typing import Annotated

from fastapi import Depends, Request

from secops_engine_sdk.agents.runtime import SecOpsRuntime


def get_runtime(request: Request) -> SecOpsRuntime:
    """The SecOpsRuntime the app was built with (``app.state.runtime``)."""
    return request.app.state.runtime


RuntimeDep = Annotated[SecOpsRuntime, Depends(get_runtime)]
