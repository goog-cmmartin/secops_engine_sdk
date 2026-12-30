"""Engine base: capability decorator, lazy workflow lookup, and registration.

Area mixins (``engine/facade/<area>.py``) declare public engine methods with
``@capability(...)`` metadata and a ``_WORKFLOWS`` map of lazily built workflow
attributes. ``SecOpsEngine`` composes the mixins on top of ``EngineBase``.
"""

from __future__ import annotations

import copy
import inspect
from typing import Any, Callable, Dict, Iterator, Optional, Tuple, TypeVar

from secops_engine_sdk.engine.registry import WorkflowCapability, WorkflowRegistry

_CAPABILITY_ATTR = "__secops_capability__"

F = TypeVar("F", bound=Callable[..., Any])


def capability(**metadata: Any) -> Callable[[F], F]:
    """Declares the decorated engine method as a registered capability.

    Accepts every ``WorkflowCapability`` field except ``handler``, which is the
    decorated method bound to the engine instance at registration time.
    """
    if "handler" in metadata:
        raise TypeError("@capability sets the handler itself; do not pass handler=")
    if "capability_id" not in metadata:
        raise TypeError("@capability requires capability_id=")

    def decorate(fn: F) -> F:
        if hasattr(fn, _CAPABILITY_ATTR):
            raise TypeError(f"{fn.__qualname__} is already declared as a capability")
        setattr(fn, _CAPABILITY_ATTR, metadata)
        return fn

    return decorate


def iter_capability_methods(cls: type) -> Iterator[Tuple[str, Callable[..., Any], Dict[str, Any]]]:
    """Yields ``(method_name, function, metadata)`` in registration order.

    Order follows the MRO (``SecOpsEngine`` first, then mixins in base-class
    order) and definition order within each class. Overridden names are
    reported once, from the most derived class.
    """
    seen: set = set()
    for klass in cls.__mro__:
        for name, member in vars(klass).items():
            if name in seen:
                continue
            seen.add(name)
            meta = getattr(member, _CAPABILITY_ATTR, None)
            if meta is not None:
                yield name, member, meta


def build_capability(handler: Callable[..., Any], metadata: Dict[str, Any]) -> WorkflowCapability:
    """Builds a fresh ``WorkflowCapability``; metadata is copied so instances never share mutable fields."""
    return WorkflowCapability(handler=handler, **copy.deepcopy(metadata))


def unbound_signature(fn: Callable[..., Any]) -> inspect.Signature:
    """Signature of an engine method as seen on an instance (without ``self``)."""
    sig = inspect.signature(fn)
    params = list(sig.parameters.values())
    return sig.replace(parameters=params[1:])


class EngineBase:
    """Shared engine plumbing; area behaviour lives in the mixins."""

    _WORKFLOWS: Dict[str, Callable[[Any], Any]] = {}
    _WORKFLOW_MAP: Dict[str, Callable[[Any], Any]] = {}

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        merged: Dict[str, Callable[[Any], Any]] = {}
        for klass in reversed(cls.__mro__):
            own = vars(klass).get("_WORKFLOWS")
            if not own:
                continue
            for key, factory in own.items():
                if key in merged and merged[key] is not factory:
                    raise TypeError(f"workflow attribute {key!r} is declared by more than one mixin")
                merged[key] = factory
        cls._WORKFLOW_MAP = merged

    def __init__(
        self,
        adapter: Optional[Any] = None,
        custom_registry: Optional[WorkflowRegistry] = None,
        evidence_store: Optional[Any] = None,
    ):
        if adapter is None:
            from secops_engine_sdk.adapters.google_secops import GoogleSecOpsAdapter
            adapter = GoogleSecOpsAdapter()
        self.adapter = adapter
        self.registry = custom_registry if custom_registry is not None else WorkflowRegistry()
        self.evidence_store = evidence_store
        self._wf_cache: Dict[str, Any] = {}

        # Register default capabilities on this engine instance only
        self._register_default_capabilities()

    def __getattr__(self, name: str) -> Any:
        if name in self._WORKFLOW_MAP:
            if name not in self._wf_cache:
                self._wf_cache[name] = self._WORKFLOW_MAP[name](self)
            return self._wf_cache[name]
        raise AttributeError(f"'{type(self).__name__}' object has no attribute '{name}'")

    def _register_default_capabilities(self) -> None:
        """Registers every ``@capability`` method of this engine class."""
        for name, _fn, metadata in iter_capability_methods(type(self)):
            self.registry.register(build_capability(getattr(self, name), metadata))
