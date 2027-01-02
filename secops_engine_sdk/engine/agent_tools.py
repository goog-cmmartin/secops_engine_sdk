"""Registry-driven LLM / ADK toolset builder for SecOpsEngine.

Generates typed, signature-preserving tool functions directly from
``SecOpsEngine.registry`` so autonomous agents and SOAR ADK integrations never
hand-wrap ad-hoc closures that bypass ``WorkflowRegistry`` policies:

- Read-only by default (``include_mutations=False`` excludes ``kind == 'primitive'``
  and any composed workflow with ``side_effects`` or transitive mutation edges).
- ``allowed_mutations`` admits named mutating capabilities into an otherwise read-only
  toolset; ``build_persona_toolset`` takes that list from a knowledge persona's
  ``agent_writes`` so a role's write scope is declared once, in its persona document.
- Enforces Invariant #9 (``require_filter_for_unbounded_query``) via
  ``registry.validate_agent_call`` before calling the handler.
- Preserves ``inspect.Signature`` and docstrings for Gemini / ADK function schema
  introspection and propagates API errors visibly without fabricating data.
"""

from __future__ import annotations

from dataclasses import asdict, is_dataclass
from enum import Enum
import inspect
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional, Sequence, Set

from secops_engine_sdk.engine.registry import WorkflowCapability, WorkflowRegistry
from secops_engine_sdk.engine.sanitizer import redact_for_agent
from secops_engine_sdk.engine.taxonomy import is_tenant_read_only_capability

if TYPE_CHECKING:
    from secops_engine_sdk.engine.facade import SecOpsEngine


def serialize_tool_output(obj: Any, *, max_list_items: int = 200) -> Any:
    """Converts engine domain dataclasses, enums, and nested collections into JSON-safe structures."""
    if obj is None or isinstance(obj, (str, int, float, bool)):
        return obj
    if isinstance(obj, Enum):
        return obj.value
    if hasattr(obj, "to_dict") and callable(obj.to_dict):
        return serialize_tool_output(obj.to_dict(), max_list_items=max_list_items)
    if is_dataclass(obj) and not isinstance(obj, type):
        return serialize_tool_output(asdict(obj), max_list_items=max_list_items)
    if isinstance(obj, dict):
        return {str(k): serialize_tool_output(v, max_list_items=max_list_items) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        seq = list(obj)
        if len(seq) > max_list_items:
            return {
                "items": [serialize_tool_output(x, max_list_items=max_list_items) for x in seq[:max_list_items]],
                "truncated": True,
                "total_items": len(seq),
            }
        return [serialize_tool_output(x, max_list_items=max_list_items) for x in seq]
    return str(obj)


FAILED_SEARCH_NOTE = (
    "The query failed and returned no data. Zero events here does NOT mean there is no "
    "matching telemetry. Fix the query and retry (UDM string literals use double quotes)."
)


def failed_search_result(obj: Any) -> Optional[Dict[str, Any]]:
    """Explicit failure payload for a FAILED UDM search or stats search session, else None.

    A failed session otherwise serializes as a normal result with an empty
    ``events`` list, which an LLM can misread as "no matching telemetry".
    """
    from secops_engine_sdk.engine.domain import LifecycleState, SearchSession, StatsSearchSession

    if not isinstance(obj, (SearchSession, StatsSearchSession)) or obj.lifecycle != LifecycleState.FAILED:
        return None
    request = getattr(obj, "request", None)
    return {
        "status": "FAILED",
        "lifecycle": obj.lifecycle.value,
        "error": obj.error or "The search failed without an error message.",
        "query": getattr(request, "query", None),
        "session_id": obj.session_id,
        "note": FAILED_SEARCH_NOTE,
    }


def is_read_only_capability(
    cap: WorkflowCapability,
    registry: WorkflowRegistry,
    _visited: Optional[Set[str]] = None,
) -> bool:
    """Returns True iff ``cap`` performs no live tenant mutations directly or transitively."""
    return is_tenant_read_only_capability(cap, registry, _visited)


def build_capability_tool(
    engine: "SecOpsEngine",
    cap: WorkflowCapability,
    *,
    enforce_agent_policy: bool = True,
    serialize_result: bool = True,
    pinned: Optional[Dict[str, Any]] = None,
) -> Callable[..., Any]:
    """Wraps a single registered ``WorkflowCapability`` as a signature-preserving callable.

    ``pinned`` fixes parameters to given values: they are removed from the tool's signature
    and always passed as pinned (a persona can be allowed a write workflow but not its
    optional escalation writes). Unknown pinned parameter names raise ``ValueError``.
    """
    tool_name = cap.mcp_tool_name or cap.capability_id.replace(".", "_")
    handler = cap.handler
    orig_sig = inspect.signature(handler)
    pins = dict(pinned or {})
    unknown = sorted(set(pins) - set(orig_sig.parameters))
    if unknown:
        raise ValueError(f"Pinned parameters {unknown} are not parameters of '{cap.capability_id}'.")
    clean_params = [
        p
        for p in orig_sig.parameters.values()
        if "Callable" not in str(p.annotation)
        and "callback" not in p.name.lower()
        and p.name != "on_batch"
        and p.name not in pins
    ]
    sig = orig_sig.replace(parameters=clean_params, return_annotation=Dict[str, Any])

    def _tool_wrapper(*args: Any, **kwargs: Any) -> Any:
        blocked = sorted(set(kwargs) & set(pins))
        if blocked:
            raise PermissionError(f"Parameters {blocked} of '{cap.capability_id}' are pinned for this toolset.")
        # Bind against the tool signature (pinned and callback parameters removed) first, so
        # positional arguments land on the same parameters for the policy check and the call.
        bound = sig.bind(*args, **kwargs)
        if enforce_agent_policy:
            engine.registry.validate_agent_call(cap, **{**bound.arguments, **pins})
        bound.apply_defaults()
        result = handler(**{**bound.arguments, **pins})
        if serialize_result:
            failure = failed_search_result(result)
            if failure is not None:
                return failure
            return redact_for_agent(serialize_tool_output(result))
        return result

    _tool_wrapper.__name__ = tool_name
    _tool_wrapper.__qualname__ = tool_name
    _tool_wrapper.__doc__ = cap.description or getattr(handler, "__doc__", "") or f"Executes {cap.capability_id}."
    _tool_wrapper.__signature__ = sig  # type: ignore[attr-defined]
    _tool_wrapper._capability_id = cap.capability_id  # type: ignore[attr-defined]
    _tool_wrapper._capability_kind = cap.kind  # type: ignore[attr-defined]
    _tool_wrapper._pinned_params = pins  # type: ignore[attr-defined]
    return _tool_wrapper


def build_registry_toolset(
    engine: "SecOpsEngine",
    *,
    capability_ids: Optional[Sequence[str]] = None,
    tool_filter: Optional[Sequence[str]] = None,
    include_mutations: bool = False,
    allowed_mutations: Optional[Sequence[str]] = None,
    enforce_agent_policy: bool = True,
    serialize_result: bool = True,
    pinned_params: Optional[Dict[str, Dict[str, Any]]] = None,
) -> List[Callable[..., Any]]:
    """Builds a filtered list of signature-preserving tool callables from ``engine.registry``.

    Args:
        engine: Configured ``SecOpsEngine`` instance.
        capability_ids: Optional allowlist of capability IDs or MCP tool names. When omitted,
            selects all registered capabilities permitted by ``include_mutations``.
        tool_filter: Optional additional allowlist of tool names or capability IDs (enforced strictly).
        include_mutations: If False (default), excludes all ``primitive`` capabilities and any
            composed ``workflow`` with ``side_effects`` or mutating ``uses`` dependencies.
        allowed_mutations: Capability IDs (or MCP tool names) of mutating capabilities to
            include even when ``include_mutations`` is False. Unknown IDs raise ``KeyError``.
        enforce_agent_policy: If True (default), enforces Invariant #9 filter requirements.
        serialize_result: If True (default), converts domain dataclasses into JSON-safe dicts.
        pinned_params: Capability ID -> {parameter: value} fixed for this toolset (see
            ``build_capability_tool``). Unknown capability IDs raise ``KeyError``.
    """
    reg = engine.registry
    pins_by_cap: Dict[str, Dict[str, Any]] = {}
    for raw_id, params in (pinned_params or {}).items():
        pcap = reg.get(raw_id)
        if pcap is None:
            raise KeyError(f"Capability '{raw_id}' in pinned_params is not registered on SecOpsEngine.")
        pins_by_cap[pcap.capability_id] = dict(params or {})
    allowed_mut: Set[str] = set()
    for raw_id in allowed_mutations or ():
        cap = reg.get(raw_id)
        if cap is None:
            raise KeyError(f"Capability '{raw_id}' in allowed_mutations is not registered on SecOpsEngine.")
        allowed_mut.add(cap.capability_id)
    if capability_ids is not None:
        candidates: List[WorkflowCapability] = []
        seen_ids: Set[str] = set()
        for raw_id in capability_ids:
            cap = reg.get(raw_id)
            if cap is None:
                raise KeyError(f"Capability '{raw_id}' is not registered on SecOpsEngine.")
            if cap.capability_id not in seen_ids:
                seen_ids.add(cap.capability_id)
                candidates.append(cap)
    else:
        candidates = reg.list_capabilities()

    allowed_filter: Optional[Set[str]] = None
    if tool_filter is not None:
        allowed_filter = {str(x).strip() for x in tool_filter if str(x).strip()}

    tools: List[Callable[..., Any]] = []
    for cap in candidates:
        tool_name = cap.mcp_tool_name or cap.capability_id.replace(".", "_")
        if allowed_filter is not None and cap.capability_id not in allowed_filter and tool_name not in allowed_filter:
            continue
        if not include_mutations and cap.capability_id not in allowed_mut and not is_read_only_capability(cap, reg):
            if capability_ids is not None:
                raise PermissionError(
                    f"Capability '{cap.capability_id}' (kind={cap.kind!r}) is a mutating capability "
                    f"and cannot be bound when include_mutations=False."
                )
            continue
        tools.append(
            build_capability_tool(
                engine,
                cap,
                enforce_agent_policy=enforce_agent_policy,
                serialize_result=serialize_result,
                pinned=pins_by_cap.get(cap.capability_id),
            )
        )
    return tools


def _persona_frontmatter(persona_id: str, knowledge_root: Optional[Path] = None) -> Dict[str, Any]:
    from secops_engine_sdk.engine.knowledge_graph import DEFAULT_KNOWLEDGE_ROOT
    from secops_engine_sdk.engine.okf import OKFDocument

    want = persona_id if persona_id.startswith("persona.") else f"persona.{persona_id}"
    root = Path(knowledge_root or DEFAULT_KNOWLEDGE_ROOT) / "personas"
    for path in sorted(root.glob("*.md")):
        if path.name == "index.md":
            continue
        fm = OKFDocument.load(path).frontmatter
        if fm.get("id") == want:
            return dict(fm)
    raise KeyError(f"No knowledge persona with id '{want}' under {root}.")


def load_persona_pinned_params(persona_id: str, knowledge_root: Optional[Path] = None) -> Dict[str, Dict[str, Any]]:
    """Returns the persona's ``agent_pinned_params``: capability ID -> {parameter: value}."""
    pins = _persona_frontmatter(persona_id, knowledge_root).get("agent_pinned_params") or {}
    if not isinstance(pins, dict) or not all(isinstance(v, dict) for v in pins.values()):
        raise ValueError(f"{persona_id}: 'agent_pinned_params' must map capability IDs to parameter dicts.")
    return {str(k): dict(v) for k, v in pins.items()}


def load_persona_agent_writes(persona_id: str, knowledge_root: Optional[Path] = None) -> List[str]:
    """Returns the ``agent_writes`` capability IDs declared by a knowledge persona.

    ``persona_id`` is ``persona.<name>`` or ``<name>``. Raises ``KeyError`` if no persona
    document has that ID.
    """
    from secops_engine_sdk.engine.knowledge_graph import DEFAULT_KNOWLEDGE_ROOT
    from secops_engine_sdk.engine.okf import OKFDocument

    want = persona_id if persona_id.startswith("persona.") else f"persona.{persona_id}"
    root = Path(knowledge_root or DEFAULT_KNOWLEDGE_ROOT) / "personas"
    for path in sorted(root.glob("*.md")):
        if path.name == "index.md":
            continue
        fm = OKFDocument.load(path).frontmatter
        if fm.get("id") == want:
            writes = fm.get("agent_writes") or []
            if not isinstance(writes, list):
                raise ValueError(f"{path.name}: 'agent_writes' must be a list of capability IDs.")
            return [str(w) for w in writes]
    raise KeyError(f"No knowledge persona with id '{want}' under {root}.")


def build_persona_toolset(
    engine: "SecOpsEngine",
    persona_id: str,
    *,
    knowledge_root: Optional[Path] = None,
    enforce_agent_policy: bool = True,
    serialize_result: bool = True,
) -> List[Callable[..., Any]]:
    """Builds the toolset for a knowledge persona: every read-only capability plus the
    mutating capabilities listed in the persona's ``agent_writes``, with any
    ``agent_pinned_params`` fixed (and hidden from the tool signatures).

    Write guardrails inside each capability (confirmation gates, tenant validation,
    read-back) still apply. Response actions stay out unless a persona lists them.
    """
    return build_registry_toolset(
        engine,
        allowed_mutations=load_persona_agent_writes(persona_id, knowledge_root),
        enforce_agent_policy=enforce_agent_policy,
        serialize_result=serialize_result,
        pinned_params=load_persona_pinned_params(persona_id, knowledge_root),
    )
