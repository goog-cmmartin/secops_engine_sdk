"""Public-surface snapshots used to prove structural refactors are pure moves.

Each snapshot is a JSON-serialisable description of a public surface. The
matching test compares it with the committed file under ``tests/snapshots/``.

Regenerate only when a surface change is intended, and call it out in review:

    python -m tests.surface_snapshot --write
"""

from __future__ import annotations

import argparse
import dataclasses
import inspect
import json
import sys
import typing
from pathlib import Path
from typing import Any, Callable, Dict

SNAPSHOT_DIR = Path(__file__).resolve().parent / "snapshots"


def _annotation(tp: Any) -> str:
    """Canonical annotation text.

    ``typing`` caches equal ``Union`` objects, so ``repr`` reflects whichever
    member order was created first in the process (import order). Union members
    are sorted here so the snapshot depends only on the declared types.
    """
    if tp is inspect.Parameter.empty:
        return ""
    if isinstance(tp, str):
        return tp
    origin = typing.get_origin(tp)
    args = typing.get_args(tp)
    if origin is typing.Union:
        return "Union[" + ", ".join(sorted(_annotation(a) for a in args)) + "]"
    if origin is not None and args:
        name = getattr(tp, "_name", None) or getattr(origin, "__qualname__", repr(origin))
        return f"{name}[" + ", ".join(_annotation(a) for a in args) + "]"
    if tp is type(None):
        return "None"
    if isinstance(tp, type):
        return f"{tp.__module__}.{tp.__qualname__}"
    return repr(tp)


def _signature(fn: Callable[..., Any]) -> str:
    sig = inspect.signature(fn)
    parts = []
    for p in sig.parameters.values():
        text = {p.VAR_POSITIONAL: "*", p.VAR_KEYWORD: "**"}.get(p.kind, "") + p.name
        if p.kind is p.KEYWORD_ONLY:
            text = "kw:" + text
        if p.annotation is not p.empty:
            text += ": " + _annotation(p.annotation)
        if p.default is not p.empty:
            text += " = " + repr(p.default)
        parts.append(text)
    ret = "" if sig.return_annotation is sig.empty else " -> " + _annotation(sig.return_annotation)
    return "(" + ", ".join(parts) + ")" + ret


def _capability_entry(cap: Any) -> Dict[str, Any]:
    entry: Dict[str, Any] = {}
    for f in dataclasses.fields(cap):
        if f.name == "handler":
            continue
        value = getattr(cap, f.name)
        if isinstance(value, tuple):
            value = list(value)
        entry[f.name] = value
    entry["handler_signature"] = _signature(cap.handler)
    return entry


def facade_surface() -> Dict[str, Any]:
    """Capabilities (instance and catalog), public engine methods, workflow keys."""
    from secops_engine_sdk.engine.facade import SecOpsEngine
    from secops_engine_sdk.engine.registry import WorkflowRegistry, registry

    reg = WorkflowRegistry()
    engine = SecOpsEngine(adapter=object(), custom_registry=reg)
    instance_caps = {
        c.capability_id: dict(_capability_entry(c), handler_name=c.handler.__name__)
        for c in reg.list_capabilities()
    }
    catalog_caps = {c.capability_id: _capability_entry(c) for c in registry.list_capabilities()}
    methods = {
        name: _signature(getattr(engine, name))
        for name in dir(SecOpsEngine)
        if not name.startswith("_") and callable(getattr(SecOpsEngine, name))
    }
    return {
        "instance_capabilities": dict(sorted(instance_caps.items())),
        "catalog_capabilities": dict(sorted(catalog_caps.items())),
        "public_methods": dict(sorted(methods.items())),
        "workflow_attributes": sorted(SecOpsEngine._WORKFLOW_MAP),
    }


SNAPSHOTS: Dict[str, Callable[[], Dict[str, Any]]] = {
    "facade_surface": facade_surface,
}


def render(name: str) -> str:
    return json.dumps(SNAPSHOTS[name](), indent=1, sort_keys=True, default=repr) + "\n"


def main(argv: Any = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="rewrite committed snapshots")
    args = parser.parse_args(argv)
    SNAPSHOT_DIR.mkdir(exist_ok=True)
    stale = []
    for name in SNAPSHOTS:
        path = SNAPSHOT_DIR / f"{name}.json"
        text = render(name)
        if args.write:
            path.write_text(text, encoding="utf-8")
            print(f"wrote {path}")
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            stale.append(name)
    if stale:
        print("stale snapshots: " + ", ".join(stale), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
