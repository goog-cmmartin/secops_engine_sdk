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
from typing import Any, Callable, Dict, List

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
    if isinstance(tp, (list, tuple)):  # Callable[[args], ret] argument list
        return "[" + ", ".join(_annotation(a) for a in tp) + "]"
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
        module = tp.__module__
        # Domain classes are re-exported from the package; render the public path
        # so moving a class between domain submodules is not a surface change.
        if module.startswith("secops_engine_sdk.engine.domain."):
            module = "secops_engine_sdk.engine.domain"
        return f"{module}.{tp.__qualname__}"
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


def _value(value: Any) -> Any:
    """Stable repr for constants and defaults (sets sorted; hash order varies per process)."""
    if isinstance(value, (set, frozenset)):
        return f"{type(value).__name__}(" + repr(sorted(value, key=repr)) + ")"
    if isinstance(value, dict):
        return {str(k): _value(v) for k, v in value.items()}
    if isinstance(value, type):
        return _annotation(value)
    return repr(value)


_DOMAIN_HOMES = ("secops_engine_sdk.engine.domain", "secops_engine_sdk.agents.core.governance")


def _stdlib_generated(cls: type, name: str) -> bool:
    """Members the standard library adds, which vary by Python version.

    Dataclasses gain ``__replace__`` in 3.13; enums carry ``_sunder_`` internals
    (``_generate_next_value_``, ``_unhashable_values_map_``) whose presence and
    kind differ between versions. Enum reserves sunder names, so user code
    cannot define them.
    """
    import enum

    if name == "__replace__" and dataclasses.is_dataclass(cls):
        return True
    if issubclass(cls, enum.Enum) and len(name) > 2 and name[0] == "_" and name[-1] == "_" \
            and name[1] != "_" and name[-2] != "_":
        return True
    return False


def _describe_class(cls: type) -> Dict[str, Any]:
    import enum

    desc: Dict[str, Any] = {"bases": [b.__qualname__ for b in cls.__bases__]}
    if issubclass(cls, enum.Enum):
        desc["enum"] = {m.name: repr(m.value) for m in cls}
    if dataclasses.is_dataclass(cls):
        params = cls.__dataclass_params__  # type: ignore[attr-defined]
        desc["dataclass"] = {"frozen": params.frozen, "eq": params.eq, "order": params.order}
        fields = []
        for f in dataclasses.fields(cls):
            entry = {"name": f.name, "type": f.type if isinstance(f.type, str) else _annotation(f.type)}
            if f.default is not dataclasses.MISSING:
                entry["default"] = _value(f.default)
            if f.default_factory is not dataclasses.MISSING:  # type: ignore[misc]
                factory = f.default_factory  # type: ignore[misc]
                entry["default_factory"] = getattr(factory, "__qualname__", repr(factory))
            entry["init"] = f.init
            entry["repr"] = f.repr
            fields.append(entry)
        desc["fields"] = fields
    members: Dict[str, Any] = {}
    field_names = {f.name for f in dataclasses.fields(cls)} if dataclasses.is_dataclass(cls) else set()
    for name, member in vars(cls).items():
        if name in ("__dict__", "__weakref__", "__doc__", "__module__", "__dataclass_fields__",
                    "__dataclass_params__", "__match_args__", "__annotations__", "__hash__",
                    "_member_map_", "_member_names_", "_value2member_map_", "_member_type_",
                    "_new_member_", "_use_args_", "_value_repr_", "_unhashable_values_",
                    "_hashable_values_", "__static_attributes__", "__firstlineno__", "__orig_bases__",
                    "__parameters__", "__abstractmethods__", "_abc_impl", "__qualname__"):
            continue
        if name in field_names:
            continue
        if _stdlib_generated(cls, name):
            continue
        if isinstance(member, enum.Enum):
            continue
        if isinstance(member, (staticmethod, classmethod)):
            members[name] = type(member).__name__ + _signature(member.__func__)
        elif isinstance(member, property):
            members[name] = "property"
        elif inspect.isfunction(member):
            members[name] = _signature(member)
        else:
            members[name] = "attr " + str(_value(member))
    desc["members"] = dict(sorted(members.items()))
    return desc


def domain_surface() -> Dict[str, Any]:
    """Public domain names: classes, functions, constants, aliases (keyed by name, not module)."""
    import importlib

    out: Dict[str, Any] = {}
    for home in _DOMAIN_HOMES:
        try:
            module = importlib.import_module(home)
        except ModuleNotFoundError:
            continue
        for name, obj in vars(module).items():
            if name.startswith("_") or inspect.ismodule(obj):
                continue
            if inspect.isclass(obj) or inspect.isfunction(obj):
                if not obj.__module__.startswith(_DOMAIN_HOMES):
                    continue
                if obj.__name__ != name:
                    out[name] = {"alias_of": obj.__name__}
                elif inspect.isclass(obj):
                    out[name] = _describe_class(obj)
                else:
                    out[name] = {"function": _signature(obj)}
            elif name.isupper():
                out[name] = {"constant": _value(obj)}
    return dict(sorted(out.items()))


def adapter_surface() -> Dict[str, Any]:
    """GoogleSecOpsAdapter methods (public and private, inherited included), class
    constants, and the public names of the ``adapters.google_secops`` module."""
    from secops_engine_sdk.adapters import google_secops as mod

    cls = mod.GoogleSecOpsAdapter
    methods: Dict[str, Any] = {}
    constants: Dict[str, Any] = {}
    for name in dir(cls):
        if name.startswith("__"):
            continue
        member = inspect.getattr_static(cls, name)
        if isinstance(member, (staticmethod, classmethod)):
            methods[name] = type(member).__name__ + _signature(member.__func__)
        elif isinstance(member, property):
            methods[name] = "property"
        elif inspect.isfunction(member):
            methods[name] = _signature(member)
        else:
            constants[name] = _value(member)
    module_names: Dict[str, Any] = {}
    # Honour an explicit __all__ so helper imports are not mistaken for public API.
    public = getattr(mod, "__all__", None)
    for name, obj in vars(mod).items():
        if public is not None and name not in public:
            continue
        if name.startswith("_") or inspect.ismodule(obj) or name == "GoogleSecOpsAdapter":
            continue
        if inspect.isclass(obj) and obj.__module__.startswith("secops_engine_sdk.adapters"):
            module_names[name] = {"class": [b.__qualname__ for b in obj.__mro__[1:]],
                                  "init": _signature(obj.__init__)}
        elif inspect.isfunction(obj) and obj.__module__.startswith("secops_engine_sdk.adapters"):
            module_names[name] = {"function": _signature(obj)}
        elif name.isupper():
            module_names[name] = {"constant": _value(obj)}
    return {
        "methods": dict(sorted(methods.items())),
        "class_constants": dict(sorted(constants.items())),
        "module": dict(sorted(module_names.items())),
    }


class _CliCaptured(Exception):
    pass


def _capture_cli_parser() -> Any:
    """Runs the CLI ``main()`` up to ``parse_args`` and returns the built parser."""
    import argparse
    from unittest import mock

    from secops_engine_sdk.clients.cli import secops as cli

    def capture(self: Any, *args: Any, **kwargs: Any) -> Any:
        raise _CliCaptured(self)

    with mock.patch.object(argparse.ArgumentParser, "parse_args", capture), \
            mock.patch.object(sys, "argv", ["secops"]):
        try:
            cli.main()
        except _CliCaptured as captured:
            return captured.args[0]
    raise AssertionError("CLI main() did not call parse_args")


def _describe_parser(parser: Any) -> Dict[str, Any]:
    """Version-independent description of an argparse parser.

    ``format_help()`` layout changes between Python versions (for example 3.13
    prints ``-q, --query QUERY`` instead of ``-q QUERY, --query QUERY``), so
    record what defines the interface instead of how argparse renders it.
    """
    import argparse

    def name(obj: Any) -> Any:
        if obj is None:
            return None
        return getattr(obj, "__name__", None) or repr(obj)

    actions = []
    for action in parser._actions:
        entry: Dict[str, Any] = {
            "kind": type(action).__name__,
            "option_strings": list(action.option_strings),
            "dest": action.dest,
            "nargs": action.nargs,
            "default": _value(action.default),
            "const": _value(action.const),
            "type": name(action.type),
            "required": action.required,
            "help": action.help,
            "metavar": action.metavar if not isinstance(action.metavar, tuple) else list(action.metavar),
        }
        if isinstance(action, argparse._SubParsersAction):
            primary = {id(ca): ca.dest for ca in action._choices_actions}
            entry["subcommands"] = [
                {"name": ca.dest, "help": ca.help, "metavar": ca.metavar} for ca in action._choices_actions
            ]
            entry["aliases"] = {
                alias: next((n for n, p in action.choices.items() if p is sub and n in primary.values()), None)
                for alias, sub in action.choices.items()
                if alias not in primary.values()
            }
        elif action.choices is not None:
            entry["choices"] = [_value(c) for c in action.choices]
        actions.append(entry)
    return {
        "description": parser.description,
        "epilog": parser.epilog,
        "formatter_class": parser.formatter_class.__name__,
        "actions": actions,
    }


def cli_surface() -> Dict[str, Any]:
    """Structure of every CLI command and subcommand, and each command's handler."""
    import argparse
    from unittest import mock

    from secops_engine_sdk.clients.cli import secops as cli

    parser = _capture_cli_parser()
    parsers: Dict[str, Any] = {}

    def walk(p: Any, path: str) -> None:
        parsers[path] = _describe_parser(p)
        for action in p._actions:
            if isinstance(action, argparse._SubParsersAction):
                for name, sub in action.choices.items():
                    walk(sub, f"{path} {name}")

    walk(parser, "secops")

    top = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    cli_dir = str(Path(cli.__file__).resolve().parent)
    dispatch: Dict[str, str] = {}
    for command in top.choices:
        seen: List[str] = []

        def tracer(frame: Any, event: str, arg: Any, seen: List[str] = seen) -> Any:
            code = frame.f_code
            if event == "call" and code.co_name.startswith("run_") and code.co_name.endswith("_cli") \
                    and str(Path(code.co_filename).resolve()).startswith(cli_dir):
                seen.append(code.co_name)
                raise _CliCaptured(code.co_name)
            return None

        def fake_parse(self: Any, *args: Any, _command: str = command, **kwargs: Any) -> Any:
            return argparse.Namespace(command=_command)

        with mock.patch.object(argparse.ArgumentParser, "parse_args", fake_parse):
            sys.settrace(tracer)
            try:
                cli.main()
            except _CliCaptured:
                pass
            finally:
                sys.settrace(None)
        dispatch[command] = seen[0] if seen else "<none>"
    return {"parsers": parsers, "dispatch": dict(sorted(dispatch.items()))}


def agent_surface() -> Dict[str, Any]:
    """Generated agent classes: capabilities, agent-specific methods, registered tools.

    Each method is recorded with its signature and a hash of its AST (no line
    numbers), so moving a method's source elsewhere keeps the snapshot equal
    while any change to its body does not.
    """
    import ast
    import hashlib
    import importlib
    import pkgutil
    import textwrap

    import secops_engine_sdk.agents.generated as generated_pkg
    from secops_engine_sdk.agents.core.base_adk_agent import BaseSecOpsAdkAgent

    base_names = set(dir(BaseSecOpsAdkAgent))

    def canon(node: Any) -> Any:
        # Version-independent AST form: ast.dump drops empty fields only on 3.13+,
        # and newer Pythons add fields (type_params); skip None/empty everywhere.
        if isinstance(node, ast.AST):
            fields = []
            for field in node._fields:
                if field in ("ctx", "type_comment"):
                    continue
                value = getattr(node, field, None)
                if value is None or value == []:
                    continue
                fields.append((field, canon(value)))
            return (type(node).__name__, fields)
        if isinstance(node, list):
            return [canon(item) for item in node]
        return repr(node)

    def ast_hash(fn: Any) -> str:
        tree = ast.parse(textwrap.dedent(inspect.getsource(fn)))
        return hashlib.sha256(repr(canon(tree.body[0])).encode()).hexdigest()[:16]

    out: Dict[str, Any] = {}
    for info in sorted(pkgutil.iter_modules(generated_pkg.__path__), key=lambda i: i.name):
        module = importlib.import_module(f"{generated_pkg.__name__}.{info.name}")
        for cls_name, cls in sorted(vars(module).items()):
            if not (inspect.isclass(cls) and issubclass(cls, BaseSecOpsAdkAgent)
                    and cls.__module__ == module.__name__):
                continue
            methods: Dict[str, Any] = {}
            for name in sorted(dir(cls)):
                if name in base_names and name != "__init__":
                    continue
                member = inspect.getattr_static(cls, name)
                fn = member.__func__ if isinstance(member, (staticmethod, classmethod)) else member
                if inspect.isfunction(fn):
                    methods[name] = {"signature": _signature(fn), "ast": ast_hash(fn)}
            agent = cls()
            out[f"{info.name}.{cls_name}"] = {
                "capabilities": list(getattr(cls, "CAPABILITIES", [])),
                "methods": methods,
                "tools": sorted(agent._tools),
                "name": agent.name,
            }
    return out


def web_surface() -> Dict[str, Any]:
    """Web console routes: method, path, endpoint name, parameters, models, status codes."""
    from secops_engine_sdk.clients.web import server

    from pydantic import BaseModel

    models: Dict[str, Any] = {}

    def type_text(annotation: Any) -> Any:
        # Request models are compared by schema, not by the module that defines them.
        if isinstance(annotation, type) and issubclass(annotation, BaseModel):
            models[annotation.__name__] = annotation.model_json_schema()
            return f"model:{annotation.__name__}"
        return _annotation(annotation) if annotation is not None else None

    def params(fields: Any) -> List[Dict[str, Any]]:
        out = []
        for f in fields:
            info = getattr(f, "field_info", None)
            annotation = getattr(info, "annotation", None) if info is not None else None
            out.append({
                "name": f.name,
                "alias": getattr(f, "alias", f.name),
                "required": bool(getattr(f, "required", False)),
                "type": type_text(annotation),
                "default": _value(getattr(info, "default", None)) if info is not None else None,
            })
        return out

    def flat(items: Any) -> List[Any]:
        # FastAPI >= 0.16x keeps included routers as lazy _IncludedRouter entries;
        # older versions copy their routes. Flatten both, in matching order.
        out = []
        for item in items:
            sub = getattr(item, "original_router", None)
            if sub is None:
                out.append(item)
                continue
            prefix = getattr(getattr(item, "include_context", None), "prefix", "") or ""
            if prefix:
                raise NotImplementedError(f"router included with prefix {prefix!r}")
            out.extend(flat(sub.routes))
        return out

    all_routes = flat(server.app.routes)
    routes = []
    for route in all_routes:
        entry: Dict[str, Any] = {
            "path": getattr(route, "path", None),
            "kind": type(route).__name__,
            "name": getattr(route, "name", None),
            "methods": sorted(getattr(route, "methods", None) or []),
        }
        dependant = getattr(route, "dependant", None)
        if dependant is not None:
            entry["endpoint"] = getattr(getattr(route, "endpoint", None), "__name__", None)
            entry["path_params"] = params(dependant.path_params)
            entry["query_params"] = params(dependant.query_params)
            entry["header_params"] = params(dependant.header_params)
            entry["body_params"] = params(dependant.body_params)
            entry["response_model"] = _annotation(route.response_model) if route.response_model else None
            entry["status_code"] = route.status_code
            response_class = route.response_class
            # FastAPI wraps the app default in a DefaultPlaceholder (repr has an address).
            response_class = getattr(response_class, "value", response_class)
            entry["response_class"] = getattr(response_class, "__name__", repr(response_class))
        routes.append(entry)
    routes.sort(key=lambda r: (str(r["path"]), ",".join(r["methods"]), str(r["name"])))

    # FastAPI matches in registration order. Record the relative order of every pair
    # of routes that one request could match (same method, same segment count, each
    # segment equal or a {param}); order between non-overlapping routes is irrelevant.
    def overlaps(a: str, b: str) -> bool:
        sa, sb = a.strip("/").split("/"), b.strip("/").split("/")
        if len(sa) != len(sb):
            return False
        return all(x == y or x.startswith("{") or y.startswith("{") for x, y in zip(sa, sb, strict=True))

    ordered = [r for r in all_routes if getattr(r, "methods", None)]
    precedence = []
    for i, first in enumerate(ordered):
        for second in ordered[i + 1:]:
            shared = sorted(set(first.methods) & set(second.methods))
            if shared and first.path != second.path and overlaps(first.path, second.path):
                precedence.append(f"{','.join(shared)} {first.path} before {second.path}")
    precedence.sort()
    handlers = sorted(
        f"{getattr(k, '__name__', repr(k))}->{getattr(v, '__name__', repr(v))}"
        for k, v in server.app.exception_handlers.items()
    )
    middleware = [getattr(m.cls, "__name__", repr(m.cls)) for m in server.app.user_middleware]
    return {"routes": routes, "precedence": precedence, "models": dict(sorted(models.items())),
            "exception_handlers": handlers, "middleware": middleware,
            "title": server.app.title, "version": server.app.version}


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
    "domain_surface": domain_surface,
    "adapter_surface": adapter_surface,
    "cli_surface": cli_surface,
    "agent_surface": agent_surface,
    "web_surface": web_surface,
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
