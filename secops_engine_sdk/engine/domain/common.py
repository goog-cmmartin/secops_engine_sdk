"""Shared enums, filters, mixins, and provenance types."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum

from typing import Any, Dict, List, Optional, Union
from secops_engine_sdk.engine.schema import canonicalize_udm_field


class LifecycleState(str, Enum):
    VALIDATING = "validating"
    STARTING = "starting"
    RUNNING = "running"
    CANCELLING = "cancelling"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    FAILED = "failed"


class CompletenessState(str, Enum):
    EMPTY = "empty"
    PARTIAL = "partial"
    COMPLETE = "complete"


class FilterOperator(str, Enum):
    EQUALS = "="
    NOT_EQUALS = "!="
    NOCASE_EQUALS = "= ... nocase"
    REGEX_MATCH = "=~"
    CONTAINS = "contains"


class EntityType(str, Enum):
    IP = "IP"
    HOSTNAME = "HOSTNAME"
    USER = "USER"
    SHA256 = "SHA256"
    MD5 = "MD5"
    SHA1 = "SHA1"
    DOMAIN = "DOMAIN"
    EMAIL = "EMAIL"
    MAC = "MAC"
    URL = "URL"
    WINDOWS_SID = "WINDOWS_SID"
    RESOURCE = "RESOURCE"
    FILE = "FILE"


_ENTITY_TYPE_ALIASES: Dict[str, EntityType] = {
    "ip": EntityType.IP,
    "ipv4": EntityType.IP,
    "ipv6": EntityType.IP,
    "ip_address": EntityType.IP,
    "ipaddress": EntityType.IP,
    "host": EntityType.HOSTNAME,
    "hostname": EntityType.HOSTNAME,
    "user": EntityType.USER,
    "username": EntityType.USER,
    "user_name": EntityType.USER,
    "userid": EntityType.USER,
    "user_id": EntityType.USER,
    "sha256": EntityType.SHA256,
    "hash": EntityType.SHA256,
    "md5": EntityType.MD5,
    "sha1": EntityType.SHA1,
    "domain": EntityType.DOMAIN,
    "domain_name": EntityType.DOMAIN,
    "email": EntityType.EMAIL,
    "email_address": EntityType.EMAIL,
    "mac": EntityType.MAC,
    "mac_address": EntityType.MAC,
    "url": EntityType.URL,
    "windows_sid": EntityType.WINDOWS_SID,
    "sid": EntityType.WINDOWS_SID,
    "resource": EntityType.RESOURCE,
    "file": EntityType.FILE,
    "filename": EntityType.FILE,
    # SOAR-specific entity type variants
    "destinationurl": EntityType.URL,
    "destination_url": EntityType.URL,
    "sourceurl": EntityType.URL,
    "source_url": EntityType.URL,
    "targeturl": EntityType.URL,
    "target_url": EntityType.URL,
    "requesturl": EntityType.URL,
    "request_url": EntityType.URL,
    "useruniqname": EntityType.USER,
    "user_uniq_name": EntityType.USER,
    "sourceusername": EntityType.USER,
    "source_user_name": EntityType.USER,
    "destinationusername": EntityType.USER,
    "destination_user_name": EntityType.USER,
    "targetusername": EntityType.USER,
    "target_user_name": EntityType.USER,
    "account": EntityType.USER,
    "account_name": EntityType.USER,
    "destinationhostname": EntityType.HOSTNAME,
    "destination_host_name": EntityType.HOSTNAME,
    "sourcehostname": EntityType.HOSTNAME,
    "source_host_name": EntityType.HOSTNAME,
    "targethostname": EntityType.HOSTNAME,
    "target_host_name": EntityType.HOSTNAME,
    "devicename": EntityType.HOSTNAME,
    "device_name": EntityType.HOSTNAME,
    "computername": EntityType.HOSTNAME,
    "computer_name": EntityType.HOSTNAME,
    "destinationaddress": EntityType.IP,
    "destination_address": EntityType.IP,
    "sourceaddress": EntityType.IP,
    "source_address": EntityType.IP,
    "destinationip": EntityType.IP,
    "destination_ip": EntityType.IP,
    "sourceip": EntityType.IP,
    "source_ip": EntityType.IP,
    "src_ip": EntityType.IP,
    "dst_ip": EntityType.IP,
    "filehash": EntityType.SHA256,
    "file_hash": EntityType.SHA256,
}


def coerce_entity_type(val: Union[EntityType, str]) -> EntityType:
    """Coerces a string or EntityType into a canonical EntityType enum member.
    
    Supports case-insensitive lookups, aliases (e.g. 'ip_address', 'host', 'hash'),
    and hyphen/space/underscore variations.
    """
    if isinstance(val, EntityType):
        return val
    if not isinstance(val, str):
        raise TypeError(f"Expected EntityType or str, got {type(val).__name__}")
    key = val.strip().lower().replace("-", "_").replace(" ", "_")
    if key in _ENTITY_TYPE_ALIASES:
        return _ENTITY_TYPE_ALIASES[key]
    upper = val.strip().upper().replace("-", "_").replace(" ", "_")
    try:
        return EntityType[upper]
    except KeyError:
        try:
            return EntityType(upper)
        except ValueError:
            valid = ", ".join(e.value for e in EntityType)
            raise ValueError(f"Unknown entity type '{val}'. Valid types: {valid}")


class UniversalBatchMixin:
    """Universal batch mixin providing uniform .items property, length, and iteration protocol."""

    _items_field: Optional[str] = None

    @property
    def items(self) -> List[Any]:
        """Uniform alias for the primary resource collection."""
        explicit_field = getattr(type(self), "_items_field", None) or getattr(self, "_items_field", None)
        if explicit_field:
            val = getattr(self, explicit_field, None)
            if isinstance(val, list):
                return val
        for attr in (
            "results", "dashboards", "feeds", "parsers", "pipelines", "source_types",
            "log_types", "extensions", "features", "scopes", "labels", "combinations",
            "controls", "users", "roles", "settings", "tags", "stages", "reasons",
            "views", "rules", "environments", "groups", "agents", "networks", "domains",
            "custom_lists", "templates", "blocklists", "definitions", "connectors",
            "webhooks", "events", "findings", "matches", "tables", "rows", "errors",
            "revisions", "dimensions", "cases", "refinements", "stats", "fields",
            "parameters",
        ):
            val = getattr(self, attr, None)
            if isinstance(val, list):
                return val
        for k, val in getattr(self, "__dict__", {}).items():
            if k == "group_by_fields":
                continue
            if isinstance(val, list):
                return val
        return []

    def __iter__(self):
        return iter(self.items)

    def __len__(self) -> int:
        return len(self.items)

    def __getitem__(self, index: int):
        return self.items[index]

    def __bool__(self) -> bool:
        # A valid batch/report instance is always truthy even when 0 items/findings matched (M7).
        return True


class UniversalDictMixin(dict):
    """Universal dataclass mixin providing backward-compatible dict inheritance and field access."""

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        from dataclasses import fields as dc_fields
        orig_post_init = getattr(cls, "__post_init__", None)

        def __post_init__(self, *args, **post_kwargs):
            if orig_post_init:
                orig_post_init(self, *args, **post_kwargs)
            field_names = frozenset(f.name for f in dc_fields(self))
            object.__setattr__(self, "_dc_field_names", field_names)
            dict.__init__(self, {fname: getattr(self, fname) for fname in field_names})

        cls.__post_init__ = __post_init__

    def _is_field_key(self, key: Any) -> bool:
        if not isinstance(key, str):
            return False
        field_names = getattr(self, "_dc_field_names", None)
        if field_names is not None:
            return key in field_names
        from dataclasses import fields as dc_fields, is_dataclass
        if is_dataclass(self):
            return any(f.name == key for f in dc_fields(self))
        return False

    def __setattr__(self, name: str, value: Any) -> None:
        super().__setattr__(name, value)
        if not name.startswith("_"):
            super().__setitem__(name, value)

    def __getitem__(self, key: str) -> Any:
        if self._is_field_key(key):
            return getattr(self, key)
        return super().__getitem__(key)

    def get(self, key: str, default: Any = None) -> Any:
        if self._is_field_key(key):
            return getattr(self, key)
        return super().get(key, default)

    def __contains__(self, key: Any) -> bool:
        return self._is_field_key(key) or super().__contains__(key)

    def to_dict(self) -> Dict[str, Any]:
        from dataclasses import asdict
        try:
            return asdict(self)
        except Exception:
            return dict(self)


@dataclass
class FieldFilter:
    field_path: str = ""
    operator: FilterOperator = FilterOperator.EQUALS
    value: Any = None
    field: Optional[str] = None

    def __post_init__(self):
        if not self.field_path and self.field:
            self.field_path = self.field
        elif self.field_path and not self.field:
            self.field = self.field_path

    def to_udm_clause(self) -> str:
        """Renders filter into valid Google SecOps UDM query syntax."""
        canonical_path = canonicalize_udm_field(self.field_path)
        literal_str = str(self.value).replace("\\", "\\\\").replace('"', '\\"')
        if self.operator == FilterOperator.EQUALS:
            return f'{canonical_path} = "{literal_str}"'
        elif self.operator == FilterOperator.NOT_EQUALS:
            return f'{canonical_path} != "{literal_str}"'
        elif self.operator == FilterOperator.NOCASE_EQUALS:
            return f'{canonical_path} = "{literal_str}" nocase'
        elif self.operator == FilterOperator.REGEX_MATCH:
            regex_str = str(self.value).replace('"', '\\"')
            return f'{canonical_path} =~ "{regex_str}"'
        elif self.operator == FilterOperator.CONTAINS:
            escaped_val = re.escape(str(self.value)).replace('"', '\\"')
            return f'{canonical_path} =~ ".*{escaped_val}.*"'
        else:
            return f'{canonical_path} = "{literal_str}"'


_OPERATOR_ALIASES: Dict[str, FilterOperator] = {
    "=": FilterOperator.EQUALS,
    "==": FilterOperator.EQUALS,
    "eq": FilterOperator.EQUALS,
    "equals": FilterOperator.EQUALS,
    "!=": FilterOperator.NOT_EQUALS,
    "ne": FilterOperator.NOT_EQUALS,
    "not_equals": FilterOperator.NOT_EQUALS,
    "=~": FilterOperator.REGEX_MATCH,
    "regex": FilterOperator.REGEX_MATCH,
    "regex_match": FilterOperator.REGEX_MATCH,
    "contains": FilterOperator.CONTAINS,
    "nocase": FilterOperator.NOCASE_EQUALS,
    "nocase_equals": FilterOperator.NOCASE_EQUALS,
    "= ... nocase": FilterOperator.NOCASE_EQUALS,
}


def coerce_filter_operator(op: Union[FilterOperator, str]) -> FilterOperator:
    """Coerces an operator string or FilterOperator into a canonical FilterOperator.

    Raises:
        ValueError: When ``op`` is not a recognized FilterOperator or alias.
    """
    if isinstance(op, FilterOperator):
        return op
    if not isinstance(op, str) or not op.strip():
        raise ValueError(f"Filter operator must be a non-empty string or FilterOperator, got {op!r}.")
    key = op.strip().lower()
    if key in _OPERATOR_ALIASES:
        return _OPERATOR_ALIASES[key]
    upper = op.strip().upper()
    try:
        return FilterOperator[upper]
    except KeyError:
        try:
            return FilterOperator(op.strip())
        except ValueError as exc:
            valid_ops = sorted({m.value for m in FilterOperator} | set(_OPERATOR_ALIASES.keys()))
            raise ValueError(
                f"Unsupported filter operator {op!r}; supported operators: {valid_ops}."
            ) from exc


def coerce_field_filters(filters: Union[List[Any], Any]) -> List[FieldFilter]:
    """Normalizes single filters, dicts, or tuples into a canonical List[FieldFilter].
    
    Accepts:
    - Single FieldFilter or List[FieldFilter]
    - Single dict or list of dicts: {"field": "principal.ip", "operator": "=", "value": "1.2.3.4"}
    - Single tuple or list of tuples: ("principal.ip", "=", "1.2.3.4") or ("principal.ip", "1.2.3.4")
    """
    if filters is None:
        return []
    if isinstance(filters, FieldFilter):
        return [filters]
    if isinstance(filters, dict):
        path = filters.get("field_path") or filters.get("field") or filters.get("path")
        op = coerce_filter_operator(filters.get("operator", "="))
        val = filters.get("value")
        if not path:
            raise ValueError("Dictionary filter must contain 'field' or 'field_path'")
        return [FieldFilter(field_path=path, operator=op, value=val)]
    if isinstance(filters, (tuple, list)) and len(filters) in (2, 3) and isinstance(filters[0], str):
        path = filters[0]
        if len(filters) == 3:
            op = coerce_filter_operator(filters[1])
            val = filters[2]
        else:
            op = FilterOperator.EQUALS
            val = filters[1]
        return [FieldFilter(field_path=path, operator=op, value=val)]

    result: List[FieldFilter] = []
    if isinstance(filters, (list, tuple)):
        for f in filters:
            if isinstance(f, FieldFilter):
                result.append(f)
            elif isinstance(f, dict):
                path = f.get("field_path") or f.get("field") or f.get("path")
                op = coerce_filter_operator(f.get("operator", "="))
                val = f.get("value")
                if path:
                    result.append(FieldFilter(field_path=path, operator=op, value=val))
            elif isinstance(f, (tuple, list)) and len(f) in (2, 3) and isinstance(f[0], str):
                path = f[0]
                op = coerce_filter_operator(f[1]) if len(f) == 3 else FilterOperator.EQUALS
                val = f[2] if len(f) == 3 else f[1]
                result.append(FieldFilter(field_path=path, operator=op, value=val))
            else:
                raise TypeError(f"Cannot coerce {type(f).__name__} into FieldFilter")
    return result


@dataclass

class RefinementProvenance:
    parent_session_id: Optional[str] = None
    parent_event_id: Optional[str] = None
    applied_filters: List[FieldFilter] = field(default_factory=list)
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class ValidationResult:
    """Outcome of ``:validateQuery``.

    ``valid=False`` means the server parsed the query and reported a compile
    error (``errorType``/``errorText``). Transport, auth and quota failures are
    raised, never folded into ``valid=False``.
    """

    valid: bool
    dialect: str = "udm"
    raw_query_type: Optional[str] = None
    error_message: Optional[str] = None
    # Server ``errorType`` enum (e.g. INVALID_QUERY_TYPE) when valid is False.
    error_type: Optional[str] = None
    # Server ``errorPosition``: {start_line, start_column, end_line, end_column}.
    error_position: Optional[Dict[str, int]] = None
    # Non-blocking ``warning`` returned for valid queries.
    warning: Optional[str] = None


def _to_camel_case(s: str) -> str:
    components = s.split("_")
    return components[0] + "".join(x.title() for x in components[1:])


def _to_snake_case(s: str) -> str:
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s).lower()


@dataclass
class Provenance:
    """Verifiable execution provenance for workflow results and findings."""
    source: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "timestamp": self.timestamp,
            "details": self.details,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> Provenance:
        if not data or not isinstance(data, dict):
            return cls()
        return cls(
            source=str(data.get("source", "")),
            timestamp=str(data.get("timestamp", datetime.now(timezone.utc).isoformat())),
            details=dict(data.get("details", {})),
        )
