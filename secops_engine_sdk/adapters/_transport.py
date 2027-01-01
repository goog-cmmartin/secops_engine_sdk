"""Google SecOps adapter transport core: auth, sessions, retries, pagination, URL safety.

Area mixins (``adapters/areas/*.py``) subclass ``AdapterTransport`` and add the
API calls for one area; ``GoogleSecOpsAdapter`` composes them.
"""

import email.utils
import http.client
import json
import random
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from datetime import datetime, timezone
import logging
from typing import Any, Deque, Dict, List, Optional, Tuple

import requests
from requests.adapters import HTTPAdapter

from secops_engine_sdk.engine.auth import CredentialProvider
from secops_engine_sdk.engine.config import SecOpsConfig, load_config
from secops_engine_sdk.engine.domain import (
    ValidationResult,
)

# One logger for the whole adapter, so log records keep the historical name.
logger = logging.getLogger("secops_engine_sdk.adapters.google_secops")


class SecOpsApiError(RuntimeError):
    """HTTP error from a Google SecOps API. Subclasses RuntimeError for backward compatibility."""

    def __init__(self, status: int, message: str):
        super().__init__(f"Google SecOps API Error [{status}]: {message}")
        self.status = status
        self.api_message = message


class QueryValidationUnavailableError(RuntimeError):
    """``:validateQuery`` answered with BACKEND_ERROR_TYPE: the validator failed, not the query.

    Raised instead of returning ``valid=False`` so callers never show a backend
    outage as a syntax error.
    """

    def __init__(self, message: str, dialect: str):
        super().__init__(f"Query validation backend error ({dialect}): {message}")
        self.dialect = dialect


# Query types each validator accepts as valid.
UDM_SEARCH_QUERY_TYPES = ("QUERY_TYPE_UDM_QUERY", "QUERY_TYPE_ENTITY_GRAPH_QUERY", "QUERY_TYPE_STATS_QUERY")
STATS_QUERY_TYPES = ("QUERY_TYPE_STATS_QUERY", "QUERY_TYPE_UDM_QUERY")


def parse_validate_query_response(
    res: Any,
    dialect: str,
    accepted_types: Optional[Tuple[str, ...]] = None,
) -> ValidationResult:
    """Maps a ``:validateQuery`` 200 response onto ValidationResult.

    Verified live 2026-10-10: compile errors come back as HTTP 200 with
    ``errorType``/``errorText``/``errorPosition`` (line + column). Transport,
    auth and quota failures are HTTP errors and are raised by ``_request``;
    this function never sees them. ``BACKEND_ERROR_TYPE`` ("general backend
    error") is a validator failure and raises QueryValidationUnavailableError.
    """
    if not isinstance(res, dict):
        raise RuntimeError(f"Unexpected :validateQuery response shape: {type(res).__name__}")
    query_type = res.get("queryType")
    err_type = res.get("errorType")
    err_text = res.get("errorText")
    if err_type == "BACKEND_ERROR_TYPE":
        raise QueryValidationUnavailableError(str(err_text or err_type), dialect)
    pos_raw = res.get("errorPosition")
    position = None
    if isinstance(pos_raw, dict) and pos_raw:
        position = {
            "start_line": int(pos_raw.get("startLine", 0) or 0),
            "start_column": int(pos_raw.get("startColumn", 0) or 0),
            "end_line": int(pos_raw.get("endLine", 0) or 0),
            "end_column": int(pos_raw.get("endColumn", 0) or 0),
        }
    if err_type or err_text:
        return ValidationResult(
            valid=False,
            dialect=dialect,
            raw_query_type=query_type,
            error_message=str(err_text or err_type),
            error_type=err_type,
            error_position=position,
        )
    if accepted_types is not None and query_type not in accepted_types:
        return ValidationResult(
            valid=False,
            dialect=dialect,
            raw_query_type=query_type,
            error_message=f"Query type {query_type or 'UNSPECIFIED'} is not accepted here (expected one of {', '.join(accepted_types)}).",
            error_type="UNSUPPORTED_QUERY_TYPE",
        )
    return ValidationResult(
        valid=True,
        dialect=dialect,
        raw_query_type=query_type,
        warning=res.get("warning"),
    )


def _udm_event_id(ev: Any) -> Optional[str]:
    """metadata.id of a streamed UDM search event ({"event": {...}} or bare UDM)."""
    if not isinstance(ev, dict):
        return None
    inner = ev.get("event") if isinstance(ev.get("event"), dict) else ev
    meta = inner.get("metadata") if isinstance(inner, dict) else None
    if isinstance(meta, dict):
        mid = meta.get("id")
        return str(mid) if mid else None
    return None


def _select_final_stream_chunk(items: List[Dict[str, Any]], payload_key: str) -> Optional[Dict[str, Any]]:
    """Picks the authoritative chunk from a ``:streamSearch`` response.

    The stream returns cumulative snapshots: observed live 2026-10-10 as chunks
    of (1, 100, 100 done) events for a 100-event page, and (5, 0, 5 done) in an
    earlier probe. Concatenating them duplicated every event / stats row. The
    last ``done`` chunk wins; otherwise the last chunk that carries
    ``payload_key``; otherwise the last chunk.
    """
    if not items:
        return None
    done = [op for op in items if op.get("done") is True]
    if done:
        return done[-1]
    with_payload = [op for op in items if (op.get("response", op) or {}).get(payload_key)]
    if with_payload:
        return with_payload[-1]
    return items[-1]


def _stream_operations(res: Any) -> List[Dict[str, Any]]:
    """Normalizes a streamSearch response into operation dicts, raising on operation errors."""
    raw_items = res if isinstance(res, list) else [res]
    ops: List[Dict[str, Any]] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        op_obj = item.get("operation", item)
        if not isinstance(op_obj, dict):
            continue
        if "error" in op_obj:
            err = op_obj["error"]
            err_code = err.get("code", "UNKNOWN") if isinstance(err, dict) else "UNKNOWN"
            err_msg = err.get("message", str(err)) if isinstance(err, dict) else str(err)
            raise RuntimeError(f"Google SecOps Operation Error [{err_code}]: {err_msg}")
        ops.append(op_obj)
    return ops


# Response keys of the search view that are not events and not bulky
# per-request extras the SDK does not parse.
_SEARCH_STATS_EXCLUDED_KEYS = frozenset({"events", "operation", "@type", "detections", "aiOverview", "prevalence"})


def _extract_error_message(error_body: str) -> str:
    """Pulls the human-readable message out of a Google API error body.

    Most endpoints return ``{"error": {...}}``; some (e.g. :testFindingsRefinement)
    return a JSON array ``[{"error": {...}}]``. Falls back to the raw body.
    """
    try:
        err_json = json.loads(error_body)
    except (ValueError, TypeError):
        return error_body
    if isinstance(err_json, list) and err_json:
        err_json = err_json[0]
    if isinstance(err_json, dict):
        err = err_json.get("error")
        if isinstance(err, dict) and err.get("message"):
            message = str(err["message"])
            causes = _error_detail_causes(err.get("details"))
            return f"{message} ({'; '.join(causes)})" if causes else message
    return error_body


def _error_detail_causes(details: Any) -> List[str]:
    """Readable causes from google.rpc error details (DebugInfo, ErrorInfo, BadRequest).

    The top-level message is often generic ("Request contains an invalid argument."); the
    actual cause ("environment is required") is only in the details.
    """
    causes: List[str] = []
    for d in details if isinstance(details, list) else []:
        if not isinstance(d, dict):
            continue
        kind = str(d.get("@type", "")).rsplit(".", 1)[-1]
        if kind == "DebugInfo" and d.get("detail"):
            causes.append(str(d["detail"]).replace("[ORIGINAL ERROR] ", "")[:300])
        elif kind == "ErrorInfo" and d.get("reason"):
            meta = d.get("metadata") or {}
            extra = ", ".join(f"{k}={v}" for k, v in list(meta.items())[:4]) if isinstance(meta, dict) else ""
            causes.append(f"reason {d['reason']}" + (f" ({extra})" if extra else ""))
        elif kind == "BadRequest":
            for v in d.get("fieldViolations") or []:
                if isinstance(v, dict) and (v.get("field") or v.get("description")):
                    causes.append(f"{v.get('field', '')}: {v.get('description', '')}".strip(": "))
    return [c for i, c in enumerate(causes) if c and c not in causes[:i]]


def _parse_retry_after(header_val: Optional[str]) -> Optional[float]:
    """Parses an HTTP Retry-After header (delta-seconds or HTTP-date) into non-negative seconds."""
    if not header_val or not str(header_val).strip():
        return None
    raw = str(header_val).strip()
    try:
        return max(0.0, float(raw))
    except ValueError:
        pass
    try:
        parsed_dt = email.utils.parsedate_to_datetime(raw)
        if parsed_dt.tzinfo is None:
            parsed_dt = parsed_dt.replace(tzinfo=timezone.utc)
        return max(0.0, (parsed_dt - datetime.now(timezone.utc)).total_seconds())
    except Exception:
        return None


_ORIG_URLOPEN = urllib.request.urlopen


def _is_custom_urlopen_active() -> bool:
    """Returns True when urllib.request.urlopen was swapped to a custom test transport."""
    fn = urllib.request.urlopen
    return fn is not _ORIG_URLOPEN and getattr(fn, "__name__", "") != "guarded_urlopen"


class AdapterTransport:
    """Shared HTTP transport for every adapter area."""

    DEFAULT_MAX_CONCURRENT_REQUESTS = 24

    def __init__(
        self,
        config: Optional[SecOpsConfig] = None,
        project_id: Optional[str] = None,
        project_number: Optional[str] = None,
        customer_id: Optional[str] = None,
        location: Optional[str] = None,
        api_base: Optional[str] = None,
        credential_provider: Optional[CredentialProvider] = None,
        verify_ssl: bool = True,
        max_concurrent_requests: int = DEFAULT_MAX_CONCURRENT_REQUESTS,
        retry_jitter: bool = True,
    ):
        if config is not None:
            self.config = config
        else:
            self.config = load_config(
                project_id=project_id,
                customer_id=customer_id,
                project_number=project_number,
                location=location,
                api_base=api_base,
            )

        self.project_id = self.config.project_id
        self.project_number = self.config.project_number
        self.customer_id = self.config.customer_id
        self.location = self.config.location
        self.api_base = self.config.api_base
        self.verify_ssl = bool(verify_ssl)
        self.default_timeout = 35.0
        self.retry_jitter = bool(retry_jitter)
        self._credential_provider = credential_provider or CredentialProvider()
        self._retry_lock = threading.Lock()
        self._retry_seq = 0
        # Bounded log of transient-error retries (see _record_retry).
        self.retry_log: Deque[Dict[str, Any]] = deque(maxlen=500)
        cap = max(1, int(max_concurrent_requests))
        self._request_semaphore = threading.BoundedSemaphore(cap)
        self._http_session = self._build_pooled_session(pool_maxsize=max(32, cap))

    @staticmethod
    def _build_pooled_session(pool_maxsize: int = 32) -> requests.Session:
        session = requests.Session()
        adapter = HTTPAdapter(pool_connections=16, pool_maxsize=pool_maxsize, max_retries=0)
        session.mount("https://", adapter)
        session.mount("http://", adapter)
        return session

    def _get_session(self) -> requests.Session:
        sess = getattr(self, "_http_session", None)
        if sess is None:
            sess = self._build_pooled_session()
            self._http_session = sess
        return sess

    def _get_semaphore(self) -> threading.BoundedSemaphore:
        sem = getattr(self, "_request_semaphore", None)
        if sem is None:
            sem = threading.BoundedSemaphore(self.DEFAULT_MAX_CONCURRENT_REQUESTS)
            self._request_semaphore = sem
        return sem

    def _get_auth_token(self) -> str:
        """Acquires a valid Google Cloud access token for SecOps REST calls.

        Delegates to the configured :class:`~engine.auth.CredentialProvider`,
        which resolves credentials via (in order) a static token override,
        google-auth ADC, then a gcloud ADC subprocess fallback. See
        ``engine/auth.py`` for the full resolution contract.
        """
        return self._credential_provider.get_token()

    def _resolve_instance_resource(
        self,
        raw_value: str,
        expected_collection: str,
        *,
        use_project_number: bool = False,
        strip_trailing_segment: Optional[str] = None,
        allow_nested_collections: Tuple[str, ...] = (),
        enforce_tenant_match: bool = True,
    ) -> str:
        """Validates a short resource ID or full Chronicle resource name against
        this adapter's configured instance and expected collection.
        """
        if not raw_value or not isinstance(raw_value, str) or not raw_value.strip():
            raise ValueError(f"Resource identifier for '{expected_collection}' must be a non-empty string.")
        clean = raw_value.strip().lstrip("/")
        if any(ch in clean for ch in ("?", "#", "\\")) or any(ch.isspace() for ch in clean):
            raise ValueError(
                f"Invalid characters in '{expected_collection}' identifier: '{raw_value}'."
            )

        proj_default = (
            getattr(self, "project_number", None) or getattr(self, "project_id", None)
            if use_project_number
            else getattr(self, "project_id", None) or getattr(self, "project_number", None)
        )
        allowed_projects = {
            str(p)
            for p in (getattr(self, "project_id", None), getattr(self, "project_number", None))
            if p is not None and str(p).strip()
        }
        expected_loc = str(getattr(self, "location", "") or "")
        expected_inst = str(getattr(self, "customer_id", "") or "")

        if clean.startswith("projects/"):
            parts = clean.split("/")
            if strip_trailing_segment and len(parts) >= 9 and parts[-1] == strip_trailing_segment:
                parts = parts[:-1]
                clean = "/".join(parts)
            if (
                len(parts) < 8
                or parts[0] != "projects"
                or parts[2] != "locations"
                or parts[4] != "instances"
                or any(seg in ("", ".", "..") for seg in parts)
            ):
                raise ValueError(
                    f"Malformed Chronicle resource name '{raw_value}' for collection '{expected_collection}'."
                )
            if enforce_tenant_match and expected_loc and parts[3] != expected_loc:
                raise ValueError(
                    f"Resource '{raw_value}' targets location '{parts[3]}', expected '{expected_loc}'."
                )
            if enforce_tenant_match and expected_inst and parts[5] != expected_inst:
                raise ValueError(
                    f"Resource '{raw_value}' targets instance '{parts[5]}', expected '{expected_inst}'."
                )
            if enforce_tenant_match and allowed_projects and parts[1] not in allowed_projects:
                # Accept canonical numeric GCP project numbers in resource names when
                # location + customer_id match and only a string project_id was configured,
                # without mutating self.project_number from untrusted caller input.
                if not (
                    parts[1].isdigit()
                    and not any(p.isdigit() for p in allowed_projects)
                    and expected_inst
                    and parts[5] == expected_inst
                ):
                    raise ValueError(
                        f"Resource '{raw_value}' targets project '{parts[1]}', which does not match configured tenant {sorted(allowed_projects)}."
                    )
            tail = parts[6:]
            expected_chain = (expected_collection,) + tuple(allow_nested_collections)
            if len(tail) != len(expected_chain) * 2:
                raise ValueError(
                    f"Resource '{raw_value}' does not match expected collection structure "
                    f"'{'/*/'.join(expected_chain)}/*'."
                )
            for idx, col_name in enumerate(expected_chain):
                if tail[idx * 2] != col_name:
                    raise ValueError(
                        f"Resource '{raw_value}' has collection '{tail[idx * 2]}', expected '{col_name}'."
                    )
            if tail[-1] == "-":
                raise ValueError(
                    f"Wildcard '-' is not permitted for addressed '{expected_collection}' resource '{raw_value}'."
                )
            return clean

        # Relative path or bare ID
        if allow_nested_collections and "/" in clean:
            rel_parts = clean.split("/")
            expected_chain = (expected_collection,) + tuple(allow_nested_collections)
            if (
                len(rel_parts) == len(expected_chain) * 2
                and all(rel_parts[i * 2] == col for i, col in enumerate(expected_chain))
                and all(seg not in ("", ".", "..") for seg in rel_parts)
                and rel_parts[-1] != "-"
            ):
                return f"projects/{proj_default}/locations/{expected_loc}/instances/{expected_inst}/{clean}"
            raise ValueError(
                f"Invalid relative resource path '{raw_value}' for '{'/'.join(expected_chain)}'."
            )

        if "/" in clean or clean in (".", "..", "-"):
            raise ValueError(
                f"Invalid '{expected_collection}' identifier '{raw_value}'; expected a single resource ID or valid resource name."
            )
        encoded_id = urllib.parse.quote(clean, safe="@._-")
        return f"projects/{proj_default}/locations/{expected_loc}/instances/{expected_inst}/{expected_collection}/{encoded_id}"

    # ------------------------------------------------------------------
    # Retry visibility. _request silently retried 429/5xx/network errors up to
    # five times; the semantics are unchanged, but every retry is now logged at
    # WARNING and recorded so workflows can attach it to their results
    # (SearchSession.api_retries, UdmAggregateResult.api_retries).
    # ------------------------------------------------------------------

    def _record_retry(self, status: Any, attempt: int, sleep_s: float, url: str) -> None:
        lock = getattr(self, "_retry_lock", None)
        if lock is None:
            self._retry_lock = lock = threading.Lock()
            self._retry_seq = 0
            self.retry_log = deque(maxlen=500)
        path = url.split("?", 1)[0]
        api_base = getattr(self, "api_base", None)
        if api_base and path.startswith(api_base):
            path = path[len(api_base):]
        with lock:
            self._retry_seq += 1
            entry = {
                "seq": self._retry_seq,
                "status": status,
                "attempt": attempt,
                "sleep_s": sleep_s,
                "path": path,
                "at": datetime.now(timezone.utc).isoformat(),
                "thread": threading.get_ident(),
            }
            self.retry_log.append(entry)
        logger.warning(
            "Google SecOps transient error %s on %s (attempt %d); retrying in %.1fs",
            status, path, attempt, sleep_s,
        )

    def retry_marker(self) -> int:
        """Sequence number of the most recent recorded retry (pass to retries_since)."""
        return getattr(self, "_retry_seq", 0)

    def retries_since(self, marker: int, current_thread_only: bool = True) -> List[Dict[str, Any]]:
        """Retries recorded after ``marker`` (optionally only for the calling thread)."""
        log = list(getattr(self, "retry_log", []) or [])
        tid = threading.get_ident()
        return [
            {k: v for k, v in e.items() if k not in ("seq", "thread")}
            for e in log
            if e["seq"] > marker and (not current_thread_only or e["thread"] == tid)
        ]

    @staticmethod
    def _expect_dict(res: Any, method_name: str) -> Dict[str, Any]:
        """Validates that a read API response is a JSON object (dict)."""
        if not isinstance(res, dict):
            raise RuntimeError(
                f"Unexpected {method_name} response shape: expected dict, got {type(res).__name__}"
            )
        return res

    @staticmethod
    def _expect_list_field(
        res: Any,
        field_name: str,
        method_name: str,
        *,
        accept_top_level_list: bool = False,
    ) -> List[Any]:
        """Validates a collection read response and returns its list field."""
        if accept_top_level_list and isinstance(res, list):
            return res
        if not isinstance(res, dict):
            raise RuntimeError(
                f"Unexpected {method_name} response shape: expected dict, got {type(res).__name__}"
            )
        if field_name not in res or res[field_name] is None:
            return []
        val = res[field_name]
        if not isinstance(val, list):
            raise RuntimeError(
                f"Unexpected {method_name}.{field_name} field type: expected list, got {type(val).__name__}"
            )
        return val

    def _paginate_list_field(
        self,
        path: str,
        field_name: str,
        method_name: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        page_token: Optional[str] = None,
        accept_top_level_list: bool = False,
        max_pages: int = 100,
    ) -> List[Dict[str, Any]]:
        """Fetches all pages of a collection endpoint.

        With ``page_token`` the walk starts at that page and continues to the end, so the
        remaining pages are never silently dropped (the return type has no room for a
        next-page token). Pagination ends only when the server stops returning a token,
        not on an empty page: some APIs return empty pages that still carry a token.
        """
        base_params = dict(params or {})
        items: List[Dict[str, Any]] = []
        seen_tokens: set[str] = set()
        next_tok: Optional[str] = (page_token or "").strip() or None
        if next_tok:
            seen_tokens.add(next_tok)

        for page_idx in range(max_pages):
            req_params = dict(base_params)
            if next_tok:
                req_params["pageToken"] = next_tok
            res = self._request("GET", path, params=req_params if req_params else None)
            batch = self._expect_list_field(
                res, field_name, method_name, accept_top_level_list=accept_top_level_list
            )
            items.extend(batch)
            if not isinstance(res, dict):
                return items
            cand_tok = str(res.get("nextPageToken") or "").strip()
            if not cand_tok or cand_tok in seen_tokens:
                return items
            seen_tokens.add(cand_tok)
            next_tok = cand_tok
            if page_idx + 1 >= max_pages:
                raise RuntimeError(
                    f"{method_name} exceeded max_pages={max_pages} with nextPageToken still present; "
                    f"narrow the filter or paginate explicitly."
                )
        return items

    @staticmethod
    def _validate_segment(
        value: Any,
        field_name: str = "id",
        *,
        allow_wildcard: bool = False,
        strip_resource_prefix: bool = True,
    ) -> str:
        """Validates a single URL path segment and optionally strips a valid resource prefix."""
        raw = str(value).strip() if value is not None else ""
        if not raw:
            raise ValueError(f"{field_name} must be a non-empty string.")
        if allow_wildcard and raw == "-":
            return "-"
        if (
            any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw)
            or any(c in raw for c in ("?", "#", "\\"))
        ):
            raise ValueError(f"Invalid {field_name} '{value}': contains forbidden URL/control characters.")
        if "/" in raw:
            if not strip_resource_prefix:
                raise ValueError(f"Invalid {field_name} '{value}': unexpected '/'.")
            parts = raw.split("/")
            if any(p in ("", ".", "..") for p in parts):
                raise ValueError(f"Invalid resource path for {field_name}: '{value}'.")
            seg = parts[-1]
        else:
            seg = raw
        if seg in ("", ".", ".."):
            raise ValueError(f"Invalid {field_name}: '{value}'.")
        if seg == "-" and not allow_wildcard:
            raise ValueError(f"Wildcard '-' is not permitted for {field_name}.")
        return seg

    @classmethod
    def _encode_segment(
        cls,
        value: Any,
        field_name: str = "id",
        *,
        allow_wildcard: bool = False,
        strip_resource_prefix: bool = True,
    ) -> str:
        """Validates and percent-encodes a single URL path segment."""
        seg = cls._validate_segment(
            value,
            field_name=field_name,
            allow_wildcard=allow_wildcard,
            strip_resource_prefix=strip_resource_prefix,
        )
        if seg == "-":
            return "-"
        return urllib.parse.quote(seg, safe="")

    @staticmethod
    def _escape_filter_literal(
        value: Any,
        field_name: str = "filter_value",
        *,
        quote: str = '"',
    ) -> str:
        """Escapes a string literal embedded inside an AIP-160 filter expression."""
        raw = str(value) if value is not None else ""
        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
            raise ValueError(f"Invalid control character in {field_name}.")
        escaped = raw.replace("\\", "\\\\")
        if quote:
            escaped = escaped.replace(quote, f"\\{quote}")
        return escaped

    _IDEMPOTENT_POST_SUFFIXES = (
        ":cancel",
        ":searchRawLogs",
        ":getOrCreateCaseSummary",
        ":legacyCaseSearchEverything",
        ":legacyGetCasesFilterValues",
        ":legacyGetWorkflowMenuCardsWithEnvFilter",
        ":legacyGetPlaybookStatsMap",
        ":legacyGetWorkflowInstancesCards",
        ":legacyGetWorkflowInstance",
        ":legacyExportWorkflows",
        ":countAllCuratedRuleSetDetections",
        ":testFindingsRefinement",
        ":execute",
        ":executeQuery",
        ":runParser",
        ":translateUdmQuery",
        ":verifyRuleText",
        ":verifyRule",
        ":validateQuery",
        ":streamSearch",
        "entries:list",
    )

    _RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})

    @classmethod
    def _is_idempotent_request(cls, method: str, path: str) -> bool:
        """Returns True only when retrying after a transient failure cannot duplicate a write or server LRO."""
        method_upper = (method or "GET").upper()
        if method_upper in ("GET", "HEAD", "OPTIONS"):
            return True
        if method_upper == "POST":
            clean_path = (path or "").split("?", 1)[0]
            return clean_path.endswith(cls._IDEMPOTENT_POST_SUFFIXES)
        return False

    def _compute_backoff(
        self,
        base_seconds: float,
        retry_after_header: Optional[str] = None,
        *,
        deterministic: bool = False,
    ) -> float:
        ra = _parse_retry_after(retry_after_header)
        delay = max(base_seconds, ra) if ra is not None else base_seconds
        if not deterministic and getattr(self, "retry_jitter", False):
            delay = delay * random.uniform(0.8, 1.2)
            if ra is not None:
                # Jitter spreads clients out, but never waits less than the server asked.
                delay = max(delay, ra)
        return delay

    def _send_once(
        self,
        method: str,
        url: str,
        data: Optional[bytes],
        headers: Dict[str, str],
        effective_timeout: float,
        use_urlopen: bool,
    ) -> Tuple[int, str, Dict[str, str]]:
        """Executes one HTTP exchange under the shared concurrency semaphore.

        Returns ``(status_code, body_text, response_headers)`` or raises transport errors.
        """
        with self._get_semaphore():
            if use_urlopen:
                urlopen_kwargs: Dict[str, Any] = {"timeout": effective_timeout}
                if not getattr(self, "verify_ssl", True):
                    import ssl
                    urlopen_kwargs["context"] = ssl._create_unverified_context()  # nosec B323 - only when the caller explicitly sets verify_ssl=False
                req = urllib.request.Request(url, data=data, headers=headers, method=method)
                try:
                    with urllib.request.urlopen(req, **urlopen_kwargs) as resp:  # nosec B310 - URL is built from the validated https API base
                        body_text = resp.read().decode("utf-8")
                        resp_hdrs = dict(getattr(resp, "headers", None) or {})
                        return 200, body_text, resp_hdrs
                except urllib.error.HTTPError as http_err:
                    err_body = http_err.read().decode("utf-8") if hasattr(http_err, "read") else ""
                    err_hdrs = dict(getattr(http_err, "headers", None) or {})
                    return int(http_err.code), err_body, err_hdrs

            # Production path: pooled requests.Session (reuses TLS keep-alive connections).
            # Honour the test live_guard only if the test harness already loaded it. Never import
            # it here: importing the `tests` package runs tests/__init__.py -> conftest, which
            # installs the guard and blocked every live call made by the CLI from the repo root.
            _lg = sys.modules.get("tests.live_guard")
            if _lg is not None and getattr(_lg, "_installed", False):
                _lg.check_request(method.upper(), url)

            session = self._get_session()
            resp = session.request(
                method=method,
                url=url,
                data=data,
                headers=headers,
                timeout=effective_timeout,
                verify=bool(getattr(self, "verify_ssl", True)),
            )
            return int(resp.status_code), resp.text, dict(resp.headers or {})

    def _request(
        self,
        method: str,
        path: str,
        params: Optional[Any] = None,
        body: Optional[Dict[str, Any]] = None,
        timeout: Optional[float] = None,
        idempotent: Optional[bool] = None,
    ) -> Any:
        """Executes an authenticated REST request against Google SecOps APIs with pooled connections and bounded retry."""
        if path.startswith("https://"):
            url = path
        else:
            encoded_path = urllib.parse.quote(path, safe="/:@&=+$,?%#")
            url = f"{self.api_base}{encoded_path}"
        if params:
            query_string = urllib.parse.urlencode(params, doseq=True)
            url = f"{url}?{query_string}"

        data = json.dumps(body).encode("utf-8") if body is not None else None
        effective_timeout = timeout if timeout is not None else getattr(self, "default_timeout", 35.0)
        is_idempotent = (
            bool(idempotent)
            if idempotent is not None
            else self._is_idempotent_request(method, path)
        )
        max_retries = 5 if is_idempotent else 1
        retry_budget_s = getattr(self, "max_retry_budget_seconds", None)
        if retry_budget_s is None:
            retry_budget_s = max(15.0, min(float(effective_timeout) * 3.0, 90.0))
        start = time.monotonic()
        retry_deadline = start + float(retry_budget_s)
        # Overall bound for the whole call, retries included. The first attempt keeps the
        # full timeout (some calls legitimately use 120-300 s); later attempts only get the
        # time that is left, so retries cannot stretch the call to several timeouts.
        call_deadline = start + max(float(effective_timeout), float(retry_budget_s))
        next_attempt_timeout = float(effective_timeout)
        use_urlopen = _is_custom_urlopen_active()

        _TRANSIENT_NET_ERRORS = (
            TimeoutError,
            ConnectionError,
            urllib.error.URLError,
            http.client.HTTPException,
            requests.exceptions.RequestException,
        )

        for attempt in range(1, max_retries + 1):
            token = self._get_auth_token()
            headers = {
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            }
            try:
                status_code, resp_data, resp_headers = self._send_once(
                    method, url, data, headers, next_attempt_timeout, use_urlopen
                )
            except _TRANSIENT_NET_ERRORS as e:
                sleep_s = self._compute_backoff(1.0 * attempt, deterministic=use_urlopen)
                resume_at = time.monotonic() + sleep_s
                if (
                    is_idempotent
                    and attempt < max_retries
                    and resume_at <= retry_deadline
                ):
                    next_attempt_timeout = max(1.0, min(float(effective_timeout), call_deadline - resume_at))
                    self._record_retry(f"network:{type(e).__name__}", attempt, sleep_s, url)
                    time.sleep(sleep_s)
                    continue
                raise RuntimeError(f"Network error connecting to Google SecOps: {e}") from e

            if 200 <= status_code < 300:
                if not resp_data.strip():
                    return {}
                return json.loads(resp_data)

            if status_code == 401 and attempt == 1 and hasattr(self._credential_provider, "invalidate"):
                self._credential_provider.invalidate()
                if not is_idempotent:
                    token = self._get_auth_token()
                    headers["Authorization"] = f"Bearer {token}"
                    try:
                        r_status, r_data, _ = self._send_once(
                            method, url, data, headers, effective_timeout, use_urlopen
                        )
                    except _TRANSIENT_NET_ERRORS as retry_net_err:
                        raise RuntimeError(
                            f"Network error connecting to Google SecOps: {retry_net_err}"
                        ) from retry_net_err
                    if 200 <= r_status < 300:
                        return json.loads(r_data) if r_data.strip() else {}
                    raise SecOpsApiError(r_status, _extract_error_message(r_data))
                continue

            retry_after_hdr = resp_headers.get("Retry-After") or resp_headers.get("retry-after")
            sleep_s = self._compute_backoff(
                2.5 * attempt,
                retry_after_hdr,
                deterministic=use_urlopen,
            )
            resume_at = time.monotonic() + sleep_s
            if (
                is_idempotent
                and status_code in self._RETRYABLE_STATUS_CODES
                and attempt < max_retries
                and resume_at <= retry_deadline
            ):
                next_attempt_timeout = max(1.0, min(float(effective_timeout), call_deadline - resume_at))
                self._record_retry(status_code, attempt, sleep_s, url)
                time.sleep(sleep_s)
                continue

            err_msg = _extract_error_message(resp_data)
            raise SecOpsApiError(status_code, err_msg)

        raise RuntimeError(f"Google SecOps API request to {url} failed after {max_retries} attempts.")
