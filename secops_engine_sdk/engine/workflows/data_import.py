"""Data import (raw logs and UDM events) and read-only forwarder lookup.

Verified live 2026-12-31 on a demo tenant (endpoint shapes from the official REST reference):
- ``logTypes/{type}/logs:import`` with ``{"inlineSource": {"logs": [...], "forwarder"?: ...}}``
  returns ``{}``; ``forwarder`` is optional and sets the ingestion collector ID.
- ``events:import`` with ``{"inlineSource": {"events": [{"udm": ...}]}}`` returns ``{}``; one
  invalid event rejects the whole request.
- Imported data is permanent, counts towards ingestion, and is parsed and evaluated by
  detection rules like any other data, so it can create alerts, cases and playbook runs.
- The forwarder component is deprecated: end of life January 1, 2027, and no ingestion from
  it after April 1, 2027. The SDK only reads forwarders and never creates one.
"""

import base64
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Union

from secops_engine_sdk.engine.domain import DataImportResult, ForwarderSummary

MAX_LOGS_PER_REQUEST = 1000
MAX_BYTES_PER_REQUEST = 2_000_000  # conservative chunking; the documented limit was not found


def parse_forwarder(raw: Dict[str, Any]) -> ForwarderSummary:
    name = raw.get("name", "")
    return ForwarderSummary(forwarder_id=name.rsplit("/", 1)[-1], name=name, display_name=raw.get("displayName"),
                            state=raw.get("state"), create_time=raw.get("createTime"),
                            update_time=raw.get("updateTime"), config=raw.get("config") or {}, raw=raw)


def _ts(value: Optional[Union[str, datetime]], default: datetime) -> datetime:
    if value is None:
        return default
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def _fmt(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class ForwarderWorkflow:
    """Lists and resolves forwarders (read-only)."""

    def __init__(self, adapter: Any):
        self.adapter = adapter

    def list(self) -> List[ForwarderSummary]:
        out: List[ForwarderSummary] = []
        token: Optional[str] = None
        while True:
            page = self.adapter.list_forwarders(page_size=1000, page_token=token)
            out.extend(parse_forwarder(f) for f in page.get("forwarders") or [])
            token = page.get("nextPageToken")
            if not token:
                return out

    def get(self, forwarder_id: str) -> ForwarderSummary:
        return parse_forwarder(self.adapter.get_forwarder(forwarder_id))

    def resolve(self, ref: str) -> ForwarderSummary:
        """Finds a forwarder by ID, resource name or display name (case-insensitive)."""
        wanted = str(ref).strip()
        if not wanted:
            raise ValueError("forwarder must be a non-empty ID, resource name or display name.")
        forwarders = self.list()
        for f in forwarders:
            if wanted in (f.forwarder_id, f.name) or (f.display_name or "").lower() == wanted.lower():
                return f
        names = ", ".join(f"{f.display_name} ({f.forwarder_id})" for f in forwarders) or "none"
        raise ValueError(f"Forwarder {wanted!r} not found; the SDK never creates forwarders. Available: {names}.")


class DataImportWorkflow:
    """Imports raw logs or UDM events after checks, optionally verifying via search."""

    def __init__(self, adapter: Any, raw_search: Optional[Callable[..., Any]] = None,
                 udm_search: Optional[Callable[..., Any]] = None, sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic):
        self.adapter = adapter
        self.forwarders = ForwarderWorkflow(adapter)
        self.raw_search = raw_search
        self.udm_search = udm_search
        self._sleep = sleep
        self._clock = clock

    def _known_log_types(self) -> set:
        known = set()
        token: Optional[str] = None
        while True:
            page = self.adapter.list_log_types(page_size=1000, page_token=token)
            for lt in page.get("logTypes") or []:
                known.add(str(lt.get("name", "")).rsplit("/", 1)[-1].upper())
            token = page.get("nextPageToken")
            if not token:
                return known

    def _poll(self, count_fn: Callable[[], int], expected: int, timeout_s: float, poll_s: float,
              result: DataImportResult) -> None:
        start = self._clock()
        found = 0
        while True:
            found = count_fn()
            if found >= expected or self._clock() - start >= timeout_s:
                break
            self._sleep(poll_s)
        result.found = found
        result.verified = found >= expected
        result.verify_seconds = round(self._clock() - start, 1)
        if not result.verified:
            result.warnings.append(f"Found {found} of {expected} imported records by search after {timeout_s}s; "
                                   "parsing and indexing can take several minutes.")

    def import_logs(self, log_type: str, logs: Union[str, List[str]], forwarder: Optional[str] = None,
                    namespace: Optional[str] = None, labels: Optional[Dict[str, str]] = None,
                    log_entry_time: Optional[Union[str, datetime]] = None,
                    collection_time: Optional[Union[str, datetime]] = None,
                    source_filename: Optional[str] = None, confirm: bool = False,
                    verify_marker: Optional[str] = None, verify_timeout_s: float = 600.0,
                    poll_s: float = 30.0) -> DataImportResult:
        entries = [logs] if isinstance(logs, str) else list(logs or [])
        if not entries or any(not isinstance(x, str) or not x.strip() for x in entries):
            raise ValueError("logs must be one or more non-empty strings (one string per log entry).")
        clean_type = str(log_type or "").strip().upper()
        if not clean_type:
            raise ValueError("log_type is required.")
        now = datetime.now(timezone.utc)
        entry_t = _ts(log_entry_time, now)
        coll_t = _ts(collection_time, max(now, entry_t))
        if coll_t < entry_t:
            raise ValueError("collection_time must be the same as or after log_entry_time.")
        if verify_marker and not all(verify_marker in x for x in entries):
            raise ValueError("verify_marker must appear in every log entry so search can find them.")
        if not confirm:
            raise ValueError("Imported logs are permanent, count towards ingestion and are evaluated by detection "
                             "rules (they can create alerts and cases); pass confirm=True.")
        if clean_type not in self._known_log_types():
            raise ValueError(f"Unknown log type {clean_type!r}; see list_log_types().")
        fwd = self.forwarders.resolve(forwarder) if forwarder else None
        result = DataImportResult(kind="logs", count=len(entries), batches=0, log_type=clean_type,
                                  forwarder=fwd.name if fwd else None, namespace=namespace, labels=dict(labels or {}))
        if fwd is None:
            result.warnings.append("No forwarder given: the data is attributed to the default API collector. "
                                   "Labels or a namespace help identify where it came from.")
        base: Dict[str, Any] = {"logEntryTime": _fmt(entry_t), "collectionTime": _fmt(coll_t)}
        if namespace:
            base["environmentNamespace"] = namespace
        if labels:
            base["labels"] = {str(k): {"value": str(v)} for k, v in labels.items()}
        batch: List[Dict[str, Any]] = []
        size = 0
        for text in entries:
            item = dict(base, data=base64.b64encode(text.encode("utf-8")).decode("ascii"))
            item_size = len(item["data"]) + 200
            if batch and (len(batch) >= MAX_LOGS_PER_REQUEST or size + item_size > MAX_BYTES_PER_REQUEST):
                self.adapter.import_logs(clean_type, batch, forwarder=result.forwarder, source_filename=source_filename)
                result.batches += 1
                batch, size = [], 0
            batch.append(item)
            size += item_size
        self.adapter.import_logs(clean_type, batch, forwarder=result.forwarder, source_filename=source_filename)
        result.batches += 1
        if verify_marker:
            if self.raw_search is None:
                raise RuntimeError("raw log search is not available to verify the import.")
            search = self.raw_search

            def count() -> int:
                res = search(f'raw = "{verify_marker}"', lookback_hours=24, log_types=[clean_type])
                return len(getattr(res, "matches", None) or [])

            self._poll(count, len(entries), verify_timeout_s, poll_s, result)
        return result

    def import_udm(self, events: List[Dict[str, Any]], confirm: bool = False, verify_query: Optional[str] = None,
                   verify_timeout_s: float = 600.0, poll_s: float = 30.0) -> DataImportResult:
        items = list(events or [])
        if not items:
            raise ValueError("events must list at least one UDM event.")
        for i, ev in enumerate(items):
            md = ev.get("metadata") if isinstance(ev, dict) else None
            if not isinstance(md, dict):
                raise ValueError(f"events[{i}] needs a metadata object.")
            if not (md.get("eventTimestamp") or md.get("event_timestamp")):
                raise ValueError(f"events[{i}].metadata needs eventTimestamp.")
            if not (md.get("eventType") or md.get("event_type")):
                raise ValueError(f"events[{i}].metadata needs eventType (for example GENERIC_EVENT).")
        if not confirm:
            raise ValueError("Imported UDM events are permanent and are evaluated by detection rules (they can create "
                             "alerts and cases); pass confirm=True.")
        result = DataImportResult(kind="udm", count=len(items), batches=0)
        for start in range(0, len(items), MAX_LOGS_PER_REQUEST):
            self.adapter.import_udm_events(items[start:start + MAX_LOGS_PER_REQUEST])
            result.batches += 1
        if verify_query:
            if self.udm_search is None:
                raise RuntimeError("UDM search is not available to verify the import.")
            search = self.udm_search

            def count() -> int:
                res = search(verify_query, lookback_hours=24)
                if getattr(res, "error", None):
                    raise ValueError(f"verify_query failed: {res.error}")
                return len(getattr(res, "events", None) or [])

            self._poll(count, len(items), verify_timeout_s, poll_s, result)
        return result
