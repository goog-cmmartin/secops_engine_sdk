"""Workflows for UDM Entity Graph Search, Enterprise IoC Intelligence, and Unified Entity Investigation."""

from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Union

from secops_engine_sdk.engine.domain import (
    CaseSearchPrefix,
    CaseSearchQuery,
    EnterpriseIocBatch,
    EnterpriseIocMatch,
    EntityInvestigationReport,
    EntitySummaryResult,
    EntityType,
    LifecycleState,
    SearchBatchResult,
    SearchRequest,
    SearchSession,
)
from secops_engine_sdk.engine.entity_detector import detect_entity, DetectedEntity


class SearchEntityGraphWorkflow:
    """Executes streaming UDM searches against the Entity Graph (`graph.entity.*`)."""

    def __init__(self, search_workflow: Any):
        self.search_workflow = search_workflow

    def execute(
        self,
        indicator_or_field: str,
        value: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        receive_limit: int = 10000,
        batch_size: int = 2000,
        hint: Optional[str] = None,
        on_batch: Optional[Callable[[SearchBatchResult, SearchSession], None]] = None,
        on_state_change: Optional[Callable[[SearchSession], None]] = None,
        cancel_token: Optional[Callable[[], bool]] = None,
    ) -> SearchSession:
        """Executes an Entity Graph query.

        If `value` is provided, `indicator_or_field` is treated as the graph field (e.g. 'graph.entity.file.sha256').
        If `value` is omitted, `indicator_or_field` is treated as an untyped indicator and auto-detected.
        """
        if value is not None:
            field_name = indicator_or_field
            val_clean = value.replace("\\", "\\\\").replace('"', '\\"')
            if not field_name.startswith("graph.entity."):
                field_name = f"graph.entity.{field_name}"
            query = f'{field_name} = "{val_clean}"'
        else:
            detected = detect_entity(indicator_or_field, hint=hint)
            query = detected.graph_query

        if not start_time or not end_time:
            now = datetime.now(timezone.utc)
            if not end_time:
                end_time = now.strftime("%Y-%m-%dT%H:%M:%SZ")
            if not start_time:
                start_time = (now - timedelta(days=14)).strftime("%Y-%m-%dT%H:%M:%SZ")

        req = SearchRequest(
            query=query,
            start_time=start_time,
            end_time=end_time,
            receive_limit=receive_limit,
            batch_size=batch_size,
        )
        return self.search_workflow.execute(
            request=req,
            on_batch=on_batch,
            on_state_change=on_state_change,
            cancel_token=cancel_token,
        )


class SearchEnterpriseIocsWorkflow:
    """Searches enterprise-wide IoC matches and Mandiant threat intel."""

    def __init__(self, adapter: Any):
        self.adapter = adapter

    def execute(
        self,
        value: str,
        value_type: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        max_matches: int = 10000,
        add_mandiant_attributes: bool = True,
        lookback_days: Optional[int] = None,
    ) -> EnterpriseIocBatch:
        """Executes enterprise IoC search.

        If `value_type` is omitted, auto-detects from the input `value`.
        Without `start_time` the window starts at the epoch (all time), or
        `lookback_days` before now when given.
        """
        val_clean = value.strip()
        if value_type:
            value_type = normalize_summarize_value_type(value_type)
            if value_type in IOC_UNSUPPORTED_VALUE_TYPES:
                raise ValueError(
                    f"Enterprise IoC search does not support {value_type}; supported: "
                    f"{', '.join(sorted(set(IOC_VALUE_TYPES.values())))}."
                )
        else:
            detected = detect_entity(val_clean)
            value_type = IOC_VALUE_TYPES.get(detected.entity_type)
            if not value_type:
                raise ValueError(
                    f"Indicator '{val_clean}' ({detected.entity_type.value}) does not map to an Enterprise IoC "
                    f"value type; supported: {', '.join(sorted(set(IOC_VALUE_TYPES.values())))}."
                )

        # Time range defaults: all time (epoch start) unless lookback_days or an
        # explicit start_time is given. The previous comment claimed "past 30
        # days" but the code always sent the epoch; that behaviour is kept
        # because it is what callers observed (live 2026-10-10: the same IP had
        # matches all-time and none in the last 30 days).
        now = datetime.now(timezone.utc)
        if start_time:
            st = start_time
        elif lookback_days is not None:
            if lookback_days <= 0:
                raise ValueError("lookback_days must be positive.")
            st = (now - timedelta(days=lookback_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        else:
            st = "1970-01-01T00:00:00Z"
        et = end_time or now.strftime("%Y-%m-%dT%H:%M:%SZ")

        raw_res = self.adapter.search_enterprise_iocs(
            value=val_clean,
            value_type=value_type,
            start_time=st,
            end_time=et,
            max_matches=max_matches,
            add_mandiant_attributes=add_mandiant_attributes,
        )

        matches_raw = raw_res.get("matches", []) if isinstance(raw_res, dict) else []
        parsed_matches: List[EnterpriseIocMatch] = []

        for m in matches_raw:
            if not isinstance(m, dict):
                continue
            parsed_matches.append(
                EnterpriseIocMatch(
                    artifact_indicator=m.get("artifactIndicator", {}),
                    sources=m.get("sources", []),
                    categories=m.get("categories", []),
                    asset_indicators=m.get("assetIndicators", []),
                    ioc_ingest_timestamp=m.get("iocIngestTimestamp"),
                    first_seen=m.get("firstSeen"),
                    last_seen=m.get("lastSeen"),
                    raw=m,
                )
            )

        total_count = int(raw_res.get("totalMatches", len(parsed_matches))) if isinstance(raw_res, dict) else len(parsed_matches)

        return EnterpriseIocBatch(
            matches=parsed_matches,
            total_count=total_count,
            searched_value=val_clean,
            value_type=value_type,
        )


# legacySearchEnterpriseWideIoCs ``FieldAndValue.ValueType`` per detected type (verified
# live 2026-12-30). EMAIL and USERNAME are valid enum values but the endpoint rejects them
# (400 invalid argument); URL and the IoC-style names in ``DetectedEntity.ioc_value_type``
# (EMAIL_ADDRESS, USER_ID, MAC_ADDRESS) are not enum values at all.
IOC_VALUE_TYPES: Dict[EntityType, str] = {
    EntityType.IP: "ASSET_IP_ADDRESS",
    EntityType.HOSTNAME: "HOSTNAME",
    EntityType.DOMAIN: "DOMAIN_NAME",
    EntityType.MD5: "HASH_MD5",
    EntityType.SHA1: "HASH_SHA1",
    EntityType.SHA256: "HASH_SHA256",
    EntityType.MAC: "MAC",
}
IOC_UNSUPPORTED_VALUE_TYPES = frozenset({"EMAIL", "USERNAME", "URL"})

# :summarizeEntity ``FieldAndValue.ValueType`` per detected type (verified live 2026-12-30).
# Same enum as the IoC search; EMAIL and USERNAME work here. URL and file paths have no
# value type; use entity.search_udm for those.
SUMMARIZE_VALUE_TYPES: Dict[EntityType, str] = {
    EntityType.IP: "ASSET_IP_ADDRESS",
    EntityType.HOSTNAME: "HOSTNAME",
    EntityType.DOMAIN: "DOMAIN_NAME",
    EntityType.MD5: "HASH_MD5",
    EntityType.SHA1: "HASH_SHA1",
    EntityType.SHA256: "HASH_SHA256",
    EntityType.EMAIL: "EMAIL",
    EntityType.USER: "USERNAME",
    EntityType.MAC: "MAC",
}
_SUMMARIZE_VALUE_TYPE_ALIASES: Dict[str, str] = {
    "IP": "ASSET_IP_ADDRESS",
    "IP_ADDRESS": "ASSET_IP_ADDRESS",
    "DOMAIN": "DOMAIN_NAME",
    "MD5": "HASH_MD5",
    "SHA1": "HASH_SHA1",
    "SHA256": "HASH_SHA256",
    "EMAIL_ADDRESS": "EMAIL",
    "USER": "USERNAME",
    "USER_ID": "USERNAME",
    "MAC_ADDRESS": "MAC",
}
# returnPrevalence=true returns HTTP 400 for these value types and for ASSET/USER
# entity IDs (verified live 2026-12-30); domains and SHA256 return prevalenceResult.
PREVALENCE_UNSUPPORTED_VALUE_TYPES = frozenset({"ASSET_IP_ADDRESS", "HOSTNAME", "USERNAME", "EMAIL"})
PREVALENCE_VALUE_TYPES = frozenset({"DOMAIN_NAME", "HASH_MD5", "HASH_SHA1", "HASH_SHA256"})


def normalize_summarize_value_type(value_type: str) -> str:
    """Maps common aliases (IoC enum names, our EntityType names) to FieldAndValue.ValueType."""
    vt = str(value_type).strip().upper()
    return _SUMMARIZE_VALUE_TYPE_ALIASES.get(vt, vt)


class SummarizeEntityWorkflow:
    """Retrieves entity summary profiles, first/last seen, prevalence and file metadata."""

    def __init__(self, adapter: Any):
        self.adapter = adapter

    def execute(
        self,
        entity_id: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        return_alerts: bool = False,
        return_prevalence: Optional[bool] = None,
        include_all_udm_event_types: bool = True,
        field_value: Optional[str] = None,
        value_type: Optional[str] = None,
    ) -> EntitySummaryResult:
        """Executes :summarizeEntity and returns structured EntitySummaryResult.

        Look up by ``entity_id``, or by ``field_value`` (+ optional ``value_type``;
        detected when omitted, e.g. an IP maps to ASSET_IP_ADDRESS).

        ``return_prevalence=None`` (default) requests prevalence only where the API
        supports it: domain and hash values. By ``entity_id`` the type is unknown
        up front, so prevalence is off unless requested explicitly.
        """
        if not entity_id and not field_value:
            raise ValueError("summarize_entity needs entity_id or field_value.")
        kwargs: Dict[str, Any] = {}
        vt: Optional[str] = None
        if field_value and not entity_id:
            if value_type:
                vt = normalize_summarize_value_type(value_type)
            else:
                detected = detect_entity(field_value.strip())
                vt = SUMMARIZE_VALUE_TYPES.get(detected.entity_type)
                if not vt:
                    raise ValueError(
                        f"summarizeEntity has no value type for {detected.entity_type.value} "
                        f"'{field_value}'; pass value_type or use entity.search_udm."
                    )
            if return_prevalence is None:
                return_prevalence = vt in PREVALENCE_VALUE_TYPES
            elif return_prevalence and vt in PREVALENCE_UNSUPPORTED_VALUE_TYPES:
                raise ValueError(
                    f"summarizeEntity rejects return_prevalence=True for {vt}; prevalence is "
                    "available for domains and file hashes."
                )
            kwargs = {"field_value": field_value.strip(), "value_type": vt}
        elif return_prevalence is None:
            return_prevalence = False
        raw_res = self.adapter.summarize_entity(
            entity_id=entity_id,
            start_time=start_time,
            end_time=end_time,
            return_alerts=return_alerts,
            return_prevalence=bool(return_prevalence),
            include_all_udm_event_types=include_all_udm_event_types,
            **kwargs,
        )
        res = raw_res if isinstance(raw_res, dict) else {}

        timeline = res.get("timeline", [])
        prevalence = res.get("prevalence")
        prevalence_timeline = res.get("prevalenceResult")
        file_meta = res.get("fileMetadataAndProperties") or res.get("fileMetadata") or {}
        entities = res.get("entities") or []
        entities = [ent for ent in entities if isinstance(ent, dict)] if isinstance(entities, list) else []
        metas = [ent.get("metadata") for ent in entities if isinstance(ent.get("metadata"), dict)]
        entity_type = res.get("entityType") or next((m.get("entityType") for m in metas if m.get("entityType")), "")
        intervals = [m.get("interval") for m in metas if isinstance(m.get("interval"), dict)]
        starts = sorted(str(i["startTime"]) for i in intervals if i.get("startTime"))
        ends = sorted(str(i["endTime"]) for i in intervals if i.get("endTime"))

        return EntitySummaryResult(
            entity_id=entity_id or (field_value or ""),
            entity_type=entity_type,
            timeline=timeline,
            prevalence=prevalence if isinstance(prevalence, dict) else {},
            file_metadata=file_meta if isinstance(file_meta, dict) else {},
            entities=entities,
            raw=res,
            prevalence_timeline=[p for p in prevalence_timeline if isinstance(p, dict)]
            if isinstance(prevalence_timeline, list) else [],
            prevalence_requested=bool(return_prevalence),
            value_type=vt,
            first_seen=starts[0] if starts else None,
            last_seen=ends[-1] if ends else None,
        )


class InvestigateEntityWorkflow:
    """Composed workflow correlating Graph Entities, UDM Events, IoC Intel, and SOAR Cases."""

    def __init__(
        self,
        search_graph_wf: SearchEntityGraphWorkflow,
        search_from_entity_wf: Any,
        search_iocs_wf: SearchEnterpriseIocsWorkflow,
        search_cases_wf: Any,
        summarize_entity_wf: SummarizeEntityWorkflow,
    ):
        self.search_graph_wf = search_graph_wf
        self.search_from_entity_wf = search_from_entity_wf
        self.search_iocs_wf = search_iocs_wf
        self.search_cases_wf = search_cases_wf
        self.summarize_entity_wf = summarize_entity_wf

    def execute(
        self,
        indicator: str,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        max_events: int = 50,
        include_cases: bool = True,
    ) -> EntityInvestigationReport:
        """Executes a full cross-engine investigation of an indicator."""
        detected = detect_entity(indicator)

        now = datetime.now(timezone.utc)
        resolved_end = end_time or now.strftime("%Y-%m-%dT%H:%M:%SZ")
        resolved_start = start_time or (now - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")

        stage_errors: Dict[str, str] = {}
        attempted_stages = 0

        # 1. Search Entity Graph
        graph_events: List[Dict[str, Any]] = []
        attempted_stages += 1
        try:
            session = self.search_graph_wf.execute(
                indicator_or_field=indicator,
                start_time=start_time,
                end_time=end_time,
                receive_limit=max_events,
                batch_size=max_events,
            )
            if getattr(session, "lifecycle", None) == LifecycleState.FAILED:
                session.raise_for_failure()
            graph_events = session.events
        except Exception as exc:
            stage_errors["entity_graph"] = f"{type(exc).__name__}: {exc}"

        # 2. Search Historical UDM Events
        udm_events: List[Dict[str, Any]] = []
        attempted_stages += 1
        try:
            session_udm = self.search_from_entity_wf.execute(
                entity_type=detected.entity_type,
                entity_value=detected.raw_value,
                start_time=resolved_start,
                end_time=resolved_end,
                receive_limit=max_events,
                batch_size=max_events,
            )
            if getattr(session_udm, "lifecycle", None) == LifecycleState.FAILED:
                session_udm.raise_for_failure()
            udm_events = session_udm.events
        except Exception as exc:
            stage_errors["udm_events"] = f"{type(exc).__name__}: {exc}"

        # 3. Search Enterprise IoCs if applicable
        ioc_matches: List[EnterpriseIocMatch] = []
        ioc_value_type = IOC_VALUE_TYPES.get(detected.entity_type)
        if ioc_value_type:
            attempted_stages += 1
            try:
                batch = self.search_iocs_wf.execute(
                    value=detected.raw_value,
                    value_type=ioc_value_type,
                    start_time=start_time,
                    end_time=end_time,
                )
                ioc_matches = batch.matches
            except Exception as exc:
                stage_errors["enterprise_iocs"] = f"{type(exc).__name__}: {exc}"

        # 4. Search Related SOAR Cases
        related_cases: List[Any] = []
        if include_cases and self.search_cases_wf:
            attempted_stages += 1
            try:
                case_batch = self.search_cases_wf.execute(
                    CaseSearchQuery(
                        query_text=CaseSearchPrefix.ENTITY.apply(detected.raw_value),
                        page_size=20,
                    )
                )
                related_cases = case_batch.items
            except Exception as exc:
                stage_errors["related_cases"] = f"{type(exc).__name__}: {exc}"

        # 5. Summarize the entity when the graph search found it. Graph events carry no
        # summarize entity ID (verified live 2026-12-30), so look up by value +
        # FieldAndValue type; types without one (URL, file path, ...) skip this stage.
        entity_summary: Optional[EntitySummaryResult] = None
        summarize_value_type = SUMMARIZE_VALUE_TYPES.get(detected.entity_type)
        if self.summarize_entity_wf and graph_events and summarize_value_type:
            attempted_stages += 1
            try:
                entity_summary = self.summarize_entity_wf.execute(
                    field_value=detected.raw_value,
                    value_type=summarize_value_type,
                    start_time=resolved_start,
                    end_time=resolved_end,
                )
            except Exception as exc:
                stage_errors["entity_summary"] = f"{type(exc).__name__}: {exc}"

        if attempted_stages > 0 and len(stage_errors) >= attempted_stages:
            raise RuntimeError(
                f"Entity investigation for '{detected.raw_value}' failed across all "
                f"{attempted_stages} stages: {stage_errors}"
            )

        return EntityInvestigationReport(
            indicator=detected.raw_value,
            detected_type=detected.entity_type.value,
            category=detected.category.value,
            entity_graph_events_count=len(graph_events),
            udm_events_count=len(udm_events),
            enterprise_iocs_count=len(ioc_matches),
            related_cases_count=len(related_cases),
            graph_events=graph_events,
            udm_events=udm_events,
            ioc_matches=ioc_matches,
            related_cases=related_cases,
            entity_summary=entity_summary,
            partial=bool(stage_errors),
            stage_errors=stage_errors,
        )
