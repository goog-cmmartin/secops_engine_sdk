"""Google SecOps adapter: Feeds, log processing pipelines, log types, parsers, extensions."""

import base64
from typing import Any, Dict, Optional


from secops_engine_sdk.engine.config import SecOpsConfigurationError
from secops_engine_sdk.adapters._transport import (
    AdapterTransport,
    SecOpsApiError,
)


class IngestionApi(AdapterTransport):
    """Feeds, log processing pipelines, log types, parsers, extensions."""

    def list_feeds(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists push and pull log ingestion feeds."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/feeds"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def get_feed(self, feed_id: str) -> Dict[str, Any]:
        """Retrieves full configuration details for a specific ingestion feed."""
        clean_id = self._encode_segment(feed_id, "feed_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/feeds/{clean_id}"
        return self._request("GET", path)

    def list_log_processing_pipelines(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists Data Processing Pipelines."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/logProcessingPipelines"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def get_log_processing_pipeline(self, pipeline_id: str) -> Dict[str, Any]:
        """Retrieves full configuration and transforms for a Data Processing Pipeline."""
        clean_id = self._encode_segment(pipeline_id, "pipeline_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/logProcessingPipelines/{clean_id}"
        return self._request("GET", path)

    def list_feed_source_type_schemas(
        self,
        page_size: int = 1000,
    ) -> Dict[str, Any]:
        """Lists all supported feed source types and metadata."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/feedSourceTypeSchemas"
        params = {"pageSize": page_size}
        return self._request("GET", path, params=params)

    def list_feed_log_type_schemas(
        self,
        feed_source_type: str,
        page_size: int = 100,
        page_token: Optional[str] = None,
        omit_details_fields: bool = True,
    ) -> Dict[str, Any]:
        """Lists log type schemas for a feed source type, with lean payload handling."""
        clean_source = self._encode_segment(feed_source_type, "feed_source_type")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/feedSourceTypeSchemas/{clean_source}/logTypeSchemas"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        res = self._request("GET", path, params=params)
        if omit_details_fields and "logTypeSchemas" in res:
            for item in res["logTypeSchemas"]:
                if "detailsFieldSchemas" in item:
                    item["detailsFieldSchemasCount"] = len(item["detailsFieldSchemas"])
                    del item["detailsFieldSchemas"]
        return res

    # --------------------------------------------------------------------------
    # Milestone 5.11: SIEM Settings - Parsers, Log Types, Extensions & Settings
    # --------------------------------------------------------------------------

    def list_log_types(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists supported ingestion log types cataloged in Google SecOps."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/logTypes"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def list_parsers(
        self,
        log_type: str = "-",
        view: str = "BASIC_VIEW",
        page_size: int = 1000,
        filter_expr: str = "",
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists parsers across all log types or for a specific log type."""
        clean_lt = self._encode_segment(log_type, "log_type", allow_wildcard=True)
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/logTypes/{clean_lt}/parsers"
        params: Dict[str, Any] = {
            "pageSize": page_size,
            "view": view,
        }
        if filter_expr:
            params["filter"] = filter_expr
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def get_parser(
        self,
        log_type: str,
        parser_id: str,
        view: str = "FULL_VIEW",
    ) -> Dict[str, Any]:
        """Retrieves a single parser with full CBN configuration."""
        raw_lt = self._validate_segment(log_type, "log_type")
        raw_id = self._validate_segment(parser_id, "parser_id")
        clean_lt = self._encode_segment(log_type, "log_type")
        clean_id = self._encode_segment(parser_id, "parser_id")
        # First attempt direct GET if parser resource endpoint is available
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/logTypes/{clean_lt}/parsers/{clean_id}"
        try:
            return self._request("GET", path, params={"view": view})
        except SecOpsConfigurationError:
            raise
        except SecOpsApiError as e:
            if e.status not in (400, 404, 405, 501):
                raise
            # Fallback to paginated list with FULL_VIEW and exact resource ID segment match
            tok: Optional[str] = None
            seen_toks: set[str] = set()
            for _ in range(50):
                res = self.list_parsers(log_type=raw_lt, view=view, page_size=1000, page_token=tok)
                for p in res.get("parsers", []) or []:
                    p_name = str(p.get("name", "") or "")
                    if p_name == raw_id or p_name.split("/")[-1] == raw_id:
                        return p
                nxt = str(res.get("nextPageToken") or "").strip() if isinstance(res, dict) else ""
                if not nxt or nxt in seen_toks:
                    break
                seen_toks.add(nxt)
                tok = nxt
            raise ValueError(f"Parser '{raw_id}' not found for log type '{raw_lt}'") from e

    def run_parser(
        self,
        log_type: str,
        parser_cbn_b64: str,
        raw_log_text: str,
    ) -> Dict[str, Any]:
        """Runs a Logstash CBN parser configuration against a raw log string via :runParser API."""
        clean_lt = self._encode_segment(log_type, "log_type")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/logTypes/{clean_lt}:runParser"
        log_b64 = base64.b64encode(raw_log_text.encode("utf-8")).decode("utf-8")
        body = {
            "parser": {
                "cbn": parser_cbn_b64,
            },
            "log": log_b64,
        }
        return self._request("POST", path, body=body)

    # -------------------------------------------------------------------------
    # Parser lifecycle writes (verified live 2026-12-30 on CUSTOM_CSV_LOG and BRO_JSON)
    # -------------------------------------------------------------------------

    def _parser_collection_path(self, log_type: str) -> str:
        clean_lt = self._encode_segment(log_type, "log_type")
        return (
            f"/v1alpha/projects/{self.project_number}/locations/{self.location}"
            f"/instances/{self.customer_id}/logTypes/{clean_lt}/parsers"
        )

    def create_parser(self, log_type: str, cbn_b64: str, validated_on_empty_logs: bool = True) -> Dict[str, Any]:
        """Creates a custom parser (INACTIVE, validationStage NEW; validation runs async)."""
        body = {"cbn": cbn_b64, "validated_on_empty_logs": bool(validated_on_empty_logs)}
        res = self._request("POST", self._parser_collection_path(log_type), body=body)
        return self._expect_dict(res, "create_parser")

    def copy_parser(self, log_type: str, parser_id: str) -> Dict[str, Any]:
        """Copies a prebuilt parser into a custom one. The copy is created ACTIVE."""
        clean_id = self._encode_segment(parser_id, "parser_id")
        res = self._request("POST", f"{self._parser_collection_path(log_type)}/{clean_id}:copy", body={})
        return self._expect_dict(res, "copy_parser")

    def activate_parser(self, log_type: str, parser_id: str) -> Dict[str, Any]:
        """Activates a parser; the previously active custom parser is deactivated by the server."""
        clean_id = self._encode_segment(parser_id, "parser_id")
        res = self._request("POST", f"{self._parser_collection_path(log_type)}/{clean_id}:activate", body={})
        return res if isinstance(res, dict) else {}

    def deactivate_parser(self, log_type: str, parser_id: str) -> Dict[str, Any]:
        """Deactivates an ACTIVE parser (400 "Precondition check failed" if it is not active)."""
        clean_id = self._encode_segment(parser_id, "parser_id")
        res = self._request("POST", f"{self._parser_collection_path(log_type)}/{clean_id}:deactivate", body={})
        return res if isinstance(res, dict) else {}

    def delete_parser(self, log_type: str, parser_id: str, force: bool = False) -> Dict[str, Any]:
        """Deletes a parser; an ACTIVE parser needs ``force=True`` (else an opaque 400)."""
        clean_id = self._encode_segment(parser_id, "parser_id")
        params = {"force": "true"} if force else None
        res = self._request("DELETE", f"{self._parser_collection_path(log_type)}/{clean_id}", params=params)
        return res if isinstance(res, dict) else {}

    def get_parser_validation_report(self, report_name: str) -> Dict[str, Any]:
        """Fetches a parser validation report by resource name (``.../validationReports/<id>``)."""
        name = str(report_name or "").strip().lstrip("/")
        if (not name.startswith("projects/") or "/parsers/" not in name or "/validationReports/" not in name
                or ".." in name or "?" in name or "#" in name):
            raise ValueError(f"Invalid validation report name: {report_name!r}")
        res = self._request("GET", f"/v1alpha/{name}")
        return self._expect_dict(res, "get_parser_validation_report")

    def list_parser_extensions(
        self,
        log_type: str = "-",
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists parser extensions across all log types or for a specific log type."""
        clean_lt = self._encode_segment(log_type, "log_type", allow_wildcard=True)
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/logTypes/{clean_lt}/parserExtensions"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def get_parser_extension(
        self,
        log_type: str,
        extension_id: str,
    ) -> Dict[str, Any]:
        """Retrieves detailed configuration for a parser extension."""
        clean_lt = self._validate_segment(log_type, "log_type")
        clean_id = self._validate_segment(extension_id, "extension_id")
        raw_lt = self._encode_segment(log_type, "log_type")
        raw_ext = self._encode_segment(extension_id, "extension_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/logTypes/{raw_lt}/parserExtensions/{raw_ext}"
        try:
            return self._expect_dict(self._request("GET", path), "get_parser_extension")
        except SecOpsApiError as e:
            if e.status not in (400, 404, 405, 501):
                raise
        tok: Optional[str] = None
        seen_toks: set[str] = set()
        for _ in range(50):
            res = self.list_parser_extensions(log_type=clean_lt, page_size=1000, page_token=tok)
            for ext in res.get("parserExtensions", []) or []:
                ext_name = str(ext.get("name", "") or "")
                if ext_name == clean_id or ext_name.split("/")[-1] == clean_id:
                    return ext
            nxt = str(res.get("nextPageToken") or "").strip() if isinstance(res, dict) else ""
            if not nxt or nxt in seen_toks:
                break
            seen_toks.add(nxt)
            tok = nxt
        raise ValueError(f"Parser extension '{clean_id}' not found for log type '{clean_lt}'")

    def get_log_type_setting(
        self,
        log_type: str,
    ) -> Dict[str, Any]:
        """Retrieves autonomous parsing extraction settings for a specific log type."""
        clean_lt = self._encode_segment(log_type, "log_type")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/logTypes/{clean_lt}/logTypeSetting"
        return self._request("GET", path)
