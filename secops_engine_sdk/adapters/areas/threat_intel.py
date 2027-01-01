"""Google SecOps adapter: Emerging Threats (GTI threat collections), coverage details and IOCs.

Public API (``google/cloud/chronicle/v1beta``; ``v1`` also serves these on tenants checked
2027-01-01). Calls use ``v1`` and fall back to ``v1beta`` when ``v1`` answers 404.
All calls here are reads (``iocs:find`` is a read-only POST) except ``runThreatHunt``, which
starts a hunt and creates a SOAR case. Hunts are v1alpha only and need the project number.
"""

from typing import Any, Dict, List, Optional

from secops_engine_sdk.adapters._transport import AdapterTransport, SecOpsApiError

TI_API_VERSIONS = ("v1", "v1beta")


class ThreatIntelApi(AdapterTransport):
    """Threat collections (campaigns, reports, operations), coverage details and IOCs."""

    def _ti_instance(self) -> str:
        return f"projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}"

    def _ti_request(self, method: str, suffix: str, params: Optional[Dict[str, Any]] = None,
                    body: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """``suffix`` is appended to the instance path (starts with ``/`` or ``:``)."""
        last: Optional[SecOpsApiError] = None
        for version in TI_API_VERSIONS:
            try:
                res = self._request(method, f"/{version}/{self._ti_instance()}{suffix}", params=params, body=body)
            except SecOpsApiError as exc:
                if exc.status == 404 and version != TI_API_VERSIONS[-1]:
                    last = exc
                    continue
                raise
            return res if isinstance(res, dict) else {}
        raise last if last else RuntimeError("no API version answered")

    def list_threat_collections(self, page_size: int = 40, page_token: Optional[str] = None,
                                filter_str: Optional[str] = None, order_by: Optional[str] = None) -> Dict[str, Any]:
        params: Dict[str, Any] = {"pageSize": max(1, min(int(page_size), 40))}
        if page_token:
            params["pageToken"] = page_token
        if filter_str:
            params["filter"] = filter_str
        if order_by:
            params["orderBy"] = order_by
        return self._ti_request("GET", "/threatCollections", params=params)

    def get_threat_collection(self, collection_id: str) -> Dict[str, Any]:
        return self._ti_request("GET", f"/threatCollections/{collection_id}")

    def get_threat_collection_filter_set(self) -> Dict[str, Any]:
        return self._ti_request("GET", "/threatCollectionFilterSet")

    def fetch_ioc_match_metadata(self, gti_ids: List[str]) -> Dict[str, Any]:
        return self._ti_request("GET", "/threatCollections:fetchIocMatchMetadata",
                                params={"threatCollections": list(gti_ids)})

    def fetch_threat_collection_entity_metadata(self, collection_id: str, page_size: int = 1000,
                                                page_token: Optional[str] = None) -> Dict[str, Any]:
        params: Dict[str, Any] = {"pageSize": max(1, min(int(page_size), 1000))}
        if page_token:
            params["pageToken"] = page_token
        return self._ti_request("GET", f"/threatCollections/{collection_id}:fetchEntityMetadata", params=params)

    def fetch_related_threat_collections(self, collection_type: str, ioc: Optional[str] = None,
                                         ioc_association: Optional[str] = None,
                                         threat_collection: Optional[str] = None,
                                         page_size: int = 40) -> Dict[str, Any]:
        params: Dict[str, Any] = {"threatCollectionType": collection_type, "pageSize": max(1, min(int(page_size), 40))}
        inst = self._ti_instance()
        if ioc:
            params["ioc"] = f"{inst}/iocs/{ioc}"
        elif ioc_association:
            params["iocAssociation"] = f"{inst}/iocAssociations/{ioc_association}"
        elif threat_collection:
            params["threatCollection"] = f"{inst}/threatCollections/{threat_collection}"
        else:
            raise ValueError("fetch_related_threat_collections needs ioc, ioc_association or threat_collection.")
        return self._ti_request("GET", "/threatCollections:fetchRelated", params=params)

    def list_coverage_details(self, gti_id: str, page_size: int = 1000,
                              page_token: Optional[str] = None) -> Dict[str, Any]:
        """Coverage for one collection. The filter must be the bare GTI ID, quoted (verified
        live: the full resource name quoted returns nothing; the bare ID unquoted is a 400)."""
        params: Dict[str, Any] = {"pageSize": max(1, min(int(page_size), 1000)),
                                  "filter": f'threat_collection:"{gti_id}"'}
        if page_token:
            params["pageToken"] = page_token
        return self._ti_request("GET", "/coverageDetails", params=params)

    def find_iocs(self, field_and_values: List[Dict[str, str]]) -> Dict[str, Any]:
        """``iocs:find`` (read-only POST, at most 1000 values; results are NOT in request order)."""
        return self._ti_request("POST", "/iocs:find", body={"fieldAndValue": list(field_and_values)})

    def get_ioc(self, ioc_id: str) -> Dict[str, Any]:
        return self._ti_request("GET", f"/iocs/{ioc_id}")

    def get_ioc_association(self, association_id: str) -> Dict[str, Any]:
        return self._ti_request("GET", f"/iocAssociations/{association_id}")

    # -- threat hunts (v1alpha only; the project number is required) -------------

    def _alpha_instance(self) -> str:
        return f"projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}"

    def run_threat_hunt(self, body: Dict[str, Any]) -> Dict[str, Any]:
        """Starts a hunt (``:runThreatHunt``); returns the long-running operation. Creates a case."""
        res = self._request("POST", f"/v1alpha/{self._alpha_instance()}:runThreatHunt", body=body)
        return res if isinstance(res, dict) else {}

    def get_threat_hunt_operation(self, operation_id: str) -> Dict[str, Any]:
        """The hunt's operation by ID (``th-<n>``)."""
        op = self._encode_segment(operation_id, "operation_id")
        res = self._request("GET", f"/v1alpha/{self._alpha_instance()}/operations/{op}")
        return res if isinstance(res, dict) else {}
