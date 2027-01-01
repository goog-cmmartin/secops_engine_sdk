"""Offline tests for Emerging Threats reads, built from live gus-sdl shapes (2027-01-01)."""

import json
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

from secops_engine_sdk.adapters._transport import SecOpsApiError, _extract_error_message
from secops_engine_sdk.adapters.areas.threat_intel import ThreatIntelApi
from secops_engine_sdk.engine.workflows.threat_intel import ThreatIntelWorkflows, detect_ioc_value_type, parse_collection

CID = "campaign--28951991-2d19-567e-92fa-253ab903200c"
OTHER = "campaign--2ffc5f0c-3539-59ef-b61e-540df8ab2aee"
MD5 = "1fdb1dd742674d3939f636c3fc4b761f"
FILTER_SET = {"filters": [
    {"displayName": "Targeted Industries", "options": [
        {"displayName": "Financial Services", "filterKey": "targeted_industry", "value": "Financial Services"},
        {"displayName": "Retail", "filterKey": "targeted_industry", "value": "Retail"}]},
    {"displayName": "Targeted Regions", "options": [
        {"displayName": "Asia", "filterKey": "targeted_region", "value": "Asia",
         "options": [{"displayName": "Singapore", "filterKey": "targeted_region", "value": "SG"}]}]},
    {"displayName": "Has IOC Matches", "options": [{"displayName": "True", "filterKey": "has_ioc_matches", "value": "true"}]},
    {"displayName": "Object Types", "options": [{"displayName": "Report", "filterKey": "collection_type", "value": "report"}]},
]}


def _col(gti, alias=None, updated=None, created=None):
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    now = datetime.now(timezone.utc)
    return {"name": f"projects/p/locations/us/instances/i/threatCollections/{gti}", "displayName": f"n {gti}",
            "threatCollectionType": "CAMPAIGN", "altNames": [alias] if alias else [],
            "createTime": (created or now).strftime(fmt), "updateTime": (updated or now).strftime(fmt)}


def _wf(adapter=None, rule_lookup=None):
    ad = adapter or MagicMock()
    ad.get_threat_collection_filter_set.return_value = FILTER_SET
    return ThreatIntelWorkflows(ad, get_curated_rule=rule_lookup), ad


class Filters(unittest.TestCase):
    def test_filter_is_built_from_the_filter_set(self) -> None:
        wf, _ = _wf()
        flt = wf.build_filter(text='Go"Potato', has_tenant_matches=True,
                              industries=["financial services", "Retail"], regions=["Singapore"], types=["report"])
        self.assertEqual(flt, '(targeted_industry:"Financial Services" OR targeted_industry:"Retail") AND '
                              'targeted_region:"SG" AND collection_type:"report" AND has_ioc_matches:true AND '
                              '"Go\\"Potato"')

    def test_unknown_value_raises_instead_of_being_ignored(self) -> None:
        wf, _ = _wf()
        with self.assertRaises(ValueError):
            wf.build_filter(industries=["Finance"])
        with self.assertRaises(ValueError):
            wf.build_filter(colour=["red"])


class Listing(unittest.TestCase):
    def test_stops_at_created_cutoff_and_ignores_update_time(self) -> None:
        now = datetime.now(timezone.utc)
        # Newest created first (the API's fixed order); update times are all recent and must not matter.
        pages = [{"threatCollections": [_col(f"campaign--{i:08d}-0000-0000-0000-000000000000",
                                             created=now - timedelta(days=i, hours=1), updated=now)
                                        for i in range(0, 40)], "nextPageToken": "t2"},
                 {"threatCollections": [_col("campaign--99999999-0000-0000-0000-000000000000", created=now - timedelta(days=60))]}]
        wf, ad = _wf()
        ad.list_threat_collections.side_effect = pages
        batch = wf.list_collections(max_results=600, created_within_days=10)
        self.assertEqual(len(batch.collections), 10)  # created 0..9 days (+1h) ago; day 10 is past the cutoff
        self.assertEqual(ad.list_threat_collections.call_count, 1)
        self.assertNotIn("order_by", ad.list_threat_collections.call_args.kwargs)  # ignored by the API

    def test_all_types_requested_when_none_given(self) -> None:
        # An empty filter returns campaigns only, so the types are always named.
        wf, ad = _wf()
        ad.list_threat_collections.return_value = {"threatCollections": []}
        wf.list_collections()
        self.assertEqual(ad.list_threat_collections.call_args.kwargs["filter_str"], 'collection_type:"report"')

    def test_missing_type_is_an_operation(self) -> None:
        raw = _col("campaign--00000000-0000-0000-0000-000000000001", "OP.26.3375")
        del raw["threatCollectionType"]
        self.assertEqual(parse_collection(raw).collection_type, "OPERATION")

    def test_alias_resolves_to_gti_id(self) -> None:
        wf, ad = _wf()
        ad.list_threat_collections.return_value = {"threatCollections": [_col(OTHER, "CAMP.26.2"), _col(CID, "CAMP.26.273")]}
        self.assertEqual(wf.resolve_id("camp.26.273"), CID)
        self.assertEqual(ad.list_threat_collections.call_args.kwargs["filter_str"], '"camp.26.273"')
        self.assertEqual(wf.resolve_id(f"projects/p/x/threatCollections/{CID}"), CID)
        ad.list_threat_collections.return_value = {"threatCollections": []}
        with self.assertRaises(ValueError):
            wf.resolve_id("CAMP.00.000")


class Impact(unittest.TestCase):
    def test_counts_and_affected_entities(self) -> None:
        wf, ad = _wf()
        ad.fetch_ioc_match_metadata.return_value = {"iocMatchMetadata": [
            {"threatCollection": CID, "iocMatchesCount": 1}, {"threatCollection": OTHER}]}
        ad.fetch_threat_collection_entity_metadata.return_value = {"totalSize": 1, "entityMetadata": [{
            "entity": {"metadata": {"entityType": "ASSET", "eventMetadata": {"baseLabels": {"logTypes": ["BRO_JSON"]}}},
                       "entity": {"asset": {"ip": ["222.84.227.219"]}},
                       "riskScore": {"riskScore": 95, "detectionsCount": 1, "detailUri": "https://x/risk"}},
            "references": [{"ioc": f"projects/p/iocs/GTI~IOC_TYPE_FILE_HASH_MD5~{MD5}"}]}]}
        impacts = wf.tenant_impact([CID, OTHER])
        self.assertEqual([i.ioc_matches for i in impacts], [1, 0])
        ent = impacts[0].affected_entities[0]
        self.assertEqual((ent.indicators, ent.risk_score, ent.log_types), ({"ip": ["222.84.227.219"]}, 95, ["BRO_JSON"]))
        self.assertEqual(ent.matched_iocs, [f"GTI~IOC_TYPE_FILE_HASH_MD5~{MD5}"])
        ad.fetch_threat_collection_entity_metadata.assert_called_once()  # only the matched collection

    def test_match_metadata_is_batched_by_200(self) -> None:
        wf, ad = _wf()
        ad.fetch_ioc_match_metadata.return_value = {"iocMatchMetadata": []}
        wf.tenant_impact([f"campaign--{i:08d}-0000-0000-0000-000000000000" for i in range(450)])
        self.assertEqual([len(c.args[0]) for c in ad.fetch_ioc_match_metadata.call_args_list], [200, 200, 50])


class Coverage(unittest.TestCase):
    def test_rules_resolved_with_tactics(self) -> None:
        detail = MagicMock()
        detail.rule.title, detail.rule.severity = "Encoded Powershell Commands", "HIGH"
        detail.tactics = [MagicMock(display_name="Execution")]
        detail.techniques = [MagicMock(id="T1059.001", display_name="PowerShell")]
        wf, ad = _wf(rule_lookup=lambda rid: detail)
        ad.list_coverage_details.return_value = {"coverageDetails": [{"rule": "projects/p/rules/ur_1"}, {"rule": "projects/p/rules/ur_2"}]}
        cov = wf.coverage(CID)
        ad.list_coverage_details.assert_called_once_with(CID, page_token=None)
        self.assertEqual([(r.rule_id, r.title, r.tactics) for r in cov.rules],
                         [("ur_1", "Encoded Powershell Commands", ["Execution"]), ("ur_2", "Encoded Powershell Commands", ["Execution"])])


class Iocs(unittest.TestCase):
    def test_types_and_order_insensitive_matching(self) -> None:
        self.assertEqual([detect_ioc_value_type(v) for v in (MD5, "a" * 40, "b" * 64, "10.0.0.1", "evil.example", "x y")],
                         ["HASH_MD5", "HASH_SHA1", "HASH_SHA256", "RESOLVED_IP_ADDRESS", "DOMAIN_NAME", None])
        wf, ad = _wf()
        ad.find_iocs.return_value = {"iocs": [{}, {"name": "projects/p/iocs/GTI~D~google.com", "iocType": "DOMAIN",
                                                    "artifactIndicator": {"domain": "google.com"}},
                                              {"name": f"projects/p/iocs/GTI~M~{MD5}", "iocType": "FILE_HASH_MD5",
                                               "artifactIndicator": {"hashMd5": MD5}, "associations": [{}, {}]}]}
        res = wf.find_iocs([MD5, "222.84.227.219", "google.com", "not an ioc"])
        self.assertEqual(sorted(res.found), sorted([MD5, "google.com"]))
        self.assertEqual(res.not_found, ["222.84.227.219"])
        self.assertIn("not an ioc", res.unsupported)
        self.assertEqual(len(res.found[MD5].associations), 2)


class Transport(unittest.TestCase):
    def test_error_details_carry_the_cause(self) -> None:
        body = json.dumps({"error": {"code": 400, "message": "Request contains an invalid argument.", "details": [
            {"@type": "type.googleapis.com/google.rpc.DebugInfo",
             "detail": "[ORIGINAL ERROR] generic::invalid_argument: environment is required: invalid argument"}]}})
        msg = _extract_error_message(body)
        self.assertTrue(msg.startswith("Request contains an invalid argument."))
        self.assertIn("environment is required", msg)

    def test_v1_404_falls_back_to_v1beta(self) -> None:
        api = ThreatIntelApi.__new__(ThreatIntelApi)
        api.project_id, api.location, api.customer_id = "p", "us", "c"
        calls = []

        def fake(method, path, params=None, body=None):
            calls.append(path.split("/")[1])
            if path.startswith("/v1/"):
                raise SecOpsApiError(404, "not found")
            return {"threatCollections": []}

        api._request = fake
        self.assertEqual(api.list_threat_collections(), {"threatCollections": []})
        self.assertEqual(calls, ["v1", "v1beta"])


if __name__ == "__main__":
    unittest.main()
