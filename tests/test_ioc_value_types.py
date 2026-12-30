"""ioc.search_enterprise value types: detected and explicit types map to the
FieldAndValue values legacySearchEnterpriseWideIoCs accepts (verified live 2026-12-30);
emails, usernames and URLs raise before any call; entity.investigate skips the IoC
stage for them instead of recording a 400."""

import unittest
from typing import Any, Dict, List
from unittest.mock import MagicMock

from secops_engine_sdk.engine.domain import EntitySummaryResult
from secops_engine_sdk.engine.workflows.entity_search import (
    IOC_VALUE_TYPES,
    InvestigateEntityWorkflow,
    SearchEnterpriseIocsWorkflow,
)

SHA256 = "9a8e9d587b570d4074f1c8317b163aa8d0c566efd88f294d9d85bc7776352a28"


class _Adapter:
    def __init__(self) -> None:
        self.calls: List[Dict[str, Any]] = []

    def search_enterprise_iocs(self, **kwargs: Any) -> Dict[str, Any]:
        self.calls.append(kwargs)
        return {"matches": []}


def _search(value: str, **kwargs: Any) -> Dict[str, Any]:
    adapter = _Adapter()
    SearchEnterpriseIocsWorkflow(adapter).execute(value, **kwargs)
    return adapter.calls[-1]


class DetectedValueTypes(unittest.TestCase):
    def test_supported_types(self) -> None:
        cases = {
            "80.66.88.146": "ASSET_IP_ADDRESS",
            "webcindario.com": "DOMAIN_NAME",
            "d41d8cd98f00b204e9800998ecf8427e": "HASH_MD5",
            "da39a3ee5e6b4b0d3255bfef95601890afd80709": "HASH_SHA1",
            SHA256: "HASH_SHA256",
            "00:11:22:33:44:55": "MAC",  # detector's MAC_ADDRESS is rejected by the API
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(_search(value)["value_type"], expected)

    def test_unsupported_detected_types_raise_before_any_call(self) -> None:
        for value in ("mahan.a@bank.example.com", "https://example.com/a.exe"):
            adapter = _Adapter()
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "does not map"):
                SearchEnterpriseIocsWorkflow(adapter).execute(value)
            self.assertEqual(adapter.calls, [])

    def test_supported_set_has_no_iocs_only_names(self) -> None:
        values = set(IOC_VALUE_TYPES.values())
        self.assertFalse(values & {"EMAIL_ADDRESS", "USER_ID", "MAC_ADDRESS", "URL", "EMAIL", "USERNAME"})


class ExplicitValueTypes(unittest.TestCase):
    def test_aliases_normalized(self) -> None:
        for alias, expected in (("MAC_ADDRESS", "MAC"), ("ip", "ASSET_IP_ADDRESS"), ("domain", "DOMAIN_NAME"),
                                ("HOSTNAME", "HOSTNAME")):
            with self.subTest(alias=alias):
                self.assertEqual(_search("x", value_type=alias)["value_type"], expected)

    def test_unsupported_explicit_types_raise(self) -> None:
        for value_type in ("EMAIL", "EMAIL_ADDRESS", "USERNAME", "USER_ID", "URL"):
            adapter = _Adapter()
            with self.subTest(value_type=value_type), self.assertRaisesRegex(ValueError, "does not support"):
                SearchEnterpriseIocsWorkflow(adapter).execute("x", value_type=value_type)
            self.assertEqual(adapter.calls, [])


class InvestigateIocStage(unittest.TestCase):
    def _investigate(self, indicator: str):
        graph = MagicMock()
        graph.execute.return_value = MagicMock(events=[], received_count=0, error=None)
        iocs = MagicMock()
        iocs.execute.return_value = MagicMock(matches=[])
        wf = InvestigateEntityWorkflow(graph, MagicMock(), iocs, None, MagicMock(spec=["execute"]))
        wf.summarize_entity_wf.execute.return_value = EntitySummaryResult(entity_id=indicator)
        return wf.execute(indicator, include_cases=False), iocs

    def test_email_skips_ioc_stage_without_error(self) -> None:
        report, iocs = self._investigate("mahan.a@bank.example.com")
        iocs.execute.assert_not_called()
        self.assertNotIn("enterprise_iocs", report.stage_errors)

    def test_mac_and_ip_use_api_value_types(self) -> None:
        for indicator, expected in (("00:11:22:33:44:55", "MAC"), ("80.66.88.146", "ASSET_IP_ADDRESS")):
            with self.subTest(indicator=indicator):
                _, iocs = self._investigate(indicator)
                self.assertEqual(iocs.execute.call_args.kwargs["value_type"], expected)


if __name__ == "__main__":
    unittest.main()
