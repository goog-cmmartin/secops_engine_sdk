"""Alert enrichment (alert.enrichment_actions.list, alert.enrich): catalog parsing, pre-call checks
(catalog membership, entities in the alert, entity types, parameters, confirm), canonical
entity identifiers, result parsing (prefix stripping, truncated resultJson), adapter requests,
capability metadata and CLI. The fake models responses verified live 2026-12-31."""

import argparse
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch

from secops_engine_sdk.adapters import GoogleSecOpsAdapter
from secops_engine_sdk.engine.domain import EnrichmentActionResult, EnrichmentRunResult
from secops_engine_sdk.engine.workflows.alert_enrichment import (
    ListEnrichmentActionsWorkflow,
    RunEnrichmentActionsWorkflow,
    parse_enrichment_catalog,
)

DE = "de_99e27d2b-55ef-bb89-0aa3-41e94acb330c"
SOAR_ID = "VSSADMIN_GCHRONICLE_DE_99E27D2B-55EF-BB89-0AA3-41E94ACB330C__GCTI_FINDING"
ALL_TYPES = ["ADDRESS", "FILEHASH", "FILENAME", "HOSTNAME", "USERUNIQNAME"]
CATALOG = {"integrations": [
    {"integration": "Enrichment", "integrationInstance": "guid-enr", "displayName": "Enrichment", "actions": [
        {"displayName": "Whois", "entityTypes": ALL_TYPES, "description": "Whois lookup",
         "parameters": [{"name": "Create Entities", "type": "Boolean", "defaultValue": "true"},
                        {"name": "Domain Age Threshold", "type": "String"}]},
        {"displayName": "Enrich Entity From JSON", "entityTypes": ALL_TYPES,
         "parameters": [{"name": "Enrichment JSON", "mandatory": True},
                        {"name": "Separator", "mandatory": True, "defaultValue": "."}]}]},
    {"integration": "Tools", "integrationInstance": "guid-tools", "displayName": "Tools", "actions": [
        {"displayName": "Get Siemplify Users", "parameters": [{"name": "Hide Disabled Users", "type": "Boolean",
                                                               "defaultValue": "true"}]}]},
    {"integration": "EmailUtilities", "integrationInstance": "guid-email", "actions": [
        {"displayName": "Analyze Headers", "entityTypes": ["DOMAIN", "FILENAME"],
         "parameters": [{"name": "Headers JSON", "mandatory": True, "defaultValue": "{}"}]}]},
]}
ALERT_DATA = {"entities": [{"entityType": "HOSTNAME", "entityId": "CYM-HQ-DC01.CORP.CYMBALGROUP.COM"},
                           {"entityType": "USERUNIQNAME", "entityId": "DANI.H"}]}


class FakeAdapter:
    def __init__(self, results: Optional[List[Dict[str, Any]]] = None) -> None:
        self.calls: List[tuple] = []
        self.results = results

    def fetch_enrichment_actions(self, alert_id, view=None):
        self.calls.append(("catalog", alert_id))
        return CATALOG

    def fetch_enrichment_alert_data(self, alert_id):
        self.calls.append(("alert_data", alert_id))
        return ALERT_DATA

    def execute_enrichment_actions(self, alert_id, actions):
        self.calls.append(("execute", alert_id, actions))
        if self.results is not None:
            return {"executionTimeSeconds": 1.0, "results": self.results}
        return {"executionTimeSeconds": 1.1, "results": [
            {"integration": a["integration"], "displayName": f"{a['integration']}_{a['displayName']}",
             "entityId": (a["targetEntities"] or [""])[0], "message": "ok", "status": "COMPLETED",
             "resultValue": "true", "resultJson": json.dumps({"JsonResult": {"RawJson": "[]"}}),
             "resultEntitiesDelta": "[]", "actionResultId": "1"} for a in actions]}


def _executed(ad: FakeAdapter) -> List[Dict[str, Any]]:
    return [c for c in ad.calls if c[0] == "execute"][0][2]


class Catalog(unittest.TestCase):
    def test_parse_and_find(self) -> None:
        cat = parse_enrichment_catalog(DE, CATALOG)
        self.assertEqual(len(cat.actions), 4)
        whois = cat.find("enrichment", "WHOIS")
        self.assertEqual((whois.integration_instance, whois.entity_types, whois.parameters[0].default_value),
                         ("guid-enr", ALL_TYPES, "true"))
        self.assertIsNone(cat.find("Tools", "Get Siemplify Users").entity_types)
        self.assertIsNone(cat.find("Enrichment", "Mark Entity as Suspicious"))

    def test_workflow_resolves_soar_identifier(self) -> None:
        ad = FakeAdapter()
        cat = ListEnrichmentActionsWorkflow(ad).execute(SOAR_ID)
        self.assertEqual((cat.alert_id, ad.calls), (DE, [("catalog", DE)]))


class RunChecks(unittest.TestCase):
    def _raises(self, spec: Dict[str, Any], text: str, confirm: bool = True) -> FakeAdapter:
        ad = FakeAdapter()
        with self.assertRaises(ValueError) as ctx:
            RunEnrichmentActionsWorkflow(ad).execute(DE, [spec], confirm=confirm)
        self.assertIn(text, str(ctx.exception))
        self.assertFalse([c for c in ad.calls if c[0] == "execute"])
        return ad

    def test_confirm_required_before_any_call(self) -> None:
        ad = self._raises({"integration": "Tools", "action": "Get Siemplify Users"}, "confirm=True", confirm=False)
        self.assertEqual(ad.calls, [])

    def test_guards(self) -> None:
        cases = [
            ({"integration": "Enrichment", "action": "Mark Entity as Suspicious"}, "Available: Enrichment/Whois"),
            ({"action": "Whois"}, "needs 'integration' and 'action'"),
            ({"integration": "Enrichment", "action": "Whois"}, "needs target entities"),
            ({"integration": "Tools", "action": "Get Siemplify Users", "entities": ["DANI.H"]}, "takes no target entities"),
            ({"integration": "Enrichment", "action": "Whois", "entities": ["example.com"]}, "is not in alert"),
            ({"integration": "EmailUtilities", "action": "Analyze Headers", "entities": ["DANI.H"]},
             "is USERUNIQNAME; Analyze Headers supports DOMAIN, FILENAME"),
            ({"integration": "Tools", "action": "Get Siemplify Users", "parameters": {"Bogus": "1"}}, "unknown parameters"),
            ({"integration": "Enrichment", "action": "Enrich Entity From JSON", "entities": ["DANI.H"]},
             "missing mandatory parameters ['Enrichment JSON']"),
        ]
        for spec, text in cases:
            with self.subTest(spec=spec):
                self._raises(spec, text)
        with self.assertRaises(ValueError):
            RunEnrichmentActionsWorkflow(FakeAdapter()).execute(DE, [], confirm=True)

    def test_request_built_from_catalog_with_canonical_entities(self) -> None:
        ad = FakeAdapter()
        res = RunEnrichmentActionsWorkflow(ad).execute(SOAR_ID, [
            {"integration": "enrichment", "action": "whois", "entities": ["cym-hq-dc01.corp.cymbalgroup.com"],
             "parameters": {"Create Entities": False}},
            {"integration": "Tools", "action": "Get Siemplify Users", "parameters": {"Hide Disabled Users": True}},
        ], confirm=True)
        self.assertEqual(_executed(ad), [
            {"integration": "Enrichment", "displayName": "Whois", "integrationInstance": "guid-enr",
             "targetEntities": ["CYM-HQ-DC01.CORP.CYMBALGROUP.COM"], "parameters": {"Create Entities": "false"}},
            {"integration": "Tools", "displayName": "Get Siemplify Users", "integrationInstance": "guid-tools",
             "targetEntities": [], "parameters": {"Hide Disabled Users": "true"}},
        ])
        self.assertIsInstance(res, EnrichmentRunResult)
        self.assertEqual([(r.action, r.status) for r in res.results], [("Whois", "COMPLETED"),
                                                                       ("Get Siemplify Users", "COMPLETED")])
        self.assertEqual((res.warnings, res.faulted), ([], []))
        self.assertEqual([c[0] for c in ad.calls].count("alert_data"), 1)

    def test_mandatory_with_default_may_be_omitted(self) -> None:
        ad = FakeAdapter()
        RunEnrichmentActionsWorkflow(ad).execute(DE, [{"integration": "Enrichment", "action": "Enrich Entity From JSON",
                                                      "entities": ["DANI.H"], "parameters": {"Enrichment JSON": "[]"}}],
                                                 confirm=True)
        self.assertEqual(_executed(ad)[0]["parameters"], {"Enrichment JSON": "[]"})


class Results(unittest.TestCase):
    def _run(self, results: List[Dict[str, Any]]) -> EnrichmentRunResult:
        return RunEnrichmentActionsWorkflow(FakeAdapter(results)).execute(
            DE, [{"integration": "Tools", "action": "Get Siemplify Users"}], confirm=True)

    def test_faulted_and_truncated(self) -> None:
        res = self._run([
            {"integration": "Tools", "displayName": "Tools_Get Siemplify Users", "status": "COMPLETED",
             "resultJson": '{"JsonResult": "' + "x" * 100000, "actionResultId": "3854843"},
            {"integration": "Enrichment", "displayName": "Whois", "status": "FAULTED",
             "message": "Entity not found in alert entities."},
        ])
        first, second = res.results
        self.assertEqual((first.action, first.result_json, first.result_json_truncated), ("Get Siemplify Users", None, True))
        self.assertEqual((second.status, second.entity_id), ("FAULTED", None))
        self.assertEqual(res.faulted, [second])
        self.assertTrue(any("ended FAULTED" in w for w in res.warnings))
        self.assertTrue(any("cut at 100,000" in w for w in res.warnings))
        self.assertTrue(any("Sent 1 actions but got 2 results" in w for w in res.warnings))

    def test_to_dict(self) -> None:
        res = self._run([{"integration": "Tools", "displayName": "Tools_Get Siemplify Users", "status": "COMPLETED",
                          "resultJson": '{"a": 1}', "resultEntitiesDelta": "[]"}])
        self.assertEqual(res.results[0].result_json, {"a": 1})
        self.assertEqual(res.results[0].entities_delta, [])
        self.assertNotIn("result_json", res.to_dict()["results"][0])
        self.assertEqual(json.loads(json.dumps(res.to_dict(include_result_json=True)))["results"][0]["result_json"],
                         {"a": 1})


class AdapterRequests(unittest.TestCase):
    def test_paths(self) -> None:
        ad = GoogleSecOpsAdapter.__new__(GoogleSecOpsAdapter)
        ad.project_number, ad.location, ad.customer_id = "123", "us", "cust"
        ad._request = MagicMock(return_value={})
        base = "/v1alpha/projects/123/locations/us/instances/cust/enrichmentAgent"
        ad.fetch_enrichment_actions(DE)
        self.assertEqual((ad._request.call_args.args, ad._request.call_args.kwargs["params"]),
                         (("GET", f"{base}:fetchActions"), {"siemAlertId": DE}))
        ad.fetch_enrichment_actions(DE, view="ENRICHMENT_AGENT_VIEW_COMPACT")
        self.assertEqual(ad._request.call_args.kwargs["params"]["view"], "ENRICHMENT_AGENT_VIEW_COMPACT")
        ad.fetch_enrichment_alert_data(DE)
        self.assertEqual(ad._request.call_args.args, ("GET", f"{base}:fetchAlertData"))
        ad.execute_enrichment_actions(DE, [{"integration": "Tools"}])
        self.assertEqual((ad._request.call_args.args, ad._request.call_args.kwargs["body"]),
                         (("POST", f"{base}:executeActions"), {"siemAlertId": DE, "actions": [{"integration": "Tools"}]}))
        with self.assertRaises(ValueError):
            ad.fetch_enrichment_actions("../x")


def _engine():
    from secops_engine_sdk import SecOpsEngine
    from secops_engine_sdk.engine.registry import WorkflowRegistry

    return SecOpsEngine(adapter=object(), custom_registry=WorkflowRegistry())


class Capabilities(unittest.TestCase):
    def test_metadata_and_agent_exposure(self) -> None:
        engine = _engine()
        read = engine.registry.get("alert.enrichment_actions.list")
        run = engine.registry.get("alert.enrich")
        self.assertEqual((read.kind, read.mcp_tool_name, read.side_effects), ("query", "fetch_enrichment_actions", []))
        self.assertEqual((run.kind, run.mcp_tool_name, run.side_effects),
                         ("primitive", "execute_actions", ["run_integration_action"]))
        from secops_engine_sdk.engine.agent_tools import build_registry_toolset

        names = {getattr(t, "__name__", "") for t in build_registry_toolset(engine)}
        self.assertNotIn("enrich_alert", names)

    def test_facade_forwards(self) -> None:
        engine = _engine()
        rec = MagicMock()
        engine._wf_cache["_run_enrichment_actions_wf"] = rec
        engine.enrich_alert(DE, [{"integration": "Tools"}], confirm=True)
        self.assertEqual(rec.execute.call_args.kwargs, {"alert": DE, "actions": [{"integration": "Tools"}], "confirm": True})
        lst = MagicMock()
        engine._wf_cache["_list_enrichment_actions_wf"] = lst
        engine.list_enrichment_actions(SOAR_ID)
        self.assertEqual(lst.execute.call_args.kwargs, {"alert": SOAR_ID})


class Cli(unittest.TestCase):
    def _run(self, argv: List[str], method: str, result: Any = None, error: Optional[Exception] = None):
        from secops_engine_sdk.clients.cli.commands import cases as cli

        parser = argparse.ArgumentParser()
        cli.add_alert_parser(parser.add_subparsers(dest="command"))
        args = parser.parse_args(argv)
        engine = MagicMock()
        getattr(engine, method).return_value = result
        if error:
            getattr(engine, method).side_effect = error
        out, err = io.StringIO(), io.StringIO()
        with patch.object(cli, "make_engine", return_value=engine), redirect_stdout(out), redirect_stderr(err):
            cli.run_alert_cli(args)
        return out.getvalue(), err.getvalue(), getattr(engine, method)

    def test_enrichment_actions(self) -> None:
        text, _, m = self._run(["alert", "enrichment-actions", SOAR_ID], "list_enrichment_actions",
                               parse_enrichment_catalog(DE, CATALOG))
        self.assertEqual(m.call_args.args, (SOAR_ID,))
        self.assertIn("Tools / Get Siemplify Users | no entities | params: Hide Disabled Users", text)
        self.assertIn("Enrich Entity From JSON | ADDRESS, FILEHASH, FILENAME, HOSTNAME, USERUNIQNAME | params: Enrichment JSON*, Separator*", text)

    def test_enrich(self) -> None:
        res = EnrichmentRunResult(alert_id=DE, results=[EnrichmentActionResult(
            integration="Enrichment", action="Whois", status="COMPLETED", entity_id="H1", message="Enriched")])
        text, _, m = self._run(["alert", "enrich", DE, "--integration", "Enrichment", "--action", "Whois",
                                "--entity", "H1", "--param", "Create Entities=false", "--yes"], "enrich_alert", res)
        self.assertEqual(m.call_args.args[1], [{"integration": "Enrichment", "action": "Whois", "entities": ["H1"],
                                                "parameters": {"Create Entities": "false"}}])
        self.assertEqual(m.call_args.kwargs, {"confirm": True})
        self.assertIn("Enrichment / Whois on H1: COMPLETED | Enriched", text)

    def test_enrich_faulted_exits_1_and_bad_param_exits_2(self) -> None:
        res = EnrichmentRunResult(alert_id=DE, results=[EnrichmentActionResult(
            integration="Enrichment", action="Whois", status="FAULTED", message="not found")],
            warnings=["Enrichment/Whois ended FAULTED: not found"])
        with self.assertRaises(SystemExit) as ctx:
            self._run(["alert", "enrich", DE, "--integration", "E", "--action", "W", "--yes"], "enrich_alert", res)
        self.assertEqual(ctx.exception.code, 1)
        with self.assertRaises(SystemExit) as ctx:
            self._run(["alert", "enrich", DE, "--integration", "E", "--action", "W", "--param", "novalue"], "enrich_alert")
        self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
