"""Offline tests for entity identity resolution, built from shapes seen live on gus-sdl."""

import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock

from secops_engine_sdk.engine.domain import InvolvedEntitySummary, SearchSession
from secops_engine_sdk.engine.workflows.entity_identity import (
    ResolveIdentitiesWorkflow,
    classify_entity,
    scope_forms,
)

SID = "S-1-5-21-3104829101-1940281102-884120501-1107"


def _ent(ident, etype):
    return InvolvedEntitySummary(identifier=ident, display_name=ident, entity_type=etype)


# Case 28818's involved entities (as SOAR returned them).
CASE_ENTITIES = [
    _ent("Dani H.", "USERUNIQNAME"),
    _ent("dani.h", "USERUNIQNAME"),
    _ent("DANI.H@CYMBALGROUP.COM", "USERUNIQNAME"),
    _ent("6313659329", "PhoneNumber"),
    _ent("//BACKUPDR.GOOGLEAPIS.COM/PROJECTS/CYMBAL-HQ-CORP/LOCATIONS/US-CENTRAL1/BACKUPVAULTS/V-1", "DEPLOYMENT"),
    _ent("PROJECTS/CYMBAL-HQ-CORP/LOCATIONS/US-CENTRAL1/BACKUPVAULTS/V-1", "DEPLOYMENT"),
    _ent("10.100.10.17", "ADDRESS"),
    _ent("CYM-HQ-ADM-003", "HOSTNAME"),
    _ent("CVE-2024-4577", "CVE"),
    _ent("Administrator", "USERUNIQNAME"),
]

GOLDEN_USER = {"entity": {"user": {
    "userid": "dani.h", "emailAddresses": ["dani.h@cymbalgroup.com", "dani.h@corp.cymbalgroup.com"],
    "windowsSid": SID, "employeeId": "1053", "productObjectId": "145499807227393887653",
    "userDisplayName": "Dani H.", "phoneNumbers": ["6313659329"]}, "namespace": "cymbal-hq"},
    "metadata": {"eventMetadata": {"baseLabels": {"logTypes": ["WINDOWS_AD", "OKTA_USER_CONTEXT"]}}}}
GOLDEN_HOST = {"entity": {"asset": {"hostname": "cym-hq-adm-003", "assetId": "CYM-HQ-ADM-003$",
                                    "ip": ["10.100.10.17"]}},
               "metadata": {"eventMetadata": {"baseLabels": {"logTypes": ["WINDOWS_AD"]}}}}


def _workflow(graph_by_node=None, summary_entities=None, graph_error=None):
    summarize = MagicMock()
    summarize.execute.return_value = SimpleNamespace(raw={"entities": summary_entities or []})
    search = MagicMock()

    def _search(request):
        if graph_error:
            raise graph_error
        node = "user" if "graph.entity.user" in request.query else "asset"
        return SearchSession(events=list((graph_by_node or {}).get(node, [])))

    search.execute.side_effect = _search
    return ResolveIdentitiesWorkflow(lambda cid: None, summarize, search), summarize, search


class Classification(unittest.TestCase):
    def test_rules(self) -> None:
        cases = {
            ("USERUNIQNAME", "Dani H."): ("user", "display_name"),
            ("USERUNIQNAME", "dani.h"): ("user", "userid"),
            ("USERUNIQNAME", "DANI.H@CYMBALGROUP.COM"): ("user", "email"),
            ("USERUNIQNAME", "CYMBAL\\dani.h"): ("user", "userid"),
            ("USERUNIQNAME", SID): ("user", "windows_sid"),
            ("PhoneNumber", "6313659329"): ("user", "phone"),
            ("DEPLOYMENT", "PROJECTS/P/SERVICEACCOUNTS/SA-X@P.IAM.GSERVICEACCOUNT.COM"): ("user", "email"),
            ("DEPLOYMENT", "PROJECTS/-/SERVICEACCOUNTS/109482716503928174641"): ("user", "product_object_id"),
            ("HOSTNAME", "CYM-HQ-ADM-003"): ("host", "hostname"),
            ("ADDRESS", "10.100.10.17"): ("ip", "ip"),
        }
        for (etype, value), want in cases.items():
            kind, alias_type, _ = classify_entity(etype, value)
            self.assertEqual((kind, alias_type), want, value)

    def test_skips_with_reasons(self) -> None:
        for etype, value in (("USERUNIQNAME", "Administrator"), ("CVE", "CVE-2024-4577"),
                             ("ADDRESS", "127.0.0.1"), ("DestinationURL", "https://attack.mitre.org/techniques/T1548/")):
            kind, _, reason = classify_entity(etype, value)
            self.assertIsNone(kind, value)
            self.assertTrue(reason)


class ResolutionWithEcg(unittest.TestCase):
    def test_case_28818_collapses_to_one_person_one_host_one_resource(self) -> None:
        wf, summarize, search = _workflow({"user": [GOLDEN_USER], "asset": [GOLDEN_HOST]})
        res = wf.resolve(CASE_ENTITIES, case_id="28818")
        users, hosts = res.groups_of("user"), res.groups_of("host")
        self.assertEqual((len(users), len(hosts), len(res.groups_of("resource")), len(res.groups_of("ip"))), (1, 1, 1, 0))
        person = users[0]
        self.assertEqual(person.canonical, SID.lower())  # SecOps alias priority: SID first
        self.assertEqual(sorted(person.soar_entities), sorted(["Dani H.", "dani.h", "DANI.H@CYMBALGROUP.COM", "6313659329"]))
        self.assertIn("dani.h@corp.cymbalgroup.com", person.aliases["email"])  # only the ECG knew this one
        self.assertEqual(person.resolved_by, "ecg")
        self.assertEqual(hosts[0].canonical, "cym-hq-adm-003$")  # asset_id first
        self.assertIn("10.100.10.17", hosts[0].soar_entities)
        self.assertEqual(set(res.skipped), {"CVE-2024-4577", "Administrator"})
        # Coverage first: summaries for the userid and the email, and one graph search per
        # seed group with a lookup key (userid group, email group, host): 5, as seen live.
        self.assertEqual(summarize.execute.call_count, 2)
        self.assertEqual(search.execute.call_count, 3)
        self.assertEqual(res.ecg_lookups, 5)

    def test_graph_failure_is_recorded_and_heuristic_fallback_is_marked(self) -> None:
        wf, _, _ = _workflow(graph_error=RuntimeError("HTTP 429 after retries"))
        res = wf.resolve(CASE_ENTITIES[:3], case_id="1")
        self.assertTrue(any("429" in v for v in res.lookup_errors.values()))
        by_id = {g.aliases.get("userid", [""])[0]: g for g in res.groups_of("user")}
        self.assertEqual(by_id["dani.h"].resolved_by, "heuristic")
        self.assertIn("DANI.H@CYMBALGROUP.COM", by_id["dani.h"].aliases["email"])
        # The display name stays apart: nothing confirmed it belongs to dani.h.
        self.assertEqual(len(res.groups_of("user")), 2)

    def test_group_cap_reports_over_limit(self) -> None:
        import secops_engine_sdk.engine.workflows.entity_identity as mod

        wf, _, search = _workflow()
        ents = [_ent(f"user{i}", "USERUNIQNAME") for i in range(mod.MAX_GROUPS + 3)]
        res = wf.resolve(ents, case_id="1")
        self.assertEqual(len(res.over_limit), 3)
        self.assertEqual(search.execute.call_count, mod.MAX_GROUPS)

    def test_bare_resource_name_joins_its_unique_path(self) -> None:
        wf, _, _ = _workflow()
        res = wf.resolve([_ent("PROJECTS/P/DATASETS/D/TABLES/CUSTOMERS", "DEPLOYMENT"), _ent("CUSTOMERS", "DEPLOYMENT")],
                         use_ecg=False)
        self.assertEqual(len(res.groups_of("resource")), 1)


class ScopeForms(unittest.TestCase):
    def test_case_variants_and_short_hostname(self) -> None:
        wf, _, _ = _workflow()
        res = wf.resolve([_ent("cym-hq-dc01.corp.cymbalgroup.com", "HOSTNAME")], use_ecg=False)
        forms = scope_forms(res.groups[0])["hostname"]
        for want in ("cym-hq-dc01.corp.cymbalgroup.com", "CYM-HQ-DC01.CORP.CYMBALGROUP.COM", "cym-hq-dc01", "CYM-HQ-DC01"):
            self.assertIn(want, forms)


if __name__ == "__main__":
    unittest.main()
