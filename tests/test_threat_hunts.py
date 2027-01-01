"""Offline tests for identity.caller and ti.threat_hunt.run/get, using shapes seen live on gus-sdl (2027-01-01)."""

import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

from secops_engine_sdk.adapters.caller_identity import CallerIdentityError
from secops_engine_sdk.engine.domain.threat_intel import ThreatCollection
from secops_engine_sdk.engine.workflows.caller_identity import CallerIdentityWorkflow
from secops_engine_sdk.engine.workflows.threat_hunt import ThreatHuntWorkflow, operation_id

INST = "projects/123/locations/us/instances/abc"
GUID = "0816a58d-23e4-4e8b-b33f-996ee7ecfc63"
USER = {"name": f"{INST}/legacySoarUsers/3", "displayName": GUID, "email": "analyst@example.com",
        "userFullName": "Ana Lyst", "socRoles": [1], "hasAllEnvironmentsAccess": True}
ENVS = [SimpleNamespace(id="1", display_name="Default Environment", aliases=[]),
        SimpleNamespace(id="6", display_name="S1", aliases=["s-one"])]
CAMP = ThreatCollection(gti_id="campaign--28951991-2d19-567e-92fa-253ab903200c", name="x", display_name="c",
                        collection_type="CAMPAIGN", aliases=["CAMP.26.273"])


def _adapter(users=(USER,), case_title="Threat Hunt for Campaign CAMP.26.273"):
    ad = MagicMock()
    ad._alpha_instance.return_value = INST
    ad.list_soar_users.side_effect = lambda filter, page_size: {
        "legacySoarUsers": [u for u in users if filter.split('"')[1].lower() in
                            (u["email"].lower(), u["displayName"].lower())]}
    ad.run_threat_hunt.return_value = {"name": f"{INST}/operations/th-28883", "metadata": {"state": "RUNNING"}}
    ad.get_case.return_value = {"name": "x/cases/28883", "displayName": case_title, "status": "OPENED",
                                "environment": "Default Environment"}
    ad.list_case_alerts.return_value = []
    return ad


def _wf(ad, email="analyst@example.com"):
    ti = MagicMock()
    ti.get.return_value = CAMP
    caller = CallerIdentityWorkflow(ad, email_lookup=lambda: email)
    envs = MagicMock(side_effect=lambda query: SimpleNamespace(items=ENVS))
    clock = iter(range(0, 10_000, 10))
    return ThreatHuntWorkflow(ad, ti, caller, envs, sleep=lambda s: None, clock=lambda: next(clock)), ti


class Caller(unittest.TestCase):
    def test_caller_resolves_to_soar_guid_and_is_cached(self) -> None:
        ad = _adapter()
        wf = CallerIdentityWorkflow(ad, email_lookup=lambda: "Analyst@Example.com")
        me = wf.caller()
        self.assertEqual((me.soar_user_id, me.full_name, me.soc_roles, me.source), (GUID, "Ana Lyst", [1], "adc"))
        self.assertEqual(ad.list_soar_users.call_args.kwargs["filter"], 'email = "Analyst@Example.com"')
        wf.caller()
        self.assertEqual(ad.list_soar_users.call_count, 1)

    def test_explicit_guid_or_email_and_bad_refs(self) -> None:
        wf = CallerIdentityWorkflow(_adapter(), email_lookup=lambda: "x")
        self.assertEqual(wf.soar_user(GUID).email, "analyst@example.com")
        self.assertEqual(wf.soar_user("analyst@example.com").source, "explicit")
        for bad in ('a"b@example.com', "not an email", "@Tier1"):
            with self.assertRaises(ValueError):
                wf.soar_user(bad)

    def test_no_soar_user_and_unverifiable_email_raise_clearly(self) -> None:
        with self.assertRaisesRegex(ValueError, "no SOAR user"):
            CallerIdentityWorkflow(_adapter(users=()), email_lookup=lambda: "sa@p.iam.gserviceaccount.com").caller()

        def boom():
            raise CallerIdentityError("ADC unavailable")
        with self.assertRaisesRegex(ValueError, "Cannot identify the caller"):
            CallerIdentityWorkflow(_adapter(), email_lookup=boom).caller()


class Run(unittest.TestCase):
    def test_body_matches_the_verified_call_and_case_is_checked(self) -> None:
        ad = _adapter()
        wf, ti = _wf(ad)
        run = wf.run("campaign", CAMP.gti_id, days=7, confirm=True)
        body = ad.run_threat_hunt.call_args.args[0]
        self.assertEqual(body["campaign"], "CAMP.26.273")  # GTI ID resolved to the alias
        self.assertEqual(body["environment"], f"{INST}/environments/1")  # Default Environment
        self.assertEqual(body["legacySoarUser"], f"{INST}/legacySoarUsers/{GUID}")  # GUID, not the numeric ID
        start = datetime.fromisoformat(body["interval"]["startTime"].replace("Z", "+00:00"))
        end = datetime.fromisoformat(body["interval"]["endTime"].replace("Z", "+00:00"))
        self.assertAlmostEqual((end - start).total_seconds(), 7 * 86400, delta=1)
        self.assertEqual((run.case_id, run.environment, run.soar_user_id), ("28883", "Default Environment", GUID))
        self.assertIn("resolved to campaign CAMP.26.273", run.notes[0])

    def test_refusals(self) -> None:
        wf, ti = _wf(_adapter())
        with self.assertRaisesRegex(ValueError, "confirm=True"):
            wf.run("campaign", "CAMP.26.273")
        with self.assertRaisesRegex(ValueError, "target_type"):
            wf.run("ioc", "1.2.3.4", confirm=True)
        with self.assertRaisesRegex(ValueError, "not found"):
            wf.run("malware", "Invoke-Mimikatz", environment="Nowhere", confirm=True)
        with self.assertRaisesRegex(ValueError, "both start_time and end_time"):
            wf.run("tool", "GodPotato", start_time=datetime.now(timezone.utc), confirm=True)
        ti.get.return_value = ThreatCollection(gti_id="report--1", name="x", display_name="r", collection_type="REPORT")
        with self.assertRaisesRegex(ValueError, "campaign hunts take a campaign"):
            wf.run("campaign", "report--1", confirm=True)

    def test_other_targets_environment_by_alias_and_explicit_window(self) -> None:
        ad = _adapter(case_title="Threat Hunt for Malware Invoke-Mimikatz")
        wf, ti = _wf(ad)
        end = datetime(2027, 1, 1, 17, 3, 28, 64000, tzinfo=timezone.utc)
        wf.run("malware", "Invoke-Mimikatz", environment="s-one", start_time=end - timedelta(days=7), end_time=end,
               confirm=True)
        body = ad.run_threat_hunt.call_args.args[0]
        self.assertEqual(body["malware"], "Invoke-Mimikatz")
        self.assertEqual(body["interval"], {"startTime": "2026-12-25T17:03:28.064Z", "endTime": "2027-01-01T17:03:28.064Z"})
        self.assertEqual(body["environment"], f"{INST}/environments/6")
        ti.get.assert_not_called()

    def test_case_not_confirmed_within_the_wait_is_a_note_not_a_guess(self) -> None:
        ad = _adapter(case_title="Some other case")
        wf, _ = _wf(ad)
        run = wf.run("campaign", "CAMP.26.273", confirm=True, wait_for_case_s=30)
        self.assertIsNone(run.case_id)
        self.assertIn("not found within 30s", run.notes[0])


class Get(unittest.TestCase):
    def test_running(self) -> None:
        ad = _adapter()
        ad.get_threat_hunt_operation.return_value = {"name": f"{INST}/operations/th-28883",
                                                     "metadata": {"state": "RUNNING"}}
        st = _wf(ad)[0].get("th-28883")
        self.assertEqual((st.state, st.done, st.findings, st.case_id), ("RUNNING", False, "running", "28883"))

    def test_succeeded_without_alerts_is_no_findings(self) -> None:
        ad = _adapter()
        ad.get_threat_hunt_operation.return_value = {
            "name": f"{INST}/operations/th-28856", "done": True, "metadata": {"state": "SUCCEEDED"},
            "response": {"threatHuntCase": {"name": f"{INST}/cases/4c89ddc3-8a79-5418-a29e-634932076def",
                                            "createTime": "1798823200053", "environment": "S1", "status": "OPENED"}}}
        st = _wf(ad)[0].get(f"{INST}/operations/th-28856")
        self.assertEqual((st.state, st.findings, st.alert_count, st.case_environment), ("SUCCEEDED", "no findings", 0, "S1"))
        self.assertEqual(st.case_create_time, datetime(2027, 1, 1, 17, 6, 40, 53000, tzinfo=timezone.utc))
        self.assertTrue(st.case_resource.endswith("4c89ddc3-8a79-5418-a29e-634932076def"))
        ad.list_case_alerts.return_value = [{}, {}]
        self.assertEqual(_wf(ad)[0].get("th-28856").findings, "2 alert(s)")

    def test_failed_and_unrelated_case(self) -> None:
        ad = _adapter(case_title="Phishing on host X")
        ad.get_threat_hunt_operation.return_value = {"name": "th-9", "done": True, "error": {"message": "boom"}}
        st = _wf(ad)[0].get("th-9")
        self.assertEqual((st.findings, st.error, st.case_id), ("failed", "boom", None))
        self.assertIn("not a threat hunt case", st.notes[0])

    def test_operation_id_parsing(self) -> None:
        self.assertEqual(operation_id("th-28883"), ("th-28883", "28883"))
        self.assertEqual(operation_id(f"{INST}/operations/th-1"), ("th-1", "1"))
        with self.assertRaises(ValueError):
            operation_id("udm-search-1")


class Personas(unittest.TestCase):
    def test_ti_analyst_and_hunter_may_start_hunts(self) -> None:
        from secops_engine_sdk.engine.agent_tools import load_persona_agent_writes
        for persona in ("ti_analyst", "threat_hunter"):
            self.assertIn("ti.threat_hunt.run", load_persona_agent_writes(persona))


if __name__ == "__main__":
    unittest.main()
