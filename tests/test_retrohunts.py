"""Offline tests for rule.retrohunt.run/get/list, using shapes seen live on gus-sdl (2027-01-01)."""

import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

from secops_engine_sdk.engine.workflows.retrohunts import (
    RetrohuntWorkflow,
    parse_retrohunt,
    retrohunt_id_of,
    rule_id_of,
)

RID = "ru_8e47ad32-d023-4744-89a1-e08ee9556642"
VER = f"{RID}@v_1795334445_080319000"
OH = "oh_d1478c91-2cda-4733-846b-021da7d7f8a7"
INST = "projects/288909297183/locations/us/instances/abc"
NOW = datetime(2027, 1, 1, 21, 22, tzinfo=timezone.utc)
DONE = {"name": f"{INST}/rules/{VER}/retrohunts/{OH}",
        "processInterval": {"startTime": "2027-01-01T11:30:00Z", "endTime": "2027-01-01T12:30:00Z"},
        "executionInterval": {"startTime": "2027-01-01T21:22:15.559691Z", "endTime": "2027-01-01T21:22:51.058416Z"},
        "state": "DONE", "progressPercentage": 100}


def _det(created, state="ALERTING"):
    return SimpleNamespace(created_time=created, alert_state=state)


def _wf(alerting=True, states=("RUNNING", "DONE"), detections=()):
    ad = MagicMock()
    ad.create_retrohunt.return_value = {
        "name": f"{INST}/operations/{OH}",
        "metadata": {"retrohunt": f"{INST}/rules/{VER}/retrohunts/{OH}",
                     "executionInterval": {"startTime": "2027-01-01T11:30:00Z", "endTime": "2027-01-01T12:30:00Z"}}}
    seq = iter(states)
    ad.get_retrohunt.side_effect = lambda r, o: dict(DONE, state=next(seq, "DONE"))
    lister = MagicMock(return_value=SimpleNamespace(detections=list(detections), truncated=False))
    clock = iter(range(0, 10_000, 10))
    wf = RetrohuntWorkflow(ad, get_deployment=lambda r: SimpleNamespace(alerting=alerting), list_detections=lister,
                           sleep=lambda s: None, clock=lambda: next(clock), now=lambda: NOW)
    return wf, ad, lister


class Ids(unittest.TestCase):
    def test_rule_and_retrohunt_ids(self) -> None:
        self.assertEqual(rule_id_of(VER), RID)
        self.assertEqual(rule_id_of(f"{INST}/rules/{RID}"), RID)
        self.assertEqual(retrohunt_id_of(f"{INST}/operations/{OH}"), OH)
        with self.assertRaisesRegex(ValueError, "curated rules"):
            rule_id_of("ur_0049b1a0-0000-0000-0000-000000000000")
        with self.assertRaises(ValueError):
            retrohunt_id_of("udm-search-1")

    def test_parse_pins_the_rule_version(self) -> None:
        rh = parse_retrohunt(DONE)
        self.assertEqual((rh.rule_id, rh.rule_version, rh.retrohunt_id, rh.state), (RID, VER, OH, "DONE"))
        self.assertEqual(rh.execution_end.second, 51)


class Run(unittest.TestCase):
    def test_runs_polls_counts_and_warns_on_alerting(self) -> None:
        before = datetime(2027, 1, 1, 12, 11, tzinfo=timezone.utc)
        during = datetime(2027, 1, 1, 21, 22, 40, tzinfo=timezone.utc)
        wf, ad, lister = _wf(detections=[_det(before), _det(during), _det(during, "NOT_ALERTING")])
        out = wf.run(RID, hours=1, confirm=True)
        self.assertEqual(ad.create_retrohunt.call_args.args, (RID, "2027-01-01T20:22:00Z", "2027-01-01T21:22:00Z"))
        self.assertEqual((out.retrohunt.state, out.operation.rsplit("/", 1)[-1]), ("DONE", OH))
        self.assertEqual((out.detections_in_window, out.new_detections, out.new_alerting_detections), (3, 2, 1))
        self.assertEqual(lister.call_args.args[0], VER)  # counts the pinned version
        self.assertTrue(any("Alerting is on" in w for w in out.warnings))

    def test_refusals(self) -> None:
        wf, _, _ = _wf()
        with self.assertRaisesRegex(ValueError, "confirm=True"):
            wf.run(RID, hours=1)
        with self.assertRaisesRegex(ValueError, "hours or start_time"):
            wf.run(RID, confirm=True)
        with self.assertRaisesRegex(ValueError, "future"):
            wf.run(RID, start_time=NOW, end_time=NOW.replace(hour=23), confirm=True)
        with self.assertRaisesRegex(ValueError, "start before"):
            wf.run(RID, start_time=NOW, end_time=NOW, confirm=True)

    def test_long_window_and_still_running(self) -> None:
        wf, _, lister = _wf(alerting=False, states=("RUNNING",) * 100)
        out = wf.run(RID, hours=24 * 10, confirm=True, wait_s=30)
        self.assertTrue(any("longer than 7 days" in w for w in out.warnings))
        self.assertTrue(any("Still running" in w for w in out.warnings))
        self.assertFalse(any("Alerting is on" in w for w in out.warnings))
        lister.assert_not_called()

    def test_get_and_list(self) -> None:
        wf, ad, lister = _wf(states=("DONE",))
        self.assertEqual(wf.get(RID, f"{INST}/operations/{OH}").retrohunt.state, "DONE")
        ad.list_retrohunts.side_effect = [{"retrohunts": [DONE], "nextPageToken": "t"}, {"retrohunts": [DONE]}]
        self.assertEqual(len(wf.list(RID)), 2)


if __name__ == "__main__":
    unittest.main()
