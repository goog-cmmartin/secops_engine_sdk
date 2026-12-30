"""SecOpsRuntime: wiring, preparation and start/stop (offline, temp state root)."""

import tempfile
import unittest
from pathlib import Path

from secops_engine_sdk.agents.runtime import (
    SecOpsEngineUnavailableError,
    SecOpsRuntime,
    build_engine,
)
from secops_engine_sdk.agents.runtime.runtime import WELCOME_ANNOUNCEMENT


class _RecordingScheduler:
    def __init__(self) -> None:
        self.calls = []

    def start(self) -> None:
        self.calls.append("start")

    def stop(self) -> None:
        self.calls.append("stop")


class SecOpsRuntimeOffline(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls._tmp.name)
        cls.runtime = SecOpsRuntime.build(state_root=cls.root)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_objects_share_one_wiring(self) -> None:
        rt = self.runtime
        self.assertEqual(rt.state_root, self.root)
        self.assertIs(rt.dispatcher.chat_store, rt.chat_store)
        self.assertIs(rt.dispatcher.fleet, rt.fleet)
        self.assertIs(rt.dispatcher.engine, rt.engine)
        self.assertIs(rt.fleet_scheduler.fleet, rt.fleet)
        self.assertIs(rt.fleet_scheduler.evidence_store, rt.evidence_store)
        self.assertIs(rt.lifecycle_manager.work_queue, rt.work_queue)
        self.assertGreater(len(rt.fleet), 10)
        for agent in rt.fleet.values():
            self.assertIs(agent.engine, rt.engine)
            self.assertIs(agent.proposal_manager, rt.proposal_manager)

    def test_state_lives_under_the_given_root(self) -> None:
        self.assertTrue(str(self.runtime.chat_store.root_dir).startswith(str(self.root)))

    def test_prepare_seeds_welcome_once(self) -> None:
        rt = self.runtime
        rt.prepare()
        rt.prepare()
        posts = rt.chat_store.list_messages("general", "announcements")
        self.assertEqual(sum(1 for p in posts if p.content == WELCOME_ANNOUNCEMENT), 1)

    def test_start_registers_workers_and_starts_scheduler(self) -> None:
        rt = self.runtime
        real = rt.fleet_scheduler
        rt.fleet_scheduler = _RecordingScheduler()  # type: ignore[assignment]
        try:
            rt.start()
            rt.stop()
            self.assertEqual(rt.fleet_scheduler.calls, ["start", "stop"])  # type: ignore[attr-defined]
        finally:
            rt.fleet_scheduler = real


class BuildEngineOffline(unittest.TestCase):
    def test_unconfigured_engine_is_disconnected_and_explicit(self) -> None:
        engine, connected = build_engine()
        if connected:
            self.skipTest("Live tenant configuration present; disconnected path not exercised.")
        from secops_engine_sdk.engine.registry import registry as shared_catalog

        self.assertIsNot(engine.registry, shared_catalog)
        with self.assertRaises(SecOpsEngineUnavailableError):
            engine.adapter.list_rules()
        with self.assertRaises(SecOpsEngineUnavailableError):
            engine.list_rules()


class WebServerUsesRuntimeOffline(unittest.TestCase):
    def test_module_names_are_runtime_objects(self) -> None:
        from secops_engine_sdk.clients.web import server

        rt = server.runtime
        for name, attr in (
            ("engine", "engine"),
            ("chat_store", "chat_store"),
            ("proposal_manager", "proposal_manager"),
            ("evidence_store", "evidence_store"),
            ("work_queue", "work_queue"),
            ("lifecycle_manager", "lifecycle_manager"),
            ("fleet", "fleet"),
            ("dispatcher", "dispatcher"),
            ("fleet_scheduler", "fleet_scheduler"),
            ("knowledge_graph_cache", "knowledge_graph_cache"),
            ("communication_router", "communication_router"),
        ):
            with self.subTest(name=name):
                self.assertIs(getattr(server, name), getattr(rt, attr))
        self.assertEqual(server._ENGINE_CONNECTED, rt.engine_connected)


if __name__ == "__main__":
    unittest.main()
