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
    def test_app_carries_the_server_runtime(self) -> None:
        from secops_engine_sdk.clients.web import server
        from secops_engine_sdk.clients.web.deps import get_runtime

        self.assertIsInstance(server.runtime, SecOpsRuntime)
        self.assertIs(server.app.state.runtime, server.runtime)

        class _Req:
            app = server.app

        self.assertIs(get_runtime(_Req()), server.runtime)  # type: ignore[arg-type]

    def test_runtime_singletons_are_not_module_globals(self) -> None:
        # Routes read the runtime through the request; module aliases would be a trap
        # (patching them would silently not affect handlers).
        from secops_engine_sdk.clients.web import server

        for name in ("engine", "chat_store", "proposal_manager", "evidence_store", "work_queue",
                     "lifecycle_manager", "fleet", "dispatcher", "fleet_scheduler"):
            with self.subTest(name=name):
                self.assertFalse(hasattr(server, name))


if __name__ == "__main__":
    unittest.main()
