"""Capability decorator and engine base behaviour (engine/facade/_base.py)."""

import unittest

from secops_engine_sdk.engine.facade import SecOpsEngine, capability
from secops_engine_sdk.engine.facade._base import EngineBase, iter_capability_methods
from secops_engine_sdk.engine.registry import WorkflowRegistry


class CapabilityDecoratorOffline(unittest.TestCase):
    def test_rejects_handler_and_missing_id(self) -> None:
        with self.assertRaises(TypeError):
            capability(capability_id="x.y", handler=print)
        with self.assertRaises(TypeError):
            capability(name="no id")

    def test_rejects_double_declaration(self) -> None:
        def fn(self):  # pragma: no cover - never called
            return None

        capability(capability_id="a.b")(fn)
        with self.assertRaises(TypeError):
            capability(capability_id="a.c")(fn)

    def test_capability_ids_unique_and_complete(self) -> None:
        ids = [meta["capability_id"] for _n, _f, meta in iter_capability_methods(SecOpsEngine)]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreater(len(ids), 200)

    def test_instances_do_not_share_mutable_metadata(self) -> None:
        reg_a, reg_b = WorkflowRegistry(), WorkflowRegistry()
        SecOpsEngine(adapter=object(), custom_registry=reg_a)
        SecOpsEngine(adapter=object(), custom_registry=reg_b)
        cap_a = reg_a.get("search.udm")
        cap_b = reg_b.get("search.udm")
        self.assertIsNot(cap_a.agent, cap_b.agent)
        cap_a.agent["mutated"] = True
        self.assertNotIn("mutated", cap_b.agent)
        _n, fn, meta = next(m for m in iter_capability_methods(SecOpsEngine) if m[2]["capability_id"] == "search.udm")
        self.assertNotIn("mutated", meta.get("agent", {}))

    def test_handlers_bound_to_their_engine(self) -> None:
        reg = WorkflowRegistry()
        engine = SecOpsEngine(adapter=object(), custom_registry=reg)
        self.assertIs(reg.get("search.udm").handler.__self__, engine)

    def test_catalog_does_not_construct_an_engine(self) -> None:
        from secops_engine_sdk.engine import registry as registry_mod

        constructed = []
        original = SecOpsEngine.__init__

        def tracking_init(self, *args, **kwargs):
            constructed.append(1)
            original(self, *args, **kwargs)

        catalog = registry_mod._CatalogWorkflowRegistry()
        SecOpsEngine.__init__ = tracking_init
        try:
            caps = catalog.list_capabilities()
        finally:
            SecOpsEngine.__init__ = original
        self.assertEqual(constructed, [])
        self.assertGreater(len(caps), 200)
        with self.assertRaises(RuntimeError):
            catalog.get("search.udm").handler()


class WorkflowMapOffline(unittest.TestCase):
    def test_duplicate_workflow_keys_rejected(self) -> None:
        class A:
            _WORKFLOWS = {"_x_wf": lambda e: 1}

        class B:
            _WORKFLOWS = {"_x_wf": lambda e: 2}

        with self.assertRaises(TypeError):
            type("Engine", (A, B, EngineBase), {})

    def test_workflows_lazy_and_cached(self) -> None:
        engine = SecOpsEngine(adapter=object(), custom_registry=WorkflowRegistry())
        self.assertEqual(engine._wf_cache, {})
        wf = engine._search_udm_wf
        self.assertIs(engine._search_udm_wf, wf)
        with self.assertRaises(AttributeError):
            engine._not_a_workflow_wf  # noqa: B018


if __name__ == "__main__":
    unittest.main()
