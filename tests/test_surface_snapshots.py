"""Structural refactors must leave committed public-surface snapshots unchanged."""

import difflib
import unittest

from tests.surface_snapshot import SNAPSHOT_DIR, SNAPSHOTS, render


class SurfaceSnapshotOffline(unittest.TestCase):
    def test_snapshots_match(self) -> None:
        for name in SNAPSHOTS:
            with self.subTest(snapshot=name):
                expected = (SNAPSHOT_DIR / f"{name}.json").read_text(encoding="utf-8")
                actual = render(name)
                if actual != expected:
                    diff = "".join(
                        difflib.unified_diff(
                            expected.splitlines(keepends=True),
                            actual.splitlines(keepends=True),
                            "committed",
                            "current",
                            n=2,
                        )
                    )
                    self.fail(
                        f"{name} surface changed. If intended, run "
                        f"`python -m tests.surface_snapshot --write` and flag it in review.\n"
                        + diff[:8000]
                    )


if __name__ == "__main__":
    unittest.main()
