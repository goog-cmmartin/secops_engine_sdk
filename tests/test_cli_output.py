"""CLI output hygiene: no Rich markup in plain print() calls."""

import ast
import re
import unittest
from pathlib import Path

CLI_DIR = Path(__file__).resolve().parent.parent / "secops_engine_sdk" / "clients" / "cli"
# Rich style tags such as [bold], [/dim], [bold green]. "[CLI]" and "[OK]" style prefixes are fine.
MARKUP = re.compile(r"\[/?(bold|dim|italic|underline|red|green|blue|yellow|cyan|magenta|white)( [a-z]+)*\]")


class CliOutputOffline(unittest.TestCase):
    def test_print_calls_have_no_rich_markup(self) -> None:
        offenders = []
        files = sorted(CLI_DIR.rglob("*.py"))
        self.assertGreater(len(files), 5)
        for path in files:
            tree = ast.parse(path.read_text(encoding="utf-8"), str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "print":
                    text = ast.unparse(node)
                    if MARKUP.search(text):
                        offenders.append(f"{path.relative_to(CLI_DIR)}:{node.lineno}")
        self.assertEqual(offenders, [], "print() would show raw Rich markup; use plain text or a rich Console")

    def test_markup_pattern_matches_known_tags(self) -> None:
        self.assertTrue(MARKUP.search('print(f"[bold green]x[/bold green]")'))
        self.assertTrue(MARKUP.search('" [dim](Op: 1)[/dim]"'))
        self.assertFalse(MARKUP.search('print("[CLI] Listing")'))


if __name__ == "__main__":
    unittest.main()
