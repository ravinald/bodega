import ast
import re
import subprocess
import sys
import unittest
from pathlib import Path

REPORT = Path(sys.argv.pop(1)).read_text()


class B206RunReport(unittest.TestCase):
    def test_each_requirement_names_existing_tests(self):
        rows = dict(re.findall(r"^- ([1-3]): (.*)$", REPORT, re.M))
        existing = set()
        for path in Path("scripts").glob("*_test.py"):
            for node in ast.walk(ast.parse(path.read_text())):
                if isinstance(node, ast.ClassDef):
                    existing.update(
                        f"{node.name}.{method.name}"
                        for method in node.body
                        if isinstance(method, ast.FunctionDef)
                        and method.name.startswith("test_")
                    )
        for requirement in range(1, 4):
            with self.subTest(requirement=requirement):
                row = rows.get(str(requirement), "")
                names = re.findall(r"`([A-Za-z_]\w*\.test_\w+)`", row)
                self.assertTrue(names, f"R{requirement} names no test: {row}")
                for name in names:
                    self.assertIn(name, existing, f"R{requirement}: absent test {name}")

    def test_report_records_literal_make_check_success(self):
        result = re.search(
            r"`make check`\s*(?:[—–:;-]\s*)?"
            r"(?:exited(?: with)?\s+0|exit(?: code| status)?\s*[=:]?\s*0)"
            r"(?=$|[ .;,\n])",
            REPORT,
        )
        self.assertIsNotNone(result, "R3 has no literal `make check` exit-0 result")

    def test_branch_changes_no_go_files(self):
        changed = subprocess.check_output(
            ["git", "diff", "--name-only", "origin/main...HEAD", "--", "*.go"],
            text=True,
        )
        self.assertEqual(changed, "", f"R3 changes Go files: {changed}")


if __name__ == "__main__":
    unittest.main()
