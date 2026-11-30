import os
from pathlib import Path
import re
import unittest


class B203RequirementMap(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(os.environ.get("B203_REPO", "."))
        cls.report = Path(os.environ["B203_RUN_REPORT"]).read_text()
        match = re.search(r"(?ms)^## Requirement map\s*\n(.*?)(?=^## |\Z)", cls.report)
        cls.section = match.group(1) if match else ""
        cls.lines = dict(re.findall(r"(?m)^- (?:R)?([1-8]):[ \t]*(.*)$", cls.section))
        cls.tests = set()
        for directory in ("internal/server", "internal/audit"):
            for source in (cls.root / directory).glob("*_test.go"):
                cls.tests.update(re.findall(r"(?m)^func (Test\w+)\(t \*testing\.T\)", source.read_text()))

    def test_each_requirement_names_existing_tests(self):
        for number in range(1, 9):
            with self.subTest(requirement=f"R{number}"):
                self.assertTrue(str(number) in self.lines, f"R{number}: no individual requirement-map line")
                line = self.lines[str(number)]
                if number == 8:
                    self.assertIn("operator", line.lower())
                    continue
                names = re.findall(r"\bTest\w+\b", line)
                self.assertTrue(names, f"R{number}: no named test")
                for name in names:
                    self.assertTrue(name in self.tests, f"R{number}: {name} does not exist in the branch")

    def test_race_command_and_result_are_reported(self):
        self.assertTrue(re.search(r"go test -race\b[^\n`]*\./internal/server\b[^\n`]*\./internal/audit\b", self.report),
                         "R6: report lacks the two-package race command")
        self.assertTrue(re.search(r"(?i)(?:passed|exit(?:ed)?[ =]+0)", self.report),
                         "R6: report lacks a passing result")


if __name__ == "__main__":
    unittest.main()
