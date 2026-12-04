import os
from pathlib import Path
import re
import subprocess
import unittest


class B207RequirementMap(unittest.TestCase):
    def test_each_implementing_requirement_names_a_branch_test(self):
        report = Path(os.environ["B207_IMPLEMENT_REPORT"]).read_text()
        heading = re.search(r"Requirement(?:-to-test)? (?:map|Map)", report)
        self.assertIsNotNone(heading, "no requirement-to-test map")
        rows = {}
        for line in report[heading.end():].splitlines():
            match = re.match(r"\s*[-*]\s+(?:\*\*)?R?([1-8])\b(.*)", line)
            if match:
                rows.setdefault(int(match[1]), []).append(match[2])
        paths = subprocess.check_output(
            ["git", "ls-files", "*_test.go"], text=True
        ).splitlines()
        tests = set()
        for path in paths:
            tests.update(re.findall(r"func (Test\w+)\(t \*testing\.T\)", Path(path).read_text()))
        for requirement in range(1, 8):
            with self.subTest(requirement=requirement):
                row = " ".join(rows.get(requirement, []))
                names = re.findall(r"`(Test\w+)`", row)
                self.assertTrue(names, f"R{requirement} names no test in this run's map: {row}")
                for name in names:
                    self.assertIn(name, tests, f"R{requirement} names absent test {name}")
        self.assertRegex(" ".join(rows.get(8, [])), r"operator", "R8 must stay operator work")


if __name__ == "__main__":
    unittest.main()
