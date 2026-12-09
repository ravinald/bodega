import io
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import unittest


class F130ContractCoverage(unittest.TestCase):
    def test_publishing_client_instructions_have_a_regression_guard(self):
        root = Path.cwd()
        selection = "Test.*(Publish|Upload|Deploy|ReviewF130|ClientsDoc)"
        with tempfile.TemporaryDirectory(prefix="f130-coverage-") as temporary:
            checkout = Path(temporary)
            archive = subprocess.check_output(["git", "archive", "HEAD"], cwd=root)
            with tarfile.open(fileobj=io.BytesIO(archive)) as files:
                files.extractall(checkout, filter="data")
            commands = [
                (checkout, ["go", "test", "-count=1", "-timeout", "3m", "-run", selection,
                            "./internal/server", "./internal/clientconf"]),
                (checkout / "site", ["go", "test", "-count=1", "-timeout", "3m", "./..."]),
            ]

            def run_tests():
                return [subprocess.run(command, cwd=directory, stdout=subprocess.PIPE,
                                       stderr=subprocess.STDOUT, text=True, timeout=240)
                        for directory, command in commands]

            baseline = run_tests()
            self.assertTrue(all(result.returncode == 0 for result in baseline),
                            "unmodified baseline failed:\n" + "\n".join(result.stdout for result in baseline))
            target = checkout / "docs/clients.md"
            original = target.read_text()
            changed, count = re.subn(r"(?ms)^### Publishing\n.*?(?=^## |\Z)", "", original)
            self.assertGreaterEqual(count, 3, "the mutation must remove the three publishing paragraphs")
            target.write_text(changed)
            results = run_tests()
            for result in results:
                print(result.stdout, end="", flush=True)
            self.assertTrue(any(result.returncode != 0 and "--- FAIL:" in result.stdout
                                for result in results),
                            "R9 mutation survived: all selected tests pass after removing the publishing instructions from docs/clients.md")


if __name__ == "__main__":
    unittest.main()
