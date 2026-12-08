import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class F130NpmConflictOutput(unittest.TestCase):
    def test_suite_keeps_npm9_conflict_diagnostic(self):
        repo = Path.cwd()
        suite = (repo / "test/e2e/suites/40-serve-hosted.sh").read_text()
        start = suite.index('\te2e_on client "cd $PUB_ROOT/npm && npm publish')
        end = suite.index("\nelse\n", start)
        block = suite[start:end]
        # npm 9.2.0 emitted these lines on a second publish to bodega.
        # Only its temporary log path is replaced.
        diagnostic = """npm ERR! code EPUBLISHCONFLICT
npm ERR! publish fail Cannot publish over existing version.
npm ERR! publish fail Update the 'version' field in package.json and try again.
npm ERR! publish fail
npm ERR! publish fail To automatically increment version numbers, see:
npm ERR! publish fail     npm help version

npm ERR! A complete log of this run can be found in:
npm ERR!     /tmp/npm-review/_logs/debug-0.log
"""
        with tempfile.TemporaryDirectory(prefix="f130-npm-output-") as temporary:
            root = Path(temporary)
            (root / "npm").mkdir()
            (root / "bin").mkdir()
            (root / "diagnostic").write_text(diagnostic)
            executable = root / "bin/npm"
            executable.write_text('#!/bin/sh\ncat "$F130_DIAGNOSTIC"\nexit 1\n')
            executable.chmod(0o700)
            env = dict(os.environ, PUB_ROOT=str(root), PUB_VER="1.0.0",
                       E2E_BASE_URL="http://127.0.0.1:8080",
                       E2E_FINDINGS=str(root / "findings.jsonl"),
                       E2E_KNOWN_FILE="", E2E_KNOWN_LOCAL="", E2E_DRY_RUN="no",
                       F130_DIAGNOSTIC=str(root / "diagnostic"),
                       PATH=str(root / "bin") + os.pathsep + os.environ["PATH"])
            prelude = """
source test/e2e/lib/assert.sh
e2e_on() {
    E2E_OUT="$(bash -c "$2" 2>"$PUB_ROOT/stderr")"
    E2E_RC=$?
    E2E_ERR="$(cat "$PUB_ROOT/stderr")"
    return "$E2E_RC"
}
"""
            result = subprocess.run(["bash", "-c", prelude + block], cwd=repo,
                                    env=env, text=True, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, timeout=15)
            self.assertEqual(result.returncode, 0, result.stdout)
            rows = {row["id"]: row for row in map(json.loads,
                    (root / "findings.jsonl").read_text().splitlines())}
            for check in ["SRV-PUB-NPM-03", "SRV-PUB-NPM-04", "SRV-PUB-NPM-05"]:
                self.assertEqual(rows[check]["verdict"], "PASS",
                                 result.stdout + "\n" + json.dumps(rows[check]))


if __name__ == "__main__":
    unittest.main()
