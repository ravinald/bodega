from pathlib import Path
import subprocess


def run_documentation_tests():
    return subprocess.run(
        ["go", "test", "-count=1", "-timeout=3m", "-run", "Test.*(Doc|Usage)",
         "./cmd/bodega", "./internal/server"],
        text=True, capture_output=True, timeout=210,
    )


def prior_documentation():
    return subprocess.run(
        ["git", "show", "178a571c8625ae1a9facba8780b6ac15d7618f00:docs/usage.md"],
        check=True, capture_output=True,
    ).stdout


def verify_documentation_guard():
    baseline = run_documentation_tests()
    assert baseline.returncode == 0, baseline.stdout + baseline.stderr
    path = Path("docs/usage.md")
    original = path.read_bytes()
    try:
        path.write_bytes(prior_documentation())
        reverted = run_documentation_tests()
    finally:
        path.write_bytes(original)
    print(reverted.stdout, end="")
    print(reverted.stderr, end="")
    assert path.read_bytes() == original
    assert reverted.returncode != 0, (
        "No documentation guard: tests still pass after removing all "
        "apt fetch-name, copy-icon, by-hash-marker and chart-axis documentation"
    )


if __name__ == "__main__":
    verify_documentation_guard()
