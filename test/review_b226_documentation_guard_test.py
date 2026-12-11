from pathlib import Path
import subprocess


def run_documentation_tests():
    return subprocess.run(
        ["go", "test", "-count=1", "-run", "Test.*(Doc|Usage)", "./cmd/bodega"],
        text=True, capture_output=True, timeout=90,
    )


def trunk_documentation():
    return subprocess.run(
        ["git", "show", "7bac7740:docs/usage.md"],
        check=True, capture_output=True,
    ).stdout


def verify_documentation_guard():
    baseline = run_documentation_tests()
    assert baseline.returncode == 0, baseline.stdout + baseline.stderr
    path = Path("docs/usage.md")
    original = path.read_bytes()
    try:
        path.write_bytes(trunk_documentation())
        reverted = run_documentation_tests()
    finally:
        path.write_bytes(original)
    print(reverted.stdout, end="")
    print(reverted.stderr, end="")
    assert path.read_bytes() == original
    assert reverted.returncode != 0, (
        "R5 has no standing documentation guard: the existing documentation "
        "tests pass with every B226 usage.md change removed"
    )


if __name__ == "__main__":
    verify_documentation_guard()
