from pathlib import Path
import hashlib
import subprocess


def run_documentation_tests():
    return subprocess.run(
        ["go", "test", "-count=1", "-timeout=3m", "-run",
         "Test.*(Doc|Usage)|TestWebStatsHostsRefusal",
         "./cmd/bodega", "./internal/server"],
        text=True, capture_output=True, timeout=210,
    )


def prior_documentation():
    return subprocess.run(
        ["git", "show", "1b9785d450d85d2e3b26f2a1867775055d62e5c2:docs/usage.md"],
        check=True, capture_output=True,
    ).stdout


def verify_documentation_guard():
    baseline = run_documentation_tests()
    print("Current documentation:")
    print(baseline.stdout + baseline.stderr, end="")
    assert baseline.returncode == 0, baseline.stdout + baseline.stderr
    path = Path("docs/usage.md")
    original = path.read_bytes()
    try:
        path.write_bytes(prior_documentation())
        reverted = run_documentation_tests()
    finally:
        path.write_bytes(original)
    print("Without the Stats refusal documentation:")
    print(reverted.stdout + reverted.stderr, end="")
    assert path.read_bytes() == original
    print("Restored SHA256:", hashlib.sha256(original).hexdigest())
    assert reverted.returncode != 0, (
        "No documentation guard: tests still pass after removing the Stats "
        "refusal causes and the admin endpoint blocked/client_ip log guidance"
    )


if __name__ == "__main__":
    verify_documentation_guard()
