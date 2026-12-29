"""Render standalone copies without changing job-specific trust or command policy."""
import argparse
from dataclasses import dataclass
from pathlib import Path
import textwrap

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
TEMPLATE = HERE / "capture.py.in"


@dataclass(frozen=True)
class Target:
    path: str
    following: str
    function: str
    uncertain: str
    cancelled: str
    environment: str
    seconds: int
    stdout: int
    indent: int = 0


AUTH = ("owned_cli_capture", "cleanup_uncertain", "cancelled", "environment", 1800, 2097152)
AUDIT = ("capture", "UNCERTAIN", "CANCELLED", "ENV", 1200)
TARGETS = (
    Target("scripts/ci-live-auth-acceptance.py", "budget", *AUTH),
    Target(".github/workflows/sycope-acceptance.yml", "command", *AUTH, indent=10),
    Target(".github/workflows/python-dependency-audit.yml", "capture_probes", *AUDIT, 2097152, indent=10),
    Target(".github/scripts/scan-sdk-image.py", "write_new", *AUDIT, 67108864),
)


def render(target):
    source = TEMPLATE.read_text(encoding="utf-8")
    fields = {"FUNCTION": target.function, "CANCELLED": target.cancelled,
              "UNCERTAIN": target.uncertain, "ENVIRONMENT": target.environment,
              "MAX_SECONDS": target.seconds, "MAX_STDOUT": target.stdout}
    for key, value in fields.items():
        marker = "@" + key + "@"
        if marker not in source:
            raise ValueError(f"Missing template parameter {key}")
        source = source.replace(marker, str(value))
    compile(source, target.path, "exec")
    return textwrap.indent(source, " " * target.indent)


def replace_function(target, text):
    # The next outer statement delimits the generated region. Never import or
    # run the rest of a workflow, a scanner, or an authentication harness.
    lines = text.splitlines(keepends=True)
    prefix = " " * target.indent
    starts = [i for i, line in enumerate(lines) if line.startswith(prefix + "def " + target.function + "(")]
    if len(starts) != 1:
        raise ValueError(f"Expected one capture function in {target.path}")
    start, = starts
    end = start + 1
    while end < len(lines) and (not lines[end].strip() or lines[end].startswith(prefix + " ")):
        end += 1
    if end == len(lines) or not lines[end].startswith(prefix + "def " + target.following + "("):
        raise ValueError(f"Missing end of capture function in {target.path}")
    while end > start and not lines[end - 1].strip():
        end -= 1
    return "".join(lines[:start]) + render(target) + "".join(lines[end:])


def check(root=ROOT, write=False):
    changed = {}
    for target in TARGETS:
        path = root / target.path
        raw = path.read_bytes()
        expected = replace_function(target, raw.decode("utf-8")).encode("utf-8")
        if expected != raw:
            changed[target.path] = expected
    # Validate all four boundaries before writing even the first copy.
    if write:
        for name, data in changed.items():
            (root / name).write_bytes(data)
    return list(changed)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Regenerate all standalone capture functions")
    args = parser.parse_args()
    drift = check(write=args.write)
    if drift and not args.write:
        raise SystemExit("Capture source drift in " + ", ".join(drift))
    print("Checked four capture functions, updated", len(drift))
