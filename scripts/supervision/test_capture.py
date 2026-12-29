"""Check standalone copies and exercise their process lifecycle without real CI jobs."""
import ctypes
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import generate


class Copies(unittest.TestCase):
    def test_policies(self):
        expected = {
            "scripts/ci-live-auth-acceptance.py": (1800, 2, "environment"),
            ".github/workflows/sycope-acceptance.yml": (1800, 2, "environment"),
            ".github/workflows/python-dependency-audit.yml": (1200, 2, "ENV"),
            ".github/scripts/scan-sdk-image.py": (1200, 64, "ENV"),
        }
        self.assertEqual(len(generate.TARGETS), 4)
        self.assertEqual({t.path: (t.seconds, t.stdout / 1048576, t.environment)
                          for t in generate.TARGETS}, expected)

    def test_drift_and_repair_are_scoped_to_one_function(self):
        self.assertEqual(generate.check(), [])
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            originals = {}
            for target in generate.TARGETS:
                path = root / target.path
                path.parent.mkdir(parents=True, exist_ok=True)
                originals[path] = (generate.ROOT / target.path).read_bytes()
                path.write_bytes(originals[path])
            for target in generate.TARGETS:
                with self.subTest(path=target.path):
                    path = root / target.path
                    block = generate.render(target).encode()
                    changed = block.replace(b"start_new_session=True", b"start_new_session=False")
                    self.assertNotEqual(changed, block)
                    damaged = originals[path].replace(block, changed)
                    path.write_bytes(damaged)
                    self.assertEqual(generate.check(root), [target.path])
                    self.assertEqual(path.read_bytes(), damaged)
                    self.assertEqual(generate.check(root, write=True), [target.path])
                    for item, original in originals.items():
                        self.assertEqual(item.read_bytes(), original)

    def test_missing_or_ambiguous_boundary_aborts(self):
        for target in generate.TARGETS:
            original = (generate.ROOT / target.path).read_text(encoding="utf-8")
            for bad in (original + generate.render(target),
                        original.replace("def " + target.following + "(", "def renamed(")):
                with self.assertRaises(ValueError):
                    generate.replace_function(target, bad)


class Failure(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def need(ok, code):
    if not ok:
        raise Failure(code)


def fixture(target):
    scope = dict(os=os, time=time, selectors=selectors, signal=signal,
                 subprocess=subprocess, Failure=Failure, need=need)
    scope[target.environment] = {"PATH": os.defpath, "MARKER": target.path}
    scope[target.cancelled] = scope[target.uncertain] = False
    # Only the reviewed template is executable. Never evaluate a workflow or its wrapper.
    exec(textwrap.dedent(generate.render(target)), scope)
    return scope, scope[target.function]


def subreaper():
    value = ctypes.c_int(-1)
    need(ctypes.CDLL(None).prctl(37, ctypes.byref(value), 0, 0, 0) == 0, "PR_GET_CHILD_SUBREAPER")
    return value.value


TREE = """
from pathlib import Path
import os, subprocess, sys, time
child = subprocess.Popen([sys.executable, "-IBc", "import time; time.sleep(15)"],
                         start_new_session=True)
Path(sys.argv[1]).write_text(f"{os.getpid()} {child.pid}")
time.sleep(15)
"""


@unittest.skipUnless(sys.platform == "linux", "requires Linux pidfds and procfs")
class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.children = Path(f"/proc/self/task/{os.getpid()}/children")
        self.assertEqual(self.children.read_text().strip(), "")
        self.previous = subreaper()

    def assert_drained(self):
        self.assertEqual(self.children.read_text().strip(), "")
        with self.assertRaises(ChildProcessError):
            os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        self.assertEqual(subreaper(), self.previous)

    def test_environment_exit_status_and_bounds(self):
        code = ("import os, sys; print(os.environ['MARKER']); "
                "print('sample', file=sys.stderr); sys.exit(7)")
        for t in generate.TARGETS:
            with self.subTest(path=t.path):
                scope, capture = fixture(t)
                rc, out, err, _ = capture([sys.executable, "-IBc", code], t.seconds,
                                         stdout_cap=t.stdout, stderr_cap=2097152)
                self.assertEqual((rc, out.strip(), err.strip()), (7, t.path.encode(), b"sample"))
                self.assertFalse(scope[t.uncertain])
                self.assert_drained()
                for options in (dict(seconds=t.seconds + 1), dict(seconds=1, stdout_cap=t.stdout + 1),
                                dict(seconds=1, stderr_cap=2097153)):
                    scope, capture = fixture(t)
                    with self.assertRaisesRegex(Failure, "^CAPTURE_BOUNDS$"):
                        capture([sys.executable, "-V"], **options)
                    self.assertTrue(scope[t.uncertain])
                    self.assert_drained()

    def exercise(self, reason):
        for t in generate.TARGETS:
            with self.subTest(path=t.path), tempfile.TemporaryDirectory() as directory:
                marker = Path(directory) / "pids"
                scope, capture = fixture(t)
                old = signal.getsignal(signal.SIGALRM)
                try:
                    if reason == "CANCELLED":
                        def cancel(*_):
                            scope[t.cancelled] = True
                        signal.signal(signal.SIGALRM, cancel)
                        signal.setitimer(signal.ITIMER_REAL, 0.8)
                    with self.assertRaisesRegex(Failure, "^" + reason + "$"):
                        capture([sys.executable, "-IBc", TREE, str(marker)],
                                5 if reason == "CANCELLED" else 0.8)
                finally:
                    signal.setitimer(signal.ITIMER_REAL, 0)
                    signal.signal(signal.SIGALRM, old)
                self.assertTrue(scope[t.uncertain])
                self.assertFalse(capture._active)
                pids = marker.read_text().split()
                self.assertEqual(len(set(pids)), 2)
                for pid in pids:
                    self.assertFalse(Path("/proc", pid).exists())
                self.assert_drained()

    def test_timeout(self):
        self.exercise("TIMEOUT")

    def test_cancellation(self):
        self.exercise("CANCELLED")


if __name__ == "__main__":
    unittest.main()
