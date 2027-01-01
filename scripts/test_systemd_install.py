"""Linux: python3 -IB scripts/test_systemd_install.py ./trueid-systemd

Use an unpacked, trusted release. Only the copy under TemporaryDirectory is
modified. No real service manager, user management or release binaries run.
"""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


UNITS = ("trueid-check.service", "trueid-engine.service", "trueid-web.service",
         "trueid-backup.service", "trueid-backup.timer")

STUBS = r"""
id() { return 0; }
useradd() { exit 97; }
chown() { :; }
sqlite3() { exit 97; }
install() {
    local args=()
    while (( $# )); do
        case "$1" in
            -o|-g) shift 2 ;;
            *) args+=("$1"); shift ;;
        esac
    done
    command install "${args[@]}"
}
mv() {
    if [[ $FAULT == unit && $3 == */trueid-web.service.new ]]; then
        echo "injected unit error" >&2
        return 42
    fi
    command mv "$@"
}
systemctl() {
    if [[ $1 == is-active ]]; then
        if [[ $FAULT == timer && $3 == trueid-backup.timer ]]; then return 0; fi
        return 3
    fi
    [[ $1 == daemon-reload ]] || exit 97
    readlink "$root/current" >> "$LAB/reloads" || echo absent >> "$LAB/reloads"
    if [[ $FAULT == reload && $(wc -l < "$LAB/reloads") == 1 ]]; then
        echo "injected reload error" >&2
        return 43
    fi
    return 0
}
"""


def isolate(package):
    installer = package / "install.sh"
    script = installer.read_text()
    digest = hashlib.sha256(installer.read_bytes()).hexdigest()
    replacements = {
        '[[ $EUID -eq 0 ]] || fail "Run as root"': STUBS,
        "root=/opt/trueid": 'root="$LAB/root"',
        "unitdir=/etc/systemd/system": 'unitdir="$LAB/units"',
        "runtime/bin/trueid --version": ":",
    }
    for original, replacement in replacements.items():
        if script.count(original) != 1:
            raise RuntimeError(f"installer changed, cannot isolate {original}")
        script = script.replace(original, replacement)
    installer.write_text(script)
    manifest = package / "SHA256SUMS"
    old = digest + "  install.sh\n"
    new = hashlib.sha256(installer.read_bytes()).hexdigest() + "  install.sh\n"
    contents = manifest.read_text()
    if contents.count(old) != 1:
        raise RuntimeError("incorrect installer checksum in release")
    manifest.write_text(contents.replace(old, new))


def exercise(source, lab):
    package = shutil.copytree(source, lab / "package")
    isolate(package)
    root, units, log = lab / "root", lab / "units", lab / "reloads"
    units.mkdir()
    current = root / "current"

    def run(fault="", error=""):
        log.write_text("")
        result = subprocess.run(
            ["bash", package / "install.sh"], cwd=lab, timeout=60, capture_output=True, text=True,
            env={"PATH": "/usr/bin:/bin", "LAB": str(lab), "FAULT": fault, "LC_ALL": "C"})
        if bool(result.returncode) != bool(error) or error not in result.stderr:
            raise AssertionError((fault, error, result))
        assert not list(root.glob(".trueid-update.*")) and not list(units.glob(".trueid-update.*"))
        if not error:
            assert "TRUEID_REVERSE_DNS=true" in result.stdout and "PRIVACY.md" in result.stdout
        return log.read_text().splitlines()

    for name in (*UNITS, "trueid.env.example"):
        path = package / "systemd" / name
        path.rename(lab / "held")
        run(error=f"Missing or empty {name}")
        (lab / "held").rename(path)
    notices = package / "runtime/THIRD-PARTY-NOTICES.txt"
    notices.rename(lab / "held")
    run(error="Missing third-party notices")
    (lab / "held").rename(notices)
    for name, message in (("systemd/trueid-engine.service", "Package"),
                          ("runtime/THIRD-PARTY-NOTICES.txt", "Runtime"),
                          ("runtime/oui.csv", "Runtime"), ("SHA256SUMS", "Package")):
        path = package / name
        original = path.read_bytes()
        path.write_bytes(original + b"changed\n")
        run(error=message + " integrity check failed")
        path.write_bytes(original)
    extra = package / "runtime/assets/unlisted.txt"
    extra.write_text("extra")
    run(error="Runtime integrity check failed")
    extra.unlink()
    assert not root.exists() and not list(units.iterdir())
    run("timer", "Stop the backup timer")
    reloads = run("reload", "injected reload error")
    assert len(reloads) == 2 and reloads[0] != "absent" and reloads[1] == "absent"
    assert not current.is_symlink() and not list(units.iterdir())
    assert not (root / ".env").exists() and not (root / "trueid.env.example").exists()
    assert not list((root / "releases").iterdir())

    run()
    assert "TRUEID_REVERSE_DNS=false" in (root / ".env").read_text().splitlines()
    previous = os.readlink(current)
    for name in UNITS:
        assert (units / name).read_bytes() == (package / "systemd" / name).read_bytes()
        (units / name).write_text("old " + name)
    (units / UNITS[0]).unlink()  # A newly added unit must disappear on rollback.
    (root / ".env").write_text("existing configuration")
    (root / "data/net-identity.db").write_bytes(b"existing data")
    (root / "trueid.env.example").write_text("old template")

    def snapshot():
        files = [*units.iterdir(), root / ".env", root / "data/net-identity.db",
                 root / "trueid.env.example"]
        return {p: (p.stat().st_mode, p.read_bytes()) for p in files}

    before = snapshot()
    for fault in ("unit", "reload"):
        reloads = run(fault, f"injected {fault} error")
        assert len(reloads) == (2 if fault == "reload" else 1) and reloads[-1] == previous
        if fault == "reload":
            assert reloads[0] != previous
        assert os.readlink(current) == previous and snapshot() == before
        assert list((root / "releases").iterdir()) == [Path(previous)]
    run()
    assert os.readlink(current) != previous and Path(previous).is_dir()
    assert (root / ".env").read_text() == "existing configuration"
    assert (root / "data/net-identity.db").read_bytes() == b"existing data"
    for name in UNITS:
        assert (units / name).read_bytes() == (package / "systemd" / name).read_bytes()
    for choice in ("", "TRUEID_REVERSE_DNS=true", "TRUEID_REVERSE_DNS=false", "TRUEID_REVERSE_DNS=typo"):
        config = "JWT_SECRET=synthetic-preserved\n" + choice + "\n"
        (root / ".env").write_text(config)
        run()
        assert (root / ".env").read_text() == config
        assert (root / "data/net-identity.db").read_bytes() == b"existing data"
    print("PASS package integrity, timer guard, fresh install, rollback, retry and PTR choices")


if __name__ == "__main__":
    if not __debug__ or sys.platform != "linux" or len(sys.argv) != 2:
        raise SystemExit(__doc__)
    with tempfile.TemporaryDirectory() as work:
        exercise(Path(sys.argv[1]), Path(work))
