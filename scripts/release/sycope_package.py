"""Produce the coordinated release's offline Sycope bundle on Python 3.11."""

from dataclasses import dataclass
from email import message_from_bytes
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import tomllib
import urllib.request
import zipfile

if __package__:
    from . import release
else:
    import release

ROOT, require = release.ROOT, release.require
PREFIX = "integrations/sycope/"
DRILL = "docs/SYCOPE_LOOKUP_DRILL.md"
SIMULATOR = "scripts/test_sycope_lookup_contract.py"
SOURCE_FILES = (
    "LICENSE",
    DRILL,
    SIMULATOR,
    *(
        PREFIX + p
        for p in (
            ".python-version",
            "install.py",
            "pyproject.toml",
            "requirements.txt",
            "trueid_api.py",
            "trueid_sync.py",
            "uninstall.py",
            "uv.lock",
        )
    ),
    *(
        "sycope/" + p
        for p in ("__init__.py", "api.py", "config.py", "exceptions.py", "functions.py", "logging.py")
    ),
)
LICENSES = {
    "certifi": "MPL-2.0",
    "charset-normalizer": "MIT",
    "idna": "BSD-3-Clause",
    "requests": "Apache-2.0",
    "urllib3": "MIT",
}
CONNECTOR = "trueid-sycope-connector"
FIXED = (1980, 1, 1, 0, 0, 0)
CONFIG = {
    "log_level": "info",
    "trueid_host": "https://127.0.0.1:3000",
    "trueid_api_base": "/api/v1",
    "trueid_api_key": "",
    "sycope_host": "https://127.0.0.1",
    "sycope_login": "",
    "sycope_pass": "",
    "api_base": "/npm/api/v1/",
    "lookup_write_mode": "disabled",
    "lookup_name": "TrueID_Enrichment",
    "enable_event_index": False,
    "index_name": "trueid_events",
    "sync_interval_seconds": 300,
}


def sources(version):
    """The operator's config.json, logs and state are never inputs."""
    files = {}
    for name in SOURCE_FILES:
        path = ROOT / name
        require(path.resolve() == path and path.is_file(), "expected plain source file")
        files[name] = path.read_bytes()
    require(files[PREFIX + ".python-version"].strip() == b"3.11", "connector Python drift")
    project = tomllib.loads(files[PREFIX + "pyproject.toml"].decode())["project"]
    locked = tomllib.loads(files[PREFIX + "uv.lock"].decode())
    local = next(p for p in locked["package"] if p["name"] == CONNECTOR)
    declared = [r["name"] + r["specifier"] for r in local["metadata"]["requires-dist"]]
    constraints = [
        line.strip()
        for line in files[PREFIX + "requirements.txt"].decode().splitlines()
        if line.strip() and not line.startswith("#")
    ]
    require(
        project["name"] == CONNECTOR
        and project["version"] == local["version"]
        and project["requires-python"] == ">=3.11,<3.12"
        and sorted(project["dependencies"]) == sorted(declared) == sorted(constraints),
        "connector requirements and lockfile disagree",
    )
    files[PREFIX + "config.json"] = (json.dumps(CONFIG, indent=2) + "\n").encode()
    guide = f"{release.URL}/blob/v{version}/{PREFIX}README.md"
    files[DRILL] = files[DRILL].replace(b"../integrations/sycope/README.md", guide.encode())
    files["README.md"] = f"""# Sycope connector for TrueID v{version}

This Python 3.11 reference connector includes the Sycope SDK and offline wheels.
CSV lookup enrichment reflects current IPv4 assignments. A later lookup cannot
establish who held an address at the time of an older flow. Lookup writes
and the optional appliance-dependent event index are disabled by default.

## Install on a dedicated Linux host

Compute the SHA-256 of `trueid-{version}-sycope.zip` before extraction.
Compare it with the entry for that exact filename in `SHA256SUMS` and the
`platforms` map in `trueid-{version}-verification.json` from the same
trusted release. Verify the JSON file against its checksum as well.
These comparisons check byte integrity. There is no Sycope attestation or Authenticode signature.
The four attestations cover only the Windows executables and their ZIPs.
Use a private directory and account. From the extracted `trueid-sycope` directory:

```sh
umask 077
python3.11 -m venv .venv
.venv/bin/python -m pip install --no-index --find-links wheels --require-hashes -r requirements-locked.txt
.venv/bin/python -m pip check
chmod 600 integrations/sycope/config.json
.venv/bin/python -IB scripts/test_sycope_lookup_contract.py -v
```

## Configure and verify

1. The test uses an offline simulator. Before enabling network access, read the
   [privacy policy]({release.URL}/blob/v{version}/docs/PRIVACY.md). Replace the
   loopback placeholders in `integrations/sycope/config.json` with authorized
   HTTPS endpoints. Supply a read-only TrueID API key and a dedicated Sycope
   account. For private CAs, set `REQUESTS_CA_BUNDLE` to a PEM bundle that trusts
   both servers. Never share credentials, logs or state.
2. Keep `lookup_write_mode` disabled until completing the [lookup drill]({DRILL})
   on a disposable CSV table. Check the columns in order (`ip, mac, user,
   hostname, vendor, last_seen`). Use `if_match` only after verifying stale writes
   are rejected. Use `exclusive` only if no competing writers or overlapping
   jobs are possible. The live sync will refuse lookup updates in disabled mode.
3. Stop the previous instance before upgrade. Back up the configuration and
   `integrations/sycope/state/` together and preserve both across upgrades.
   Run one instance per lookup. Only after authorization, start synchronization
   and inspect `integrations/sycope/state/last-run.json` in a separate terminal.

```sh
.venv/bin/python integrations/sycope/trueid_sync.py
```

Verify the lookup before scheduling. See the [connector guide]({guide}) for
scheduling, recovery and optional index support. The install and uninstall
scripts affect the remote event index. Neither is needed for local installation.

[Dependencies and licenses](THIRD_PARTY.md) · [Source]({release.URL}/tree/v{version})
""".encode()
    return files


@dataclass(frozen=True)
class Wheel:
    name: str
    version: str
    filename: str
    url: str
    size: int
    digest: str


def wheels(lock):
    require(lock["requires-python"] == "==3.11.*", "unexpected Python target")
    packages = {p["name"]: p for p in lock["package"]}
    require(
        len(packages) == len(lock["package"])
        and set(packages) == set(LICENSES) | {CONNECTOR}
        and packages[CONNECTOR]["source"] == {"virtual": "."},
        "unexpected dependency set",
    )
    result = []
    for name in sorted(LICENSES):
        p = packages[name]
        version = p["version"]
        require(
            p["source"] == {"registry": "https://pypi.org/simple"}
            and re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}", version),
            "unexpected wheel source",
        )
        filename = f"{name.replace('-', '_')}-{version}-py3-none-any.whl"
        candidates = [w for w in p["wheels"] if w["url"].endswith("/" + filename)]
        require(len(candidates) == 1, "expected one locked universal wheel")
        w = candidates[0]
        require(
            re.fullmatch(
                r"https://files\.pythonhosted\.org/packages/[a-f0-9]{2}/[a-f0-9]{2}/"
                r"[a-f0-9]{60}/" + re.escape(filename),
                w["url"],
            )
            and re.fullmatch("sha256:[0-9a-f]{64}", w["hash"])
            and type(w["size"]) is int
            and 0 < w["size"] < 1_000_000,
            "invalid wheel pin",
        )
        result.append(Wheel(name, version, filename, w["url"], w["size"], w["hash"][7:]))
    return result


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError("unexpected wheel redirect")


def download(wheel):
    # No extra index, credential handler or redirection to an unreviewed host.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(wheel.url, timeout=30) as response:
        require(response.status == 200 and response.url == wheel.url, "unexpected wheel origin")
        return response.read(wheel.size + 1)


def read_wheel(wheel, wheel_dir):
    if wheel_dir is None:
        data = download(wheel)
    else:
        path = wheel_dir.absolute() / wheel.filename
        require(
            path.resolve() == path and path.is_file() and path.stat().st_size == wheel.size,
            "missing or irregular offline wheel",
        )
        data = path.read_bytes()
    require(
        len(data) == wheel.size and hashlib.sha256(data).hexdigest() == wheel.digest,
        "wheel checksum mismatch",
    )
    verify_wheel(wheel, data)
    return data


def verify_wheel(wheel, data):
    """Keep the bundled licenses accurate and require reviewed pure Python layouts."""
    project = wheel.name.replace("-", "_")
    info = f"{project}-{wheel.version}.dist-info"
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = z.namelist()
        require(
            len(names) == len(set(names)) and sum(f.file_size for f in z.infolist()) < 4_000_000,
            "unexpected wheel inventory",
        )
        for item in z.infolist():
            path = item.filename.split("/")
            require(
                len(path) >= 2
                and path[0] in {project, info}
                and all(re.fullmatch(r"[a-zA-Z0-9._-]+", part) and part not in {".", ".."} for part in path)
                and not item.filename.lower().endswith((".exe", ".dll", ".so", ".pyd", ".pth"))
                and stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG),
                "unexpected wheel path or type",
            )
        meta = message_from_bytes(z.read(info + "/METADATA"))
        require(
            meta["Name"] == wheel.name
            and meta["Version"] == wheel.version
            and (meta["License-Expression"] or meta["License"]) == LICENSES[wheel.name]
            and any(n.startswith(info + "/licenses/LICENSE") for n in names)
            and (project != "requests" or info + "/licenses/NOTICE" in names)
            and z.testzip() is None,
            "wheel metadata, notices or integrity mismatch",
        )


def payload(version, wheel_dir):
    files = sources(version)
    selected = wheels(tomllib.loads(files[PREFIX + "uv.lock"].decode()))
    requirements = []
    notices = [
        "# Python dependencies",
        "",
        "The original wheels include their license files.",
        "Retain those files and the requests NOTICE when redistributing.",
        "",
    ]
    for w in selected:
        files["wheels/" + w.filename] = read_wheel(w, wheel_dir)
        requirements.append(f"{w.name}=={w.version} --hash=sha256:{w.digest}")
        notices.append(
            f"- [{w.name} {w.version}](https://pypi.org/project/{w.name}/{w.version}/) "
            f"({LICENSES[w.name]}), `wheels/{w.filename}`"
        )
    files["requirements-locked.txt"] = ("\n".join(requirements) + "\n").encode()
    files["THIRD_PARTY.md"] = ("\n".join(notices) + "\n").encode()
    return files


def archive(files):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as z:
        for name, data in sorted(files.items()):
            info = zipfile.ZipInfo("trueid-sycope/" + name, FIXED)
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o600) << 16
            z.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    return stream.getvalue()


def verify(data, expected):
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = sorted(expected)
        require(
            not z.comment and z.namelist() == ["trueid-sycope/" + n for n in names],
            "unexpected Sycope inventory",
        )
        for info, name in zip(z.infolist(), names, strict=True):
            require(
                info.orig_filename == info.filename
                and not info.flag_bits
                and info.date_time == FIXED
                and not info.extra
                and not info.comment
                and info.external_attr >> 16 == stat.S_IFREG | 0o600
                and info.compress_type == zipfile.ZIP_DEFLATED
                and info.file_size == len(expected[name])
                and z.read(info) == expected[name],
                "unexpected Sycope member",
            )


def offline_check(data):
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            z.extractall(base)
        root = base / "trueid-sycope"
        env = {"HOME": tmp, "TMPDIR": tmp, "PATH": os.defpath, "PIP_CONFIG_FILE": os.devnull}

        def run(python, *args):
            subprocess.run([python, "-IB", *args], cwd=root, env=env, timeout=120, check=True)

        run(sys.executable, "-m", "venv", str(base / "venv"))
        python = base / "venv/bin/python"
        pip = ("-m", "pip", "--isolated", "--disable-pip-version-check", "--no-cache-dir")
        run(
            python,
            *pip,
            "install",
            "--no-index",
            "--only-binary=:all:",
            "--find-links",
            "wheels",
            "--require-hashes",
            "-r",
            "requirements-locked.txt",
        )
        run(python, *pip, "check")
        run(
            python,
            "-c",
            """
from pathlib import Path
import sys
def deny_network(event, args):
    if event.startswith("socket."):
        raise RuntimeError("offline test attempted network access")
sys.addaudithook(deny_network)
sys.path[:0] = [str(Path("integrations/sycope").resolve()), str(Path.cwd())]
import trueid_sync as sync
import install, uninstall
cfg = sync.load_config(sync.CONFIG_FILE)
try:
    sync.sync_lookup(None, [], cfg)
except sync.SycopeApiError:
    pass
else:
    raise RuntimeError("disabled lookup unexpectedly allowed")
""",
        )
        run(
            python,
            "-c",
            """
import runpy, sys, unittest
def deny_network(event, args):
    if event.startswith("socket."):
        raise RuntimeError("offline simulator attempted network access")
sys.addaudithook(deny_network)
module = runpy.run_path("scripts/test_sycope_lookup_contract.py")
suite = unittest.defaultTestLoader.loadTestsFromTestCase(module["LookupContract"])
result = unittest.TextTestRunner(verbosity=2).run(suite)
if result.testsRun != 6 or result.skipped or not result.wasSuccessful():
    raise RuntimeError("incomplete offline lookup contract")
""",
        )


def build(out: Path, version: str, *, wheel_dir: Path | None = None):
    """Write one verified asset. An explicit local wheel directory supports offline rehearsal."""
    require(sys.version_info[:2] == (3, 11), "Sycope requires Python 3.11")
    require(
        version == release.version() and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version),
        "unexpected release version",
    )
    require(
        out.is_dir()
        and not out.is_symlink()
        and not out.resolve().is_relative_to(ROOT)
        and not any(out.iterdir()),
        "fresh external output directory required",
    )
    files = payload(version, wheel_dir)
    data = archive(files)
    verify(data, files)
    offline_check(data)
    path = out / f"trueid-{version}-sycope.zip"
    with path.open("xb") as f:
        f.write(data)
    require(path.read_bytes() == data, "Sycope output changed")
