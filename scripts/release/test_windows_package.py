"""Offline Windows package tests. These fixtures never count as a Windows run."""

import io
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
import zipfile

if __package__:
    from . import windows as w
    from . import windows_pe as pe
else:
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import windows as w
    import windows_pe as pe


def utf16(s):
    return (s + "\0").encode("utf-16-le")


def align(data):
    return data + b"\0" * (-len(data) % 4)


def info(key, value=b"", children=()):
    binary = isinstance(value, bytes)
    length = len(value) if binary else len(value) + 1
    data = align(struct.pack("<HHH", 0, length, int(not binary)) + utf16(key))
    data += value if binary else utf16(value)
    for child in children:
        data = align(data) + child
    return struct.pack("<H", len(data)) + data[2:]


def fixture_image(version="1.2.3", *, product="TrueID", arch=0x8664, dll="kernel32.dll", fixed=None):
    """Minimum on-disk PE32+ data to exercise the parser. Never executed."""
    major, minor, patch = map(int, (fixed or version).split("."))
    fields = {
        "ProductName": product,
        "FileDescription": "TrueID Identity Agent",
        "InternalName": "net-identity-agent",
        "OriginalFilename": "net-identity-agent.exe",
        "LegalCopyright": "Copyright (c) 2025-2026 TadeuszWolfGang",
        "CompanyName": "TadeuszWolfGang",
        "ProductVersion": version + ".0",
        "FileVersion": version + ".0",
    }
    words = [major << 16 | minor, patch << 16] * 2
    body = info(
        "VS_VERSION_INFO",
        struct.pack("<13I", 0xFEEF04BD, 0x10000, *words, 63, 0, 0x40004, 1, 0, 0, 0),
        [
            info(
                "StringFileInfo",
                children=[info("040904b0", children=[info(k, v) for k, v in fields.items()])],
            )
        ],
    )
    data = bytearray(0x1000)
    data[:2] = b"MZ"

    def put(offset, fmt, *values):
        struct.pack_into("<" + fmt, data, offset, *values)

    put(60, "I", 128)
    put(128, "4sHHIIIHH", b"PE\0\0", arch, 1, 0, 0, 0, 240, 0x22)
    put(152, "H", 0x20B)
    put(152 + 108, "I", 16)
    put(152 + 112 + 8, "IIII", 0x1900, 40, 0x1000, 0x800)
    put(152 + 240 + 8, "IIII", 0xE00, 0x1000, 0xE00, 0x200)
    for i, key in enumerate([16, 1, 0x409]):
        put(0x200 + i * 24 + 14, "HII", 1, key, (i + 1) * 24 | (0x80000000 if i < 2 else 0))
    put(0x200 + 72, "II", 0x1080, len(body))
    data[0x280 : 0x280 + len(body)] = body
    put(0xB00 + 12, "II", 0x1A00, 0x1B00)
    data[0xC00 : 0xC00 + len(dll)] = dll.encode()
    return bytes(data)


class PE(unittest.TestCase):
    def test_x64_unsigned_version(self):
        actual = pe.inspect(fixture_image(), "1.2.3")
        self.assertEqual(actual["dlls"], ["kernel32.dll"])
        self.assertEqual(actual["strings"]["FileVersion"], "1.2.3.0")

    def test_bad_image(self):
        for img in (
            fixture_image(arch=0x14C),
            fixture_image(fixed="1.2.2"),
            fixture_image(product="Other"),
            fixture_image()[:800],
            fixture_image("1.2.4"),
        ):
            with self.assertRaises(ValueError):
                pe.inspect(img, "1.2.3")

    def test_signature_directory_is_not_unsigned(self):
        data = bytearray(fixture_image())
        struct.pack_into("<II", data, 152 + 112 + 32, 0xF00, 16)
        with self.assertRaises(ValueError):
            pe.inspect(bytes(data), "1.2.3")


class Graph(unittest.TestCase):
    def test_graph(self):
        tree = (
            "0net-identity-agent v1.2.3 (C:\\path with spaces\\agent)|\n"
            "1lib v1.0.0|foo\n2a v1.0.0|flag\n1a v1.0.0|flag (*)\n"
        )
        root = "net-identity-agent", "1.2.3"
        edges, features = w.sbom.parse_tree(tree, root)
        self.assertEqual(edges[root], {("lib", "1.0.0"), ("a", "1.0.0")})
        self.assertEqual(features[("a", "1.0.0")], {"flag"})
        for bad in (
            tree.replace("1lib", "3lib"),
            tree + "nonsense\n",
            tree.replace("agent v1.2", "agent v1.5"),
            tree + tree,
        ):
            with self.assertRaises(ValueError):
                w.sbom.parse_tree(bad, root)

    def test_licenses(self):
        self.assertEqual(w.sbom.expression("MIT/Apache-2.0"), "MIT OR Apache-2.0")
        self.assertEqual(w.sbom.expression("Unlicense OR MIT"), "Unlicense OR MIT")
        for value in (None, "NonCommercial", "MIT AND LicenseRef-Proprietary", "MIT OR 0BSD AND Private"):
            with self.assertRaises(ValueError):
                w.sbom.expression(value)


OBJECT_NAMES = [
    "aes128gcmsiv-x86_64.obj",
    "aesni-gcm-avx512.obj",
    "aesni-gcm-x86_64.obj",
    "aesni-sha1-x86_64.obj",
    "aesni-sha256-x86_64.obj",
    "aesni-x86_64.obj",
    "aesni-xts-avx512.obj",
    "chacha-x86_64.obj",
    "chacha20_poly1305_x86_64.obj",
    "ghash-ssse3-x86_64.obj",
    "ghash-x86_64.obj",
    "md5-x86_64.obj",
    "p256-x86_64-asm.obj",
    "p256_beeu-x86_64-asm.obj",
    "rdrand-x86_64.obj",
    "rsaz-2k-avx512.obj",
    "rsaz-3k-avx512.obj",
    "rsaz-4k-avx512.obj",
    "rsaz-avx2.obj",
    "sha1-x86_64.obj",
    "sha256-x86_64.obj",
    "sha512-x86_64.obj",
    "trampoline-x86_64.obj",
    "vpaes-x86_64.obj",
    "x86_64-mont.obj",
    "x86_64-mont5.obj",
]


def sample(version, variant):
    binary = fixture_image(version=version)
    sha = w.sha(binary)
    pin = w.pin()
    return {
        "schema_version": 2,
        "purpose": "unsigned-release-input",
        "mode": "unsigned",
        "target": w.TARGETS[variant],
        "host": w.TARGETS["msvc"],
        "variant": variant,
        "version": version,
        "binary_sha256": sha,
        "binary_bytes": len(binary),
        "cargo_lock_sha256": w.lock_sha(),
        "checkout_commit": "a" * 40,
        "checkout_tree": "b" * 40,
        "workflow_ref": f"{w.REPO}/.github/workflows/release.yml@refs/tags/v{version}",
        "workflow_sha": "a" * 40,
        "ref": f"refs/tags/v{version}",
        "run_id": "10",
        "run_attempt": "1",
        "runner": "win25",
        "runner_version": "20261101.1.0",
        "toolchain": pin + "-" + w.TARGETS["msvc"],
        "rustc": "rustc " + pin,
        "cargo": "cargo " + pin,
        "c_compiler": "cl.exe 19.1.0.0",
        "resource_compiler": "rc.exe 10.0.26100.1",
        "linker": "link.exe 14.1.0.0",
        "linker_sha256": "c" * 64,
        "job": variant,
        "dry_run_termination": "NATURAL_ZERO",
        "dry_run_native_exit": 0,
        "dry_run_process_closed": True,
        "graceful_exit_proven": False,
        "termination_cause_proven": False,
        "signature": "NotSigned",
        "dlls": ["kernel32.dll"],
        "lifecycle": "not-run",
        "transitive_dlls": [{"name": "kernel32.dll", "version": "1", "sha256": "3" * 64}],
        "nasm": {
            "version": "2.16.03",
            "sha256": w.NASM,
            "prebuilt": False,
            "source_assembly": True,
            "aws_lc_sys": w.aws_version(),
            "object_count": 26,
            "objects": [{"name": n, "sha256": "1" * 64} for n in OBJECT_NAMES],
        },
        "powershell_version": "7.4",
        "dotnet_framework_description": ".NET",
        "tree_sha256": "2" * 64,
    }


class Receipt(unittest.TestCase):
    def test_measurement(self):
        v = w.version()
        m = sample(v, "msvc")
        exe = fixture_image(v)
        w.validate_measurement(m, "msvc", exe)
        for key, bad in [
            ("target", w.TARGETS["mingw"]),
            ("version", "1.2.3.4"),
            ("binary_sha256", "0" * 64),
            ("signature", "Valid"),
            ("signature", "HashMismatch"),
            ("dry_run_native_exit", -1),
            ("dry_run_process_closed", False),
            ("mode", "signed"),
            ("mode", "fallback"),
            ("checkout_commit", "f" * 40),
            ("cargo_lock_sha256", "f" * 64),
            ("dlls", ["libgcc.dll"]),
            ("nasm", dict(m["nasm"], prebuilt=True)),
            ("nasm", dict(m["nasm"], objects=[])),
            ("run_id", "abc"),
            ("workflow_ref", "other"),
            ("ref", "refs/heads/main"),
            ("workflow_ref", m["workflow_ref"].replace("release.yml", "other.yml")),
            ("job", "mingw"),
            ("schema_version", 2.0),
            ("binary_bytes", float(len(exe))),
            ("unexpected", "unstructured field"),
            ("c_compiler", "gcc"),
            ("run_attempt", "2"),
            ("c_compiler", "cl.exe 0.0.0.0"),
            ("linker", "link.exe 14.1"),
            ("resource_compiler", "rc.exe 10.0.26100.1 (WinBuild)"),
            ("runner", "self-hosted"),
            ("linker", "unknown"),
            ("toolchain", "stable"),
            ("nasm", dict(m["nasm"], sha256="0" * 64)),
            (
                "nasm",
                dict(
                    m["nasm"],
                    objects=[
                        dict(item, name=f"wrong{i}.obj") for i, item in enumerate(m["nasm"]["objects"])
                    ],
                ),
            ),
            ("nasm", dict(m["nasm"], object_count=1, objects=m["nasm"]["objects"][:1])),
        ]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                w.validate_measurement(dict(m, **{key: bad}), "msvc", exe)
        closed = dict(m, dry_run_native_exit=-1, dry_run_termination="STOP_REQUESTED_SETTLED_SENTINEL")
        w.validate_measurement(closed, "msvc", exe)
        with self.assertRaises(ValueError):
            w.validate_measurement(dict(closed, graceful_exit_proven=True), "msvc", exe)
        with self.assertRaises(ValueError):
            w.validate_measurement(dict(closed, transitive_dlls=[]), "msvc", exe)

    def test_mingw_toolchain_and_source(self):
        v = w.version()
        exe = fixture_image(v)
        compiler = "WinLibs GCC 16.2.0 POSIX SEH MinGW-w64 14.0.0 UCRT r2"
        m = dict(
            sample(v, "mingw"),
            linker=compiler,
            c_compiler=compiler,
            linker_sha256=w.WINLIBS,
            resource_compiler="GNU windres (GNU Binutils) 2.45",
            runner="win25-vs2026",
        )
        w.validate_measurement(m, "mingw", exe)
        for field in ("linker", "c_compiler", "resource_compiler", "linker_sha256"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                w.validate_measurement(dict(m, **{field: "untrusted"}), "mingw", exe)
        ref = "refs/pull/42/merge"
        candidate = dict(
            m,
            mode="validation",
            purpose="ci-build-candidate-only",
            ref=ref,
            workflow_ref=f"{w.REPO}/.github/workflows/windows-agent-smoke.yml@{ref}",
        )
        w.validate_measurement(candidate, "mingw", exe)
        with self.assertRaises(ValueError):
            w.validate_measurement(dict(candidate, mode="unsigned"), "mingw", exe)
        with self.assertRaises(ValueError):
            w.validate_measurement(dict(candidate, checkout_commit="b" * 40), "mingw", exe)

    def test_import_allowlist(self):
        version = w.version()
        sample_msvc = sample(version, "msvc")

        def verify(dll):
            image = fixture_image(version, dll=dll)
            measured = dict(sample_msvc, dlls=[dll], binary_sha256=w.sha(image))
            return w.validate_measurement(measured, "msvc", image)

        for dll in (
            "kernel32.dll",
            "ucrtbase.dll",
            "vcruntime140_1.dll",
            "api-ms-win-core-synch-l1-2-0.dll",
            "api-ms-win-crt-runtime-l1-1-0.dll",
        ):
            self.assertEqual(verify(dll)["dlls"], [dll])
        for dll in (
            "unexpected.dll",
            "api-ms-win-unknown-l1-2-0.dll",
            "vcruntime140d.dll",
            "api-ms-win-crt-unexpected-l1-1-0.dll",
            "libwinpthread-1.dll",
        ):
            with self.subTest(dll=dll), self.assertRaises(ValueError):
                verify(dll)

    def test_archive(self):
        members = {n: ("test:" + n).encode() for n in w.MEMBERS}
        data = w.archive(members)
        self.assertEqual(data, w.archive(dict(reversed(members.items()))))
        self.assertEqual(w.read_archive(data), members)
        for bad in (b"prefix" + data, data + b"suffix", data[:100], data.replace(b"test:", b"data:", 1)):
            with self.assertRaises((ValueError, zipfile.BadZipFile)):
                w.read_archive(bad)
        for name in (
            "extra.dll",
            "../esc",
            "LICENSE",
            "net-identity-agent.EXE",
            "C:\\unsafe",
            "subdir/agent.exe",
            "net-identity-agent.exe:stream",
        ):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as z:
                for n, value in members.items():
                    z.writestr(n, value)
                if name == "LICENSE":
                    with self.assertWarns(UserWarning):
                        z.writestr(name, b"bad")
                else:
                    z.writestr(name, b"bad")
            with self.subTest(name=name), self.assertRaises(ValueError):
                w.read_archive(buf.getvalue())


def offline_fixture(folder, case):
    """Prepare a synthetic build and a local registry with test-only native pins."""
    import tarfile

    v = w.version()
    aws = w.aws_version()
    base = folder / "registry"
    cache = base / "cache/index"
    cache.mkdir(parents=True)
    metadata = {"packages": [], "resolve": {"nodes": []}}
    packages = []
    names = (w.sbom.AGENT, w.sbom.WIRE, "aws-lc-sys", "libsqlite3-sys")
    tree = []
    for name, ver in zip(names, (v, v, aws, "1.0.0")):
        registry = name not in names[:2]
        deps = names[1:] if name == names[0] else []
        record = {"name": name, "version": ver, "dependencies": list(deps)}
        key = name + "-" + ver
        metadata["packages"].append(
            dict(
                record,
                id=name,
                targets=[{"kind": ["lib"]}],
                license="MIT",
                source=w.sbom.REGISTRY if registry else None,
                manifest_path=str(base / "src/index" / key / "Cargo.toml"),
            )
        )
        metadata["resolve"]["nodes"].append(
            {"id": name, "deps": [{"pkg": n, "dep_kinds": [{"kind": None}]} for n in deps]}
        )
        feature = "bundled" if name == "libsqlite3-sys" else ""
        tree.append(f"{0 if deps else 1}{name} v{ver}|{feature}\n")
        if registry:
            arc = cache / (key + ".crate")
            contents = {
                "Cargo.toml": f'[package]\nname="{name}"\nversion="{ver}"\nlicense="MIT"\n',
                "LICENSE": "test fixture notice",
            }
            if name == "aws-lc-sys":
                contents.update(
                    {
                        "aws-lc/include/openssl/base.h": '#define AWSLC_VERSION_NUMBER_STRING "1.0.0"',
                        "aws-lc/LICENSE": "fixture",
                        "aws-lc/third_party/fiat/LICENSE": "fixture",
                    }
                )
            else:
                contents["sqlite3/sqlite3.h"] = (
                    '/* author disclaims copyright */\n#define SQLITE_VERSION "1.0.0"'
                )
            with tarfile.open(arc, "w:gz") as tg:
                for entry, contents in contents.items():
                    info = tarfile.TarInfo(key + "/" + entry)
                    info.size = len(contents)
                    tg.addfile(info, io.BytesIO(contents.encode()))
            record.update(source=w.sbom.REGISTRY, checksum=w.sha(arc.read_bytes()))
        packages.append(record)
    measurement = sample(v, "msvc")
    measurement.update(
        mode="local",
        purpose="offline-test-only",
        job=None,
        runner=None,
        runner_version=None,
        checkout_commit=None,
        checkout_tree=None,
        ref=None,
        workflow_ref=None,
        workflow_sha=None,
        run_id=None,
        run_attempt=None,
    )
    raw = "".join(tree).encode()
    measurement["tree_sha256"] = w.sha(raw)
    (folder / "tree.txt").write_bytes(raw)
    (folder / "metadata.json").write_bytes(w.encoded(metadata))
    (folder / w.EXE).write_bytes(fixture_image(v))
    (folder / "build.json").write_bytes(w.encoded(measurement))
    pins = {p["name"]: (p["checksum"], "1.0.0") for p in packages if p["name"] in w.sbom.NATIVE}
    case.enterContext(patch.object(w.sbom, "NATIVE_PINS", pins))
    return {"package": packages}


class RoundTrip(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.out = self.root / "unsigned output"
        self.lock = offline_fixture(self.root, self)
        original = w.sbom.toml
        self.enterContext(
            patch.object(w.sbom, "toml", lambda key: self.lock if key == "Cargo.lock" else original(key))
        )
        self.enterContext(patch.object(w.sbom, "_tool_notices", return_value=["fixture"]))
        self.enterContext(patch.dict(os.environ, {}, clear=True))

    def produce(self):
        return w.package("msvc", self.root / w.EXE, self.root / "build.json", self.out, local=True)

    def seal(self, receipt, *changes):
        report = {key: receipt["metadata"][key] for key in w.SMOKE_KEYS}
        report["lifecycle"] = "passed"
        for change in changes:
            report.update(change)
        path = self.root / "report.json"
        path.write_bytes(w.encoded(report))
        return w.seal(self.out, "msvc", path)

    def test_seal_refuses_bad_reports_and_reuse(self):
        receipt = self.produce()
        with self.assertRaises((ValueError, FileNotFoundError)):
            w.verify(self.out, "msvc")
        for bad in [
            {"signature": "Valid"},
            {"lifecycle": "not-run"},
            {"binary_sha256": "0" * 64},
            {"dry_run_process_closed": False},
            {"extra": "redacted"},
        ]:
            with self.assertRaises(ValueError):
                self.seal(receipt, bad)
        sealed = self.seal(receipt)
        self.assertEqual(sealed["extracted"]["lifecycle"], "passed")
        with self.assertRaises((ValueError, FileNotFoundError)):
            self.seal(receipt)

    def test_exact_extraction_and_not_promotable(self):
        receipt = self.produce()
        self.assertEqual(receipt["purpose"], "local-rehearsal")
        self.assertTrue(all(v is None for v in receipt["source"].values()))
        extracted = self.root / "new folder"
        self.assertEqual(w.verify(self.out, "msvc", extracted, pending=True), receipt)
        sealed = self.seal(receipt)
        self.assertEqual(w.verify(self.out, "msvc"), sealed)
        self.assertEqual(sorted(p.name for p in extracted.iterdir()), w.MEMBERS)
        self.assertEqual((extracted / w.EXE).read_bytes(), (self.root / w.EXE).read_bytes())
        with self.assertRaises(FileExistsError):
            w.verify(self.out, "msvc", extracted)
        with self.assertRaises(ValueError):
            self.produce()

    def test_cli_requires_explicit_pending_extraction(self):
        receipt = self.produce()
        args = ["windows.py", "verify", "--variant", "msvc", "--directory", str(self.out)]
        extracted = self.root / "producer extraction"

        def verify(*flags):
            with patch.object(w.sys, "argv", args + list(flags)), patch("builtins.print"):
                w.main()

        with self.assertRaises(ValueError):
            verify("--extract", str(extracted))
        self.assertFalse(extracted.exists())
        with self.assertRaises(ValueError):
            verify("--pending")
        verify("--pending", "--extract", str(extracted))
        self.assertTrue((extracted / w.EXE).exists())
        self.seal(receipt)
        verify("--extract", str(self.root / "sealed extraction"))
        with self.assertRaises(ValueError):
            verify("--pending", "--extract", str(self.root / "unexpected extraction"))

    def test_tampering(self):
        self.seal(self.produce())
        for file in self.out.iterdir():
            good = file.read_bytes()
            if file.suffix == ".zip":
                bad = good.replace(b"Identity Agent", b"Tampered Agent", 1)
            else:
                bad = good.replace(b'"msvc"', b'"mingw"').replace(b"SHA-256", b"SHA-512")
            self.assertNotEqual(bad, good)
            file.write_bytes(bad)
            with self.assertRaises((ValueError, zipfile.BadZipFile)):
                w.verify(self.out, "msvc")
            file.write_bytes(good)
            w.verify(self.out, "msvc")

    def test_registry_and_graph_integrity(self):
        self.lock["package"][-1]["checksum"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "crate checksum"):
            self.produce()
        with (self.root / "tree.txt").open("a") as out:
            out.write("1unrelated v1.0.0|\n")
        with self.assertRaisesRegex(ValueError, "stale dependency tree"):
            self.produce()

    def test_local_rehearsal_cache_override(self):
        cache = self.root / "registry/cache/index"
        args = ("msvc", self.root / w.EXE, self.root / "build.json", self.out)
        with self.assertRaisesRegex(ValueError, "cache overrides"):
            w.package(*args, cache=cache)
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}), self.assertRaises(ValueError):
            w.package(*args, local=True, cache=cache)
        with self.assertRaisesRegex(ValueError, "missing or excessive crate"):
            w.package(*args, local=True, cache=cache / "missing")
        self.assertEqual(w.package(*args, local=True, cache=cache)["purpose"], "local-rehearsal")

    def test_semantic_graph_and_receipt(self):
        receipt = self.produce()
        data = (self.out / receipt["sbom"]["name"]).read_bytes()
        manifest = w.read_archive((self.out / receipt["zip"]["name"]).read_bytes())

        def verify(change):
            bill = w.sbom.loads(data)
            change(bill)
            return w.sbom.validate(
                bill,
                w.TARGETS["msvc"],
                w.version(),
                manifest[w.sbom.NOTICE],
                receipt["metadata"],
                receipt["pe"],
            )

        self.assertEqual(verify(lambda b: None), 6)
        for change in (
            lambda b: b.update(version=True),
            lambda b: b["dependencies"][-1].update(extra=True),
            lambda b: b["dependencies"].pop(),
            lambda b: b["components"][-1].update(extra=True),
            lambda b: b["components"][-1].update(version="1.1.1"),
            lambda b: b["components"][-2].update(version="5.6.1"),
            lambda b: b["components"][0]["licenses"][0].update(expression="Apache-2.0"),
            lambda b: b["metadata"]["component"]["licenses"][0].update(expression="Apache-2.0"),
            lambda b: b["components"][-1].update(description="unreviewed data"),
            lambda b: b["components"][-1]["properties"][0].update(name="other"),
            lambda b: b["metadata"]["component"]["properties"][1].update(value="build-only"),
            lambda b: b["components"][0]["properties"][0].update(value="untrusted/path"),
            lambda b: b["components"].append(b["components"][0]),
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify(change)


if __name__ == "__main__":
    unittest.main()
