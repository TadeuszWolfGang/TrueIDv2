"""Offline release contract checks. The real producer also tests a clean venv."""

import io
import json
from pathlib import Path
import tempfile
import tomllib
import unittest
from unittest.mock import patch
import zipfile

from scripts.release import sycope_package as s


class SycopePackageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.version = s.release.version()
        self.lock = tomllib.loads((s.ROOT / s.PREFIX / "uv.lock").read_text())

    def test_inventory_and_neutral_configuration(self):
        files = s.sources(self.version)
        self.assertEqual(len(files), 19)
        self.assertFalse(any("state/" in p or p.endswith((".log", ".pem", ".key")) for p in files))
        cfg = json.loads(files[s.PREFIX + "config.json"])
        for key in ("sycope_login", "sycope_pass", "trueid_api_key"):
            self.assertEqual(cfg[key], "")
        self.assertEqual(cfg["trueid_host"], "https://127.0.0.1:3000")
        self.assertEqual(cfg["sycope_host"], "https://127.0.0.1")
        self.assertEqual(cfg["lookup_write_mode"], "disabled")
        self.assertIs(cfg["enable_event_index"], False)
        self.assertIn(f"v{self.version}".encode(), files["README.md"])
        self.assertNotIn(b"192.168.1.14", b"".join(files.values()))

    def test_extracted_verification_scope(self):
        files = s.sources(self.version)
        data = s.archive(files)
        s.verify(data, files)
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            guide = archive.read("trueid-sycope/README.md").decode()
        for term in (f"trueid-{self.version}-sycope.zip", "SHA256SUMS",
                     f"trueid-{self.version}-verification.json", "platforms",
                     "no Sycope attestation or Authenticode signature"):
            self.assertIn(term, guide)
        self.assertNotIn("and release provenance", guide)

    def test_missing_extra_or_duplicate_dependencies(self):
        pkgs = self.lock["package"]
        self.assertEqual(len(s.wheels(self.lock)), 5)
        for invalid in [pkgs[:-1], pkgs + pkgs[:1], pkgs + [{"name": "another"}]]:
            with self.assertRaises(ValueError):
                s.wheels({**self.lock, "package": invalid})

    def test_untrusted_lock_input_rejected_before_fetch(self):
        pkg = self.lock["package"][0]
        real = pkg["wheels"][0]
        for field, value in [
            ("url", real["url"].replace("pythonhosted.org", "example.org")),
            ("url", real["url"].replace("https:", "http:")),
            ("url", real["url"] + "?x=1"),
            ("url", real["url"].replace("py3-none-any", "cp311-none-any")),
            ("hash", "sha256:xyz"),
            ("size", 0),
            ("size", 1 << 30),
        ]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                pkg["wheels"] = [{**real, field: value}]
                s.wheels(self.lock)
        pkg["wheels"] = [real, real]
        with self.assertRaises(ValueError):
            s.wheels(self.lock)

    def test_corrupt_or_linked_offline_input_never_falls_back_to_network(self):
        wheel = s.wheels(self.lock)[0]
        path = self.base / wheel.filename
        with patch.object(s, "download", side_effect=AssertionError):
            with self.assertRaises((ValueError, FileNotFoundError)):
                s.read_wheel(wheel, self.base)
            path.write_bytes(b"x" * wheel.size)
            with self.assertRaises(ValueError):
                s.read_wheel(wheel, self.base)
            target = self.base / "other"
            path.rename(target)
            path.symlink_to(target)
            with self.assertRaises(ValueError):
                s.read_wheel(wheel, self.base)

    def test_network_bytes_also_require_exact_size_and_hash(self):
        wheel = s.wheels(self.lock)[0]
        for data in [b"", b"x" * wheel.size, b"x" * (wheel.size + 1)]:
            with patch.object(s, "download", return_value=data), self.assertRaises(ValueError):
                s.read_wheel(wheel, None)

    def test_refuse_redirect_before_following(self):
        with self.assertRaises(ValueError):
            s.NoRedirect().redirect_request(None, None, 302, "", {}, "https://example.invalid/")

    def test_wheel_metadata_notices_and_paths(self):
        wheel = next(w for w in s.wheels(self.lock) if w.name == "requests")
        base = f"requests-{wheel.version}.dist-info/"
        entries = {
            base + "METADATA": f"Name: requests\nVersion: {wheel.version}\nLicense: Apache-2.0\n",
            base + "licenses/LICENSE": "test",
            base + "licenses/NOTICE": "test",
        }

        def verify(files):
            stream = io.BytesIO()
            with zipfile.ZipFile(stream, "w") as z:
                for name, body in files.items():
                    z.writestr(name, body)
            s.verify_wheel(wheel, stream.getvalue())

        verify(entries)
        for bad in ["requests/a.pth", "requests/../foo.py", "other/entry.py", "requests/ext.dll"]:
            with self.subTest(path=bad), self.assertRaises(ValueError):
                verify({**entries, bad: ""})
        with self.assertRaises(ValueError):
            verify({**entries, base + "METADATA": "Name: unexpected"})
        for required in ("LICENSE", "NOTICE"):
            with self.subTest(name=required), self.assertRaises(ValueError):
                verify({k: v for k, v in entries.items() if not k.endswith(required)})

    def test_reproducibility_and_exact_archive(self):
        files = {"b": b"2", "a": b"1"}
        data = s.archive(files)
        self.assertEqual(data, s.archive(dict(reversed(list(files.items())))))
        s.verify(data, files)
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            self.assertEqual(z.namelist(), ["trueid-sycope/a", "trueid-sycope/b"])
            self.assertTrue(all(x.date_time == (1980, 1, 1, 0, 0, 0) for x in z.infolist()))
        for bad in [{"a": b"2", "b": b"1"}, {"a": b"1"}, {**files, "state/key": b"x"}]:
            with self.assertRaises(ValueError):
                s.verify(s.archive(bad), files)
        for path in ["../secret", "a/../../c", "outside", "/absolute", "a\\back"]:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as z:
                z.writestr(path, b"x")
            with self.assertRaises(ValueError):
                s.verify(buf.getvalue(), files)

    def test_no_mixed_version_or_overwrite(self):
        out = self.base / "out"
        out.mkdir()
        with (
            patch.object(s, "download", side_effect=AssertionError),
            patch.object(s.sys, "version_info", (3, 11)),
        ):
            with self.assertRaises(ValueError):
                s.build(out, self.version + "0")
            existing = out / "unrelated"
            existing.write_bytes(b"untouched")
            with self.assertRaises(ValueError):
                s.build(out, self.version)
            self.assertEqual(existing.read_bytes(), b"untouched")

    def test_incomplete_install_releases_nothing(self):
        with (
            patch.object(s, "payload", return_value={"README.md": b"test"}),
            patch.object(s, "offline_check", side_effect=RuntimeError("test failed")),
            patch.object(s.sys, "version_info", (3, 11)),
        ):
            with self.assertRaises(RuntimeError):
                s.build(self.base, self.version)
        self.assertEqual(list(self.base.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
