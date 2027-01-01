from pathlib import Path
import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from unittest.mock import patch
from scripts.release import platforms as p


class LinuxTests(unittest.TestCase):
    def test_buildx_exports_verified_image(self):
        with tempfile.TemporaryDirectory() as work:
            data = Path(work)
            path = data / "image.tar"
            tag = "trueid:example-arm64"
            with patch.object(p.subprocess, "run") as build:
                p.export_image(["docker", "buildx", "build"], path, tag)
                build.assert_called_once_with(
                    [
                        "docker",
                        "buildx",
                        "build",
                        "--provenance=false",
                        "--output",
                        f"type=docker,dest={path}",
                        "-t",
                        tag,
                        ".",
                    ],
                    check=True,
                )
            with (
                patch.object(p, "docker", return_value="existing"),
                patch.object(p.subprocess, "run") as load,
            ):
                with self.assertRaises(ValueError):
                    p.load_image(b"verified image", tag)
                load.assert_not_called()
            with patch.object(p, "docker", return_value=""), patch.object(p.subprocess, "run") as load:
                p.load_image(b"verified image", tag)
                load.assert_called_once_with(
                    ["docker", "image", "load"], input=b"verified image", check=True, timeout=300
                )

    def test_notices_required_even_if_both_manifests_are_replaced(self):
        files = p.installer_sources()
        files.update({"runtime/bin/" + n: b"binary" for n in p.BINS})
        for replacement in (None, b"unrelated attribution"):
            if replacement is not None:
                files["runtime/THIRD-PARTY-NOTICES.txt"] = replacement
            files["runtime/SHA256SUMS"] = p.installer_sums(files, "runtime/")
            files["SHA256SUMS"] = p.installer_sums(files, "")
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                p.verify_installer(files, "arm64")

    def test_installer(self):
        catalog = b"component A\nlicense text\nNOTICE\n"
        self.enterContext(patch.object(p.notices, "CATALOG", hashlib.sha256(catalog).hexdigest()))
        files = p.installer_sources()
        files.update({"runtime/bin/" + n: b"binary" for n in p.BINS})
        prefix = p.notices.header("arm64", {name: b"binary" for name in p.BINS})
        files[p.NOTICE] = prefix + catalog
        files["runtime/SHA256SUMS"] = p.installer_sums(files, "runtime/")
        files["SHA256SUMS"] = p.installer_sums(files, "")
        p.verify_installer(files, "arm64")
        with self.assertRaises(ValueError):
            p.verify_installer(files, "amd64")
        for changed in (catalog + catalog, catalog[12:], catalog[:-8], catalog.replace(b"A", b"B")):
            altered = {**files, p.NOTICE: prefix + changed}
            altered["runtime/SHA256SUMS"] = p.installer_sums(altered, "runtime/")
            altered["SHA256SUMS"] = p.installer_sums(altered, "")
            with self.assertRaisesRegex(ValueError, "Linux inventory"):
                p.verify_installer(altered, "arm64")
        for n in (
            "install.sh",
            p.NOTICE,
            "runtime/bin/trueid-engine",
            "runtime/SHA256SUMS",
            "SHA256SUMS",
            "runtime/extra",
        ):
            with self.subTest(n=n), self.assertRaises(ValueError):
                p.verify_installer({**files, n: b"changed"}, "arm64")
        with self.assertRaises(ValueError):
            p.verify_installer({k: v for k, v in files.items() if k != "install.sh"}, "arm64")
        files["install.sh"] = b"changed"
        files["SHA256SUMS"] = p.installer_sums(files, "")
        with self.assertRaises(ValueError):
            p.verify_installer(files, "arm64")

    def test_os_licenses(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            entries = []
            for n in ("libc6", "libgcc-s1", "tzdata", "ca-certificates", "base-files"):
                (folder / n).mkdir()
                (folder / n / "copyright").write_bytes(b"fixture")
                entries.append(f"Package: {n}\nVersion: 1.0".encode())
            data = b"\n\n".join(entries)
            common = folder / "common"
            common.mkdir()
            (common / "MIT").write_bytes(b"fixture")
            names = ["usr/share/doc/" + n.name + "/copyright" for n in folder.iterdir() if n != common]
            names.append("usr/share/common-licenses/MIT")
            digest = hashlib.sha256(b"fixture").hexdigest()
            expected = "".join(name + "\n" + digest + "\n" for name in sorted(names)).encode()
            self.enterContext(patch.object(p, "OS_LICENSES", hashlib.sha256(expected).hexdigest()))
            self.assertEqual(p.os_notices(data, folder, common).count(b"fixture"), 5)
            for invalid in (entries[:-1], entries + [entries[0]], [entries[1]] + entries[1:]):
                with self.assertRaises(ValueError):
                    p.os_notices(b"\n\n".join(invalid), folder, common)
            for path in (folder / "libc6" / "copyright", common / "MIT"):
                for bad in (b"", b"substitution"):
                    path.write_bytes(bad)
                    with self.assertRaises(ValueError):
                        p.os_notices(data, folder, common)
                path.write_bytes(b"fixture")

    def test_compiler_evidence(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            binary = folder / "trueid"
            binary.write_bytes(b"release")
            row = dict(reason="compiler-artifact", package_id="id", features=["tls"],
                       target={"name": "trueid", "kind": ["bin"]}, profile={"test": False},
                       executable=str(binary))
            finish = dict(reason="build-finished", success=True)

            def read(rows):
                path = folder / "build"
                path.write_bytes(b"\n".join(json.dumps(item).encode() for item in rows))
                return p.notices.compiled(path, {"id": ("cli", "1")}, {"trueid"}, folder)

            self.assertEqual(read([row, finish]), {("cli", "1"): {"tls"}})
            for invalid in ([row], [finish], [row, row, finish],
                            [dict(row, profile={"test": True}), finish]):
                with self.assertRaises(ValueError):
                    read(invalid)

    def test_image_identity(self):
        files = {}

        def blob(raw):
            sha = hashlib.sha256(raw).hexdigest()
            files["blobs/sha256/" + sha] = raw
            return {"digest": "sha256:" + sha, "size": len(raw)}

        def data(f):
            return json.dumps(f).encode()

        layer = blob(b"layer")
        config = blob(
            data(
                {
                    "architecture": "amd64",
                    "os": "linux",
                    "rootfs": {"type": "layers", "diff_ids": [layer["digest"]]},
                }
            )
        )
        annotations = {
            "io.containerd.image.name": "docker.io/library/example:tag",
            "org.opencontainers.image.ref.name": "tag",
        }
        descriptor = {
            **blob(data({"schemaVersion": 2, "config": config, "layers": [layer]})),
            "annotations": annotations,
        }
        files.update(
            {
                "oci-layout": data({"imageLayoutVersion": "1.0.0"}),
                "index.json": data({"schemaVersion": 2, "manifests": [descriptor]}),
                "manifest.json": data(
                    [
                        {
                            "Config": "blobs/sha256/" + config["digest"][7:],
                            "RepoTags": ["example:tag"],
                            "Layers": ["blobs/sha256/" + layer["digest"][7:]],
                        }
                    ]
                ),
            }
        )

        def verify(mapping, cpu="amd64", tag="example:tag"):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as archive:
                for n, body in mapping.items():
                    info = tarfile.TarInfo(n)
                    info.size = len(body)
                    archive.addfile(info, io.BytesIO(body))
            buf.seek(0)
            with tarfile.open(fileobj=buf) as archive:
                return p.image_ids(archive, tag, cpu)

        self.assertEqual(verify(files), {config["digest"], descriptor["digest"]})
        for name in (*files, "surprise"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                verify({**files, name: b"{}"})
        with self.assertRaises(ValueError):
            verify(files, cpu="arm64")
        with self.assertRaises(ValueError):
            verify(files, tag="other")
        for key in annotations:
            changed = {**descriptor, "annotations": {**annotations, key: "other"}}
            with self.assertRaises(ValueError):
                verify({**files, "index.json": data({"schemaVersion": 2, "manifests": [changed]})})
        # Replacing a layer and rehashing the wrapper cannot change the image
        # identified by the original config on a classic Docker store.
        del files["blobs/sha256/" + layer["digest"][7:]]
        del files["blobs/sha256/" + descriptor["digest"][7:]]
        substitute = blob(b"other")
        descriptor = {
            **blob(data({"schemaVersion": 2, "config": config, "layers": [substitute]})),
            "annotations": annotations,
        }
        files["index.json"] = data({"schemaVersion": 2, "manifests": [descriptor]})
        files["manifest.json"] = files["manifest.json"].replace(
            layer["digest"][7:].encode(), substitute["digest"][7:].encode()
        )
        with self.assertRaises(ValueError):
            verify(files)

    def test_artifacts(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            files = {"LICENSE": b"license", "bin/server": b"example"}
            a, b = folder / "a", folder / "b"
            p.pack(a, "trueid", files)
            p.pack(b, "trueid", files)
            self.assertEqual(a.read_bytes(), b.read_bytes())
            with self.assertRaises(FileExistsError):
                p.pack(a, "trueid", files)
            for name in (
                ".",
                "/root",
                "../file",
                "dir//file",
                "fake.key",
                "x\\.env",
                "dir/.env",
                "x\nnext",
            ):
                with self.assertRaises(ValueError):
                    p.pack(folder / "bad", "trueid", {name: b"value"})
            with self.assertRaises(ValueError):
                p.pack(folder / "bad", "../escape", files)

    def test_version(self):
        for arch in ("amd64", "arm64"):
            files = p.compose(arch)
            self.assertIn(f"trueid:{p.r.version()}-{arch}".encode(), files["docker-compose.yml"])
            self.assertNotIn(b"build: .", files["docker-compose.yml"])
            self.assertNotIn(".env", files)
