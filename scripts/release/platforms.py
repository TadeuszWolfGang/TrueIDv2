"""Non-Windows producers for the same release. No remote writes."""

import argparse
import gzip
import hashlib
import io
import re
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tarfile
import tempfile

if __package__:
    from . import release as r
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import release as r

TEMPLATES = Path(__file__).resolve().parent / "templates"
BINS = ("trueid-engine", "trueid-web", "trueid", "trueid-key", "trueid-probe")


def safe(n):
    p = PurePosixPath(n)
    r.require(
        p.parts
        and n.isprintable()
        and str(p) == n
        and not p.is_absolute()
        and ".." not in p.parts
        and "\\" not in n
        and ".env" not in p.parts
        and p.suffix not in (".db", ".key", ".pem", ".pdb", ".log", ".sqlite3"),
        "unsafe package path",
    )


def pack(dst, root, files):
    safe(root)
    for n in files:
        safe(n)
    with (
        dst.open("xb") as f,
        gzip.GzipFile(filename="", fileobj=f, mode="wb", mtime=0) as g,
        tarfile.open(fileobj=g, mode="w", format=tarfile.GNU_FORMAT) as z,
    ):
        for n, b in sorted(files.items()):
            t = tarfile.TarInfo(root + "/" + n)
            t.mode = 0o755 if n.endswith(".sh") or "/bin/" in "/" + n else 0o644
            t.size = len(b)
            z.addfile(t, io.BytesIO(b))
    with tarfile.open(dst) as z:
        r.require([e.name for e in z] == [root + "/" + n for n in sorted(files)], "archive layout")
        for e in z:
            r.require(
                e.isfile() and z.extractfile(e).read() == files[e.name[len(root) + 1 :]], "archive bytes"
            )


def compose(cpu):
    allow = (
        "docker-compose.agents.yml",
        "docker-compose.https.yml",
        "docker-compose.restore.yml",
        "docker-compose.tls.yml",
        ".env.example",
        "scripts/check_readiness.py",
        "scripts/docker_db.py",
        "scripts/docker_sqlite.py",
        "scripts/gen-certs.sh",
        "scripts/generate-secrets.sh",
    )
    files = {n: (r.ROOT / n).read_bytes() for n in allow}
    text = (r.ROOT / "docker-compose.yml").read_text()
    r.require(cpu in ("amd64", "arm64") and text.count("    build: .\n") == 2, "compose changes")
    files["docker-compose.yml"] = text.replace(
        "    build: .\n", f"    image: trueid:{r.version()}-{cpu}\n    pull_policy: never\n"
    ).encode()
    files["Makefile"] = (TEMPLATES / "Docker.mk").read_bytes()
    return files


def installer_sources():
    # Match scripts/package-systemd.sh and compare to the checkout, independently
    # of the hashes supplied by the bundle itself.
    mapping = {"install.sh": "scripts/install.sh"}
    for n in ("backup", "restore", "check-systemd", "generate-secrets"):
        mapping["runtime/scripts/" + n + ".sh"] = "scripts/" + n + ".sh"
    for n in (
        "trueid-check.service",
        "trueid-engine.service",
        "trueid-web.service",
        "trueid-backup.service",
        "trueid-backup.timer",
        "trueid.env.example",
    ):
        mapping["systemd/" + n] = "deploy/systemd/" + n
    for prefix in ("apps/web/assets", "crates/common/migrations"):
        for n in r.git("ls-files", "--", prefix).splitlines():
            mapping["runtime/" + n.split("/", 2)[2]] = n
    files = {n: (r.ROOT / src).read_bytes() for n, src in mapping.items()}
    oui = "data/oui.csv"
    files["runtime/oui.csv"] = (r.ROOT / oui).read_bytes() if r.git("ls-files", "--", oui) else b""
    return files


def installer_sums(files, prefix):
    lines = []
    for n, b in sorted(files.items()):
        if not n.startswith(prefix) or n == prefix + "SHA256SUMS":
            continue
        if not prefix and n.startswith("runtime/") and n != "runtime/SHA256SUMS":
            continue
        lines.append(hashlib.sha256(b).hexdigest() + "  " + n[len(prefix) :] + "\n")
    return "".join(lines).encode()


def verify_installer(files):
    expected = installer_sources()
    binaries = {"runtime/bin/" + n for n in BINS}
    r.require(
        set(files) == set(expected) | binaries | {"runtime/SHA256SUMS", "SHA256SUMS"}
        and all(files[n] == b for n, b in expected.items()),
        "installer contents",
    )
    for prefix in ("runtime/", ""):
        r.require(files[prefix + "SHA256SUMS"] == installer_sums(files, prefix), "installer checksum")


def systemd(path, cpu):
    files = {}
    with tarfile.open(path) as z:
        for t in z:
            if t.isdir():
                continue
            r.require(t.isfile() and t.name.startswith("trueid-systemd/"), "installer file set")
            name = t.name.split("/", 1)[1]
            safe(name)
            r.require(name not in files, "duplicate installer file")
            files[name] = z.extractfile(t).read()
    verify_installer(files)
    for n in BINS:
        b = files["runtime/bin/" + n]
        r.require(
            b[:6] == b"\x7fELF\x02\x01"
            and int.from_bytes(b[18:20], "little") == {"amd64": 62, "arm64": 183}[cpu],
            "wrong ELF",
        )
    return files


def docker(*args):
    return subprocess.check_output(["docker", *map(str, args)], text=True, timeout=300).strip()


def image_ids(z, tag, cpu):
    # Docker's classic store identifies images by the raw config digest. The
    # containerd store can return the digest of the OCI manifest instead.
    files = {}
    for blob in z:
        if blob.isdir():
            continue
        safe(blob.name)
        r.require(blob.isfile() and blob.name not in files, "duplicate or unsafe image entry")
        files[blob.name] = blob
    expected = {"index.json", "oci-layout", "manifest.json"}
    r.require(expected <= set(files), "OCI export required")

    def read(name):
        return r.loads(z.extractfile(files[name]).read())

    def validate(descriptor):
        digest = descriptor.get("digest", "")
        r.require(re.fullmatch("sha256:[0-9a-f]{64}", digest), "OCI digest")
        name = "blobs/sha256/" + digest[7:]
        r.require(
            name in files
            and files[name].size == descriptor["size"]
            and hashlib.file_digest(z.extractfile(files[name]), "sha256").hexdigest() == digest[7:],
            "OCI blob",
        )
        expected.add(name)
        return name

    r.require(read("oci-layout") == {"imageLayoutVersion": "1.0.0"}, "invalid OCI layout")
    index = read("index.json")
    r.require(index.get("schemaVersion") == 2 and len(index["manifests"]) == 1, "OCI index")
    (descriptor,) = index["manifests"]
    annotations = descriptor.get("annotations", {})
    r.require(
        annotations.get("io.containerd.image.name") == "docker.io/library/" + tag
        and annotations.get("org.opencontainers.image.ref.name") == tag.split(":")[-1],
        "unexpected OCI tag",
    )
    manifest = read(validate(descriptor))
    r.require(manifest.get("schemaVersion") == 2 and manifest.get("layers"), "OCI manifest")
    config_path = validate(manifest["config"])
    layers = [validate(layer) for layer in manifest["layers"]]
    r.require(expected == set(files), "unexpected image contents")
    config = read(config_path)
    # Bind the actual layer bytes to the config too. A changed layer and
    # rehashed manifest must fail even when Docker returns only a config ID.
    diffs = []
    for path in layers:
        with z.extractfile(files[path]) as stream:
            if stream.peek(2)[:2] == b"\x1f\x8b":
                with gzip.GzipFile(fileobj=stream, mode="rb") as layer:
                    diff = hashlib.file_digest(layer, "sha256").hexdigest()
            else:
                diff = path.split("/")[-1]
            diffs.append("sha256:" + diff)
    r.require(config.get("rootfs") == {"type": "layers", "diff_ids": diffs}, "OCI filesystem drift")
    (docker_manifest,) = read("manifest.json")
    r.require(
        docker_manifest["Config"] == config_path
        and docker_manifest["Layers"] == layers
        and docker_manifest["RepoTags"] == [tag]
        and config["architecture"] == cpu
        and config["os"] == "linux",
        "image metadata",
    )
    return {descriptor["digest"], manifest["config"]["digest"]}


def export_image(cmd, path, tag):
    # BuildKit's direct single-image export avoids daemon-specific legacy
    # members that docker image save can add to a classic-store archive.
    r.require(not path.exists() and not path.is_symlink(), "existing image export")
    subprocess.run(
        cmd + ["--provenance=false", "--output", "type=docker,dest=" + str(path), "-t", tag, "."],
        check=True,
    )


def load_image(image, tag):
    r.require(
        not docker("image", "ls", "--quiet", "--filter", "reference=" + tag), "existing local image tag"
    )
    # Load exactly the bytes already validated in memory.
    subprocess.run(["docker", "image", "load"], input=image, check=True, timeout=300)


def linux(out, cpu, inputs, *, load=False):
    # inputs contains the two exports of the same single builder stage.
    image = (inputs / "image.tar").read_bytes()
    tag = f"trueid:{r.version()}-{cpu}"
    with tarfile.open(fileobj=io.BytesIO(image), mode="r:") as z:
        allowed_ids = image_ids(z, tag, cpu)
    files = systemd(inputs / f"trueid-systemd-linux-{cpu}.tar.gz", cpu)
    if load:
        load_image(image, tag)
    # Verify the exported image, never an unrelated container on the runner.
    actual = docker("image", "inspect", tag, "--format", "{{.Id}}")
    r.require(actual in allowed_ids, "local image identity")
    r.require(
        docker(
            "run",
            "--rm",
            "--network",
            "none",
            "--pull",
            "never",
            "--platform",
            "linux/" + cpu,
            actual,
            "/usr/local/bin/trueid",
            "--version",
        )
        == "trueid " + r.version(),
        "CLI version",
    )
    cid = docker("create", "--network", "none", "--pull", "never", "--platform", "linux/" + cpu, actual)
    try:
        with tempfile.TemporaryDirectory() as work:
            for src, dst in [
                ("/usr/local/bin", "bin"),
                ("/app/assets", "assets"),
                ("/app/migrations", "migrations"),
                ("/app/oui.csv", "oui.csv"),
            ]:
                docker("cp", cid + ":" + src, Path(work) / dst)
            observed = {
                "runtime/" + str(p.relative_to(work)): p.read_bytes()
                for p in Path(work).rglob("*")
                if p.is_file()
            }
            expected = {
                k: v
                for k, v in files.items()
                if k.startswith(("runtime/bin/", "runtime/assets/", "runtime/migrations/"))
                or k == "runtime/oui.csv"
            }
            r.require(observed == expected, "installer and Docker mismatch")
    finally:
        docker("rm", cid)
    for kind, items in [("docker", {**compose(cpu), "image.tar": image}), ("systemd", files)]:
        items["LICENSE"] = (r.ROOT / "LICENSE").read_bytes()
        items["README.md"] = (
            (TEMPLATES / (kind + ".md.in"))
            .read_text()
            .replace("@VERSION@", r.version())
            .replace("@ARCH@", cpu)
            .encode()
        )
        pack(out / f"trueid-{r.version()}-{kind}-linux-{cpu}.tar.gz", "trueid-" + kind, items)


def run(cpu, out):
    v = r.versions()
    r.require(
        not r.git("status", "--porcelain", "--untracked-files=all")
        and not r.git("ls-files", "--others", "-i", "--exclude-standard"),
        "dirty or ambient platform inputs",
    )
    out.mkdir()
    if cpu == "sycope":
        if __package__:
            from . import sycope_package
        else:
            import sycope_package
        sycope_package.build(out, v)
    else:
        with tempfile.TemporaryDirectory() as work:
            tag = f"trueid:{v}-{cpu}"
            pin = r.toml("rust-toolchain.toml")["toolchain"]["channel"]
            cmd = [
                "docker",
                "buildx",
                "build",
                "--platform",
                "linux/" + cpu,
                "--build-arg",
                "RUST_VERSION=" + pin,
            ]
            subprocess.run(
                cmd + ["--target", "systemd-package", "--output", "type=local,dest=" + work, "."],
                check=True,
            )
            export_image(cmd, Path(work) / "image.tar", tag)
            linux(out, cpu, Path(work), load=True)
    r.exact(out, r.members(cpu))
    r.require(not r.git("status", "--porcelain", "--untracked-files=all"), "platform source drift")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("platform", choices=r.PLATFORMS)
    parser.add_argument("output", type=Path)
    opt = parser.parse_args()
    run(opt.platform, opt.output)
