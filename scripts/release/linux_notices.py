"""Verify Linux redistribution inputs at build time and again over extracted payloads."""

from collections import defaultdict
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tomllib

if __package__:
    from . import windows_sbom as cargo
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import windows_sbom as cargo

require = cargo.require
NOTICE = cargo.NOTICE
BINS = ("trueid-engine", "trueid-web", "trueid", "trueid-key", "trueid-probe")
TARGET = {"amd64": "x86_64-unknown-linux-gnu", "arm64": "aarch64-unknown-linux-gnu"}
GROUPS = {"server": (("trueid-engine", "trueid-cli"), set(BINS) - {"trueid-web"}),
          "web": (("trueid-web",), {"trueid-web"})}

# Reviewed SHA-256 of sorted component/version/source/role/features, texts, embedded
# attributions and standard library notices. Reconcile from both native builds
# when the lock, target features or compiler changes. Never trust a bundle hash.
CATALOG = "83b5c4dd093620e8eb42d3f5c0751dad9916cca181df3f4c8b2b5cd444075c0e"


def tree(roots, target, edges):
    args = [arg for root in roots for arg in ("-p", root)]
    cmd = ["cargo", "tree", "--frozen", "--target", target, "--edges", edges,
           "--prefix", "none", "--format", "{p}|{f}", *args]
    features = defaultdict(set)
    for line in subprocess.check_output(cmd, text=True).splitlines():
        if line:
            m = re.fullmatch(r"([\w-]+) v([\w.+-]+)(?: \(.+\))?\|([\w+.,-]*)(?: \(\*\))?", line)
            require(m, "unknown Cargo tree line")
            features[m[1], m[2]].update(filter(None, m[3].split(",")))
    return features


def compiled(path, ids, binaries, directory):
    """Check Cargo's actual release artifacts including each separate web build."""
    features, seen = defaultdict(set), set()
    rows = [cargo.loads(line) for line in path.read_bytes().splitlines()]
    require(rows and rows[-1] == {"reason": "build-finished", "success": True}, "incomplete build")
    for row in rows:
        if row["reason"] != "compiler-artifact":
            continue
        require(not row["profile"]["test"], "unexpected test artifact")
        features[ids[row["package_id"]]].update(row["features"])
        if row["executable"] is not None:
            name = row["target"]["name"]
            require(name in binaries - seen and row["target"]["kind"] == ["bin"]
                    and Path(row["executable"]).read_bytes() == (directory / name).read_bytes(),
                    "duplicate, unexpected or substituted executable")
            seen.add(name)
    require(seen == binaries, "missing compiled binary")
    return features


def extra(name, ver, archive, spec, rust):
    """Handle verified crate archives without a standalone license at their root."""
    if name == "asn1-rs-impl":
        # The root license is supplied by the sibling crate. The MIT file is
        # identical at impl's a20e5f7319c896737ad0f2557037817b91ad854f.
        require(ver == "0.2.0", "review asn1-rs-impl workspace")
        return ["See asn1-rs 0.7.2 LICENSE-MIT (same upstream project)."]
    if name == "qrcodegen-image":
        # The author declares MIT but publishes no standalone copyright line.
        # Preserve their attribution and the grant. Do not invent a year.
        require(ver == "1.5.2" and spec["license"] == "MIT", "review qrcodegen-image")
        author, = spec["authors"]
        return ["Cargo.toml author: " + author.partition(" <")[0], spec["repository"],
                "MIT terms (Rust toolchain licenses/MIT.txt):",
                (rust / "licenses/MIT.txt").read_text().split("\n\n", 2)[2]]
    if name not in ("snmp", "qrcodegen", "radius"):
        return []
    with tarfile.open(archive, "r:gz") as tf:
        def source(path):
            return tf.extractfile(f"{name}-{ver}/" + path).read().decode()
        if name == "snmp":
            return [source("src/lib.rs").split("//!", 1)[0],
                    "Apache-2.0 terms reproduced with the Rust toolchain."]
        if name == "qrcodegen":
            return [source("src/lib.rs").split("*/", 1)[0] + "*/"]
        ref = cargo.loads(source(".cargo_vcs_info.json"))["git"]["sha1"]
        license_text = Path(__file__).with_name("radius.LICENSE").read_bytes()
        require(ref == "afd1abf2f48dac83fedc22427f4eeaf0921502a7"
                and cargo.sha(license_text) == "f9775941fec1fc4ffe4672a1bf5d713f7d175b86041b40d29af3c77b0942a674",
                "review radius upstream license")
        credits = sorted({line[6:] for line in source("src/core/rfc2865.rs").splitlines()
                          if line.startswith(("//! # Copyright", "//! # This work is licensed"))})
        require(len(credits) == 2, "missing FreeRADIUS dictionary credits")
        return [spec["repository"] + "/blob/" + ref + "/LICENSE", license_text.decode(),
                "FreeRADIUS dictionary definitions adapted into generated Rust RFC modules:", *credits]


def catalog(packages, roles, rust):
    lock = cargo.toml("Cargo.lock")["package"]
    locked = {(p["name"], p["version"]): p for p in lock}
    require(len(locked) == len(lock), "ambiguous lockfile")
    lines = ["Cargo registry: https://crates.io/crates/<name>/<version>. SHA-256 of source archives.",
             "server = trueid-engine and CLI tools. web = trueid-web. Dev-only packages excluded.",
             "normal = production dependency graph, build-only = build dependencies and proc macros.",
             "The conservative graph includes optional license alternatives and code the linker may remove."]
    code = []
    for key in sorted(roles):
        name, ver = key
        p, entry = packages[key], locked[key]
        if "source" not in entry:
            require(not p["source"] and p["license"] == "MIT", "unverified workspace component")
            continue
        require(entry["source"] == cargo.REGISTRY, "unverified source")
        archive = cargo._registry_file(p, name, ver, None)
        files = cargo._crate(archive, f"{name}-{ver}", entry["checksum"])
        spec = tomllib.loads(files["Cargo.toml"])["package"]
        require((spec["name"], spec["version"]) == key
                and cargo.expression(spec["license"]) == cargo.expression(p["license"]),
                "component mismatch")
        lines.append(f"{name} {ver} {entry['checksum']} {spec['license']} " + " ".join(roles[key]))
        texts = [f"[{k}]\n{files[k].strip()}" for k in sorted(files) if cargo.NOTICE_FILE.search(k)]
        texts.extend(extra(name, ver, archive, spec, rust))
        require(texts and all(x.strip() for x in texts), "missing text for " + name)
        native = cargo._native(name, files)
        if native:
            require(cargo.NATIVE_PINS[name] == (entry["checksum"], native), "review embedded native input")
            texts.append(f"Embedded {cargo.NATIVE[name][0]} {native}, source in {name} {ver}.")
            if name == "libsqlite3-sys":
                texts.append(files["sqlite3/sqlite3.h"].split("*/", 1)[0] + "*/")
        if name == "webpki-roots":
            texts.append("Mozilla root certificates generated from CCADB, distributed with CDLA terms.")
        if name == "ring":
            texts.append("Includes native cryptography and vendored third-party code. See licenses above.")
        code.extend([f"\n== {name} {ver} ==", *texts])
    lines.extend(code)
    lines += cargo._tool_notices("linux", rust)
    return ("\n".join(lines).replace("\r\n", "\n").rstrip() + "\n").encode()


def generate(directory, cpu, records):
    target = TARGET[cpu]
    metadata = cargo.loads(subprocess.check_output(
        ["cargo", "metadata", "--frozen", "--format-version", "1", "--filter-platform", target]))
    packages = {(p["name"], p["version"]): p for p in metadata["packages"]}
    ids = {p["id"]: key for key, p in packages.items()}
    require(len(ids) == len(packages) == len(metadata["packages"]), "ambiguous package identity")
    roles = defaultdict(list)
    for group, (roots, binaries) in GROUPS.items():
        enabled = tree(roots, target, "normal,build")
        runtime = tree(roots, target, "normal,no-proc-macro")
        require(runtime.keys() <= enabled.keys(), "incomplete production graph")
        if records:
            observed = compiled(records / (group + ".jsonl"), ids, binaries, directory)
            require(observed == enabled, "compiled dependencies or features differ from Cargo tree")
        for key in enabled:
            usage = "normal" if key in runtime else "build-only"
            roles[key].append(group + ":" + usage + "[" + ",".join(sorted(enabled[key])) + "]")
    rust = Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()) / "share/doc/rust"
    return catalog(packages, roles, rust)


def header(cpu, bins):
    require(set(bins) == set(BINS), "incomplete Linux payload")
    rows = [
        f"TrueID {cargo.toml('apps/engine/Cargo.toml')['package']['version']} / {TARGET[cpu]}",
        "Workspace code, web assets and SQL migrations: see LICENSE. Review user-supplied OUI data separately.",
        "Docker only: Ubuntu runtime packages, root certificates and time zone data are documented",
        "in /var/lib/dpkg/status and /usr/share/doc/<package>/copyright in the image.",
        "systemd uses host system libraries. Neither the builder nor the systemd host OS is bundled.",
        "Rust " + cargo.toml("rust-toolchain.toml")["toolchain"]["channel"] + " standard library notices below.",
        "Binary SHA-256:",
        *[cargo.sha(bins[name]) + "  " + name for name in sorted(bins)],
    ]
    return ("\n".join(rows) + "\n\n").encode()


def verify(data, cpu, bins):
    prefix = header(cpu, bins)
    require(data.startswith(prefix) and cargo.sha(data[len(prefix):]) == CATALOG,
            "missing or altered Linux inventory, license text or attribution")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--target-arch", choices=TARGET, required=True)
    parser.add_argument("--records", type=Path)
    opt = parser.parse_args()
    binaries = {n: (opt.directory / n).read_bytes() for n in BINS}
    data = header(opt.target_arch, binaries) + generate(opt.directory, opt.target_arch, opt.records)
    verify(data, opt.target_arch, binaries)
    sys.stdout.buffer.write(data)
