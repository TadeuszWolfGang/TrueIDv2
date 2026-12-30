"""Generate a target-specific CycloneDX 1.6 inventory and redistribution notices.

Inputs are the Cargo tree, metadata and original crate archives from the locked
build. Do not copy source directories or absolute paths into distribution files.
"""

from collections import defaultdict
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tomllib

if __package__:
    from .windows_pe import require
else:
    from windows_pe import require

ROOT = Path(__file__).resolve().parents[2]
AGENT = "net-identity-agent"
WIRE = "trueid-agent-wire"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
# Pinned cargo-deny policy is the source of allowed licenses. Some crates
# additionally offer alternatives that TrueID does not need to exercise.
ALTERNATIVES = {"Unlicense", "BSL-1.0", "CC0-1.0", "MIT-0", "BSD-2-Clause"}
NOTICE = "THIRD-PARTY-NOTICES.txt"
NATIVE = {
    "aws-lc-sys": ("AWS-LC", "Compiled crypto library with vendored Fiat code"),
    "libsqlite3-sys": ("SQLite", "SQLite amalgamation, public domain dedication in source"),
}
# Review these values against the embedded C headers whenever the lock changes.
# Verification jobs have the lock file and the SBOM, but no Cargo cache.
NATIVE_PINS = {
    "aws-lc-sys": ("f09fae7be8bb3174e05c6afdb34199e6dc0c7c04ba9fa237b1967adfbde27483", "5.5.0"),
    "libsqlite3-sys": ("14a5f01b87b92705d07b433c06f96cbc764637d81a0bffb5734ce17cf0f9a2b3", "3.54.1"),
}
NOTICE_FILE = re.compile(
    r"(?i)(?:^|/)(?:(?:licen[cs]e|notice|copyright|copying|unlicense)(?:[.\-_][\w.-]+)?|licenses/[\w.-]+\.txt)$"
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def loads(data):
    def pairs(items):
        result = dict(items)
        require(len(result) == len(items), "duplicate JSON key")
        return result

    def reject(_):
        raise ValueError("nonfinite JSON value")

    return json.loads(data, object_pairs_hook=pairs, parse_constant=reject)


def toml(p):
    return tomllib.loads((ROOT / p).read_text(encoding="utf-8"))


def expression(raw):
    require(isinstance(raw, str), "unclassified license")
    allowed = set(toml("deny.toml")["licenses"]["allow"])
    text = raw.replace("/", " OR ")
    tokens = re.findall(r"[\w.-]+|[()]", text, re.ASCII)
    require("".join(tokens) == text.replace(" ", "") and tokens, "unsupported license syntax")
    it = iter(tokens)
    token = next(it)

    def advance():
        nonlocal token
        token = next(it, None)

    def factor():
        if token == "(":
            advance()
            result = evaluate()
            require(token == ")", "license expression grouping")
            advance()
            return result
        require(token in allowed | ALTERNATIVES, "unreviewed license")
        result = token in allowed
        advance()
        return result

    def term():
        result = factor()
        while token == "AND":
            advance()
            result = factor() and result
        return result

    def evaluate():
        result = term()
        while token == "OR":
            advance()
            result = term() or result
        return result

    require(evaluate() and token is None, "no license option allowed by policy")
    return text


def parse_tree(tree, root):
    """Read Cargo's depth format, preserving repeated dependencies and features."""
    edges, features = defaultdict(set), defaultdict(set)
    stack = []
    for line in tree.splitlines():
        match = re.fullmatch(
            r"(\d+)([a-zA-Z_][\w-]*) v([\w.+-]+)(?: \(.+\))?\|([\w+.,-]*)(?: \(\*\))?", line
        )
        require(match, "unexpected Cargo tree entry")
        level, name, ver, enabled = match.groups()
        depth = int(level)
        key = name, ver
        require(depth <= len(stack) and (depth or not stack and key == root), "Cargo root/depth mismatch")
        if depth:
            edges[stack[depth - 1]].add(key)
        stack[depth:] = [key]
        features[key].update(filter(None, enabled.split(",")))
        edges.setdefault(key, set())
    require(len(edges) > 1, "empty Cargo graph")
    return edges, features


def _registry_file(pkg, name, ver, cache):
    require(pkg["source"] == REGISTRY, "unexpected package source")
    if cache is None:
        # registry/src/<index>/<crate>/Cargo.toml and registry/cache/<index>/<crate>.crate
        manifest = Path(pkg["manifest_path"])
        cache = manifest.parents[3] / "cache" / manifest.parents[1].name
    return cache / f"{name}-{ver}.crate"


def _crate(archive, identity, checksum):
    """Only read selected files from archives checked against Cargo.lock."""
    require(
        archive.is_file() and not archive.is_symlink() and archive.stat().st_size <= 64 << 20,
        "missing or excessive crate",
    )
    with archive.open("rb") as source:
        require(hashlib.file_digest(source, "sha256").hexdigest() == checksum, "crate checksum mismatch")
        source.seek(0)
        files = {}
        with tarfile.open(fileobj=source, mode="r:gz") as tf:
            for info in tf:
                prefix, _, path = info.name.partition("/")
                if not info.isfile() or not (
                    NOTICE_FILE.search(path)
                    or path in {"Cargo.toml", "aws-lc/include/openssl/base.h", "sqlite3/sqlite3.h"}
                ):
                    continue
                require(
                    info.size <= 2 << 20 and prefix == identity and path not in files,
                    "unexpected crate contents",
                )
                files[path] = tf.extractfile(info).read().decode("utf-8")
    return files


def _native(name, files):
    if name == "aws-lc-sys":
        match = re.search(
            r'#define AWSLC_VERSION_NUMBER_STRING "([\d.]+)"', files["aws-lc/include/openssl/base.h"]
        )
        require(
            match and "aws-lc/LICENSE" in files and "aws-lc/third_party/fiat/LICENSE" in files,
            "AWS-LC version or licenses missing",
        )
        return match.group(1)
    if name == "libsqlite3-sys":
        header = files["sqlite3/sqlite3.h"]
        match = re.search(r'#define SQLITE_VERSION\s+"([\d.]+)"', header)
        require(match and "author disclaims copyright" in header[:512], "SQLite notice or version missing")
        return match.group(1)
    return None


def _build_only(metadata, edges, root):
    """Separate build-only and proc-macro dependencies from normal runtime edges."""
    by_id = {pkg["id"]: (pkg["name"], pkg["version"]) for pkg in metadata["packages"]}
    proc_macro = {
        pkg["id"] for pkg in metadata["packages"] if any("proc-macro" in t["kind"] for t in pkg["targets"])
    }
    nodes = {by_id[n["id"]]: n["deps"] for n in metadata["resolve"]["nodes"]}
    normal = defaultdict(set)
    for key, deps in edges.items():
        known = set()
        for dep in nodes[key]:
            dest = by_id[dep["pkg"]]
            known.add(dest)
            if (
                dest in deps
                and dep["pkg"] not in proc_macro
                and any(k["kind"] is None for k in dep["dep_kinds"])
            ):
                normal[key].add(dest)
        require(deps <= known, "unresolved dependency in target graph")
    runtime, queue = set(), [root]
    while queue:
        key = queue.pop()
        if key not in runtime:
            runtime.add(key)
            queue.extend(normal[key])
    return set(edges).difference(runtime)


def properties(mapping):
    return [{"name": "trueid:" + k, "value": v} for k, v in sorted(mapping.items())]


def cargo_ref(key):
    return f"pkg:cargo/{key[0]}@{key[1]}"


def _native_component(source, source_ref, version):
    name, description = NATIVE[source]
    return {
        "type": "library",
        "name": name,
        "version": version,
        "bom-ref": "native:" + source,
        "description": description,
        "properties": properties({"source-archive": source_ref}),
    }


def _component(key, license, checksum, feature, build_only):
    name, version = key
    result = {
        "type": "application" if name == AGENT else "library",
        "name": name,
        "version": version,
        "bom-ref": cargo_ref(key),
        "licenses": [{"expression": expression(license)}],
        "properties": properties(
            {"cargo-features": ",".join(sorted(feature)), "usage": "build-only" if build_only else "normal"}
        ),
    }
    if checksum:
        result.update(purl=cargo_ref(key), hashes=[{"alg": "SHA-256", "content": checksum}])
    return result


def _cargo_graph(folder, version, cache):
    root = AGENT, version
    metadata = loads((folder / "metadata.json").read_text(encoding="utf-8-sig"))
    packages = {(p["name"], p["version"]): p for p in metadata["packages"]}
    require(len(packages) == len(metadata["packages"]), "ambiguous package identity")
    tree = (folder / "tree.txt").read_text(encoding="utf-8-sig")
    edges, features = parse_tree(tree, root)
    require((WIRE, version) in edges[root], "missing wire library or mixed version")
    require(
        "bundled" in next((v for (k, _), v in features.items() if k == "libsqlite3-sys"), set()),
        "expected embedded SQLite",
    )
    build = _build_only(metadata, edges, root)
    lock = {(p["name"], p["version"]): p for p in toml("Cargo.lock")["package"]}
    notes, components, native = [], {}, {}
    for key in sorted(edges):
        n, v = key
        require(key in lock and key in packages, "Cargo.lock or metadata mismatch")
        pkg = packages[key]
        checksum = lock[key].get("checksum")
        item = _component(key, pkg["license"], checksum, features[key], key in build)
        components[key] = item
        if n in (AGENT, WIRE):
            require(
                not checksum and not pkg["source"] and key[1] == version, "untrusted workspace dependency"
            )
            continue
        require(checksum and lock[key]["source"] == REGISTRY, "unlocked dependency")
        files = _crate(_registry_file(pkg, n, v, cache), f"{n}-{v}", checksum)
        spec = tomllib.loads(files["Cargo.toml"])["package"]
        require(
            (spec["name"], spec["version"]) == key
            and expression(spec["license"]) == expression(pkg["license"]),
            "archive metadata mismatch",
        )
        texts = sorted(k for k in files if NOTICE_FILE.search(k))
        require(texts, f"manual licensing review needed for {n} {v}")
        notes.append(f"\n== {n} {v} ({spec['license']}) ==")
        notes.extend(f"\n[{k}]\n{files[k].strip()}" for k in texts)
        native_item = _native(n, files)
        if native_item:
            require(n not in native and key not in build, "unexpected native linkage")
            native[n] = (key, _native_component(n, cargo_ref(key), native_item))
            if n == "libsqlite3-sys":
                notes.append(files["sqlite3/sqlite3.h"].split("*/", 1)[0] + "*/")
    require(set(native) == set(NATIVE), "native supplement missing")
    graph = {cargo_ref(key): {cargo_ref(dep) for dep in deps} for key, deps in edges.items()}
    for key, child in native.values():
        graph[cargo_ref(key)].add(child["bom-ref"])
        graph[child["bom-ref"]] = set()
    deps = [{"ref": src, "dependsOn": sorted(graph[src])} for src in sorted(graph)]
    application = components.pop(root)
    return application, list(components.values()) + [v for _, v in native.values()], deps, notes


class _Text(HTMLParser):
    def __init__(self):
        super().__init__()
        self.lines = []

    def handle_data(self, data):
        self.lines.append(data)


def _tool_notices(variant, rust_docs):
    if rust_docs is None:
        sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
        rust_docs = Path(sysroot) / "share/doc/rust"
    parser = _Text()
    parser.feed((rust_docs / "COPYRIGHT-library.html").read_text(encoding="utf-8"))
    parser.close()
    rust = "".join(parser.lines)
    require("Rust Standard Library" in rust, "Rust standard library notices missing")
    result = ["\n== Rust standard library ==", rust]
    for name in ("Apache-2.0", "MIT", "LLVM-exception", "GCC-exception-3.1", "GPL-3.0-or-later"):
        result.append((rust_docs / "licenses" / f"{name}.txt").read_text(encoding="utf-8"))
    if variant == "mingw":
        result.append(
            "\nMinGW-w64 runtime and possible static winpthreads components. "
            "No separate GCC or pthread DLL is distributed.\n"
            "Source https://github.com/mingw-w64/mingw-w64/tree/9b3dd0125792fe94d16cacdc596dbd42fca1b369"
        )
        for file in ("MinGW-w64-runtime.txt", "winpthreads.txt"):
            result.append((ROOT / "docs/windows" / file).read_text(encoding="utf-8"))
    return result


def _properties(target, notices, measurement, pe):
    props = {
        "target": target,
        "notices-sha256": sha(notices),
        "cargo-lock-sha256": sha((ROOT / "Cargo.lock").read_bytes()),
        "rust-toolchain": toml("rust-toolchain.toml")["toolchain"]["channel"],
        "usage-model": "normal edges from the application, excluding proc macros. Other cargo nodes are build-only.",
        "system": "Windows x64, UCRT and system DLLs. No third-party DLLs redistributed.",
        "runtime": (
            "Visual C++ x64 runtime prerequisite"
            if target.endswith("msvc")
            else "MinGW-w64 CRT. Allow static libgcc and winpthreads only. No compiler directory on PATH."
        ),
        "evidence": "measured-executable" if measurement else "dependency-inventory-only",
    }
    if measurement:
        props.update(
            {
                "compiler": measurement["c_compiler"],
                "linker": measurement["linker"],
                "nasm": measurement["nasm"]["version"],
                "nasm-sha256": measurement["nasm"]["sha256"],
                "nasm-objects": str(measurement["nasm"]["object_count"]),
                "direct-imports": ",".join(pe["dlls"]),
                "runner-modules": ",".join(sorted(m["name"] for m in measurement["transitive_dlls"])),
            }
        )
    return properties(props)


def generate(folder, variant, target, version, measurement=None, pe=None, *, cache=None, rust_docs=None):
    """Output one SBOM and its plain UTF-8 notice file. All native sources are anchored to locked crates."""
    app, components, deps, notes = _cargo_graph(folder, version, cache)
    notes[:0] = [
        "TrueID Identity Agent " + version + " / " + target,
        "The inventory includes build tools and alternative licenses. "
        "Source package checksums refer to the archives in Cargo.lock. "
        "See the adjacent CycloneDX file for dependency roles and native inputs.",
    ]
    notes += _tool_notices(variant, rust_docs)
    notices = ("\n".join(notes).replace("\r\n", "\n").rstrip() + "\n").encode()
    if measurement:
        app["hashes"] = [{"alg": "SHA-256", "content": measurement["binary_sha256"]}]
    result = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": app, "properties": _properties(target, notices, measurement, pe)},
        "components": components,
        "dependencies": deps,
    }
    validate(result, target, version, notices, measurement, pe)
    return result, notices


def _locked_dependency(lock_record, other):
    return any(
        declared.split()[:2] in ([other[0]], list(other))
        for declared in lock_record.get("dependencies", [])
    )


def validate(bom, target, version, notices, measurement, pe):
    """Offline semantic checks. A schema validator alone cannot check a lock graph."""
    require(
        set(bom) == {"bomFormat", "specVersion", "version", "metadata", "components", "dependencies"}
        and type(bom["version"]) is int
        and (bom["bomFormat"], bom["specVersion"], bom["version"]) == ("CycloneDX", "1.6", 1),
        "unsupported CycloneDX envelope",
    )
    meta = bom["metadata"]
    require(
        set(meta) == {"properties", "component"}
        and meta["properties"] == _properties(target, notices, measurement, pe),
        "SBOM measurement mismatch",
    )
    root = cargo_ref((AGENT, version))
    require(meta["component"]["bom-ref"] == root, "wrong application in SBOM")
    items = [meta["component"], *bom["components"]]
    by_ref = {item["bom-ref"]: item for item in items}
    require(len(by_ref) == len(items), "duplicate component")
    lock = {(p["name"], p["version"]): p for p in toml("Cargo.lock")["package"]}
    licenses = {}
    for name, ver, license in re.findall(
        r"^== (\S+) (\S+) \((.+)\) ==$", notices.decode("utf-8"), re.MULTILINE
    ):
        require((name, ver) not in licenses, "duplicate third-party notice")
        licenses[name, ver] = expression(license)
    workspace_license = toml("Cargo.toml")["workspace"]["package"]["license"]
    keys = {}
    for ref, item in by_ref.items():
        name, v = item["name"], item["version"]
        if ref.startswith("native:"):
            require(
                ref[7:] in NATIVE
                and re.fullmatch(r"\d+\.\d+\.\d+", v)
                and item == _native_component(ref[7:], item["properties"][0]["value"], v),
                "unexpected native component",
            )
            continue
        key = name, v
        keys[ref] = key
        require(ref == cargo_ref(key) and key in lock, "unexpected Rust component")
        checksum = lock[key].get("checksum")
        props = item["properties"]
        role = props[1]["value"]
        require(role in {"build-only", "normal"}, "unknown dependency role")
        if name in {AGENT, WIRE, *NATIVE}:
            require(role == "normal", "incorrect build-only designation")
        require(re.fullmatch(r"[\w+.,-]*", props[0]["value"], re.ASCII), "invalid Cargo features")
        if name in (AGENT, WIRE):
            license = workspace_license
        else:
            require(checksum and key in licenses, "third-party notices missing")
            license = licenses.pop(key)
        expected = _component(
            key, license, checksum, set(filter(None, props[0]["value"].split(","))), role == "build-only"
        )
        if ref == root and measurement:
            expected["hashes"] = [{"alg": "SHA-256", "content": measurement["binary_sha256"]}]
        require(item == expected, "component properties or lock checksum mismatch")
    require(not licenses, "unexpected third-party notice")
    require(
        all(set(edge) == {"ref", "dependsOn"} for edge in bom["dependencies"]),
        "unexpected dependency fields",
    )
    graph = {edge["ref"]: edge["dependsOn"] for edge in bom["dependencies"]}
    require(len(graph) == len(bom["dependencies"]) and set(graph) == set(by_ref), "incomplete graph")
    for ref, links in graph.items():
        require(links == sorted(set(links)) and set(links) <= set(graph), "bad SBOM dependency list")
        if ref not in keys:
            require(not links, "unexpected native dependency")
            continue
        for dest in links:
            if dest not in keys:
                require(dest == "native:" + keys[ref][0], "native source mismatch")
            else:
                require(_locked_dependency(lock[keys[ref]], keys[dest]), "dependency edge outside lockfile")
    for sys_crate in NATIVE:
        node = by_ref.get("native:" + sys_crate)
        require(
            node
            and node["properties"][0]["value"] in keys
            and keys[node["properties"][0]["value"]][0] == sys_crate,
            "missing native supplement",
        )
        parent = lock[keys[node["properties"][0]["value"]]]
        require(
            (parent["checksum"], node["version"]) == NATIVE_PINS[sys_crate],
            "native version or source differs from reviewed crate",
        )
    seen, work = set(), [root]
    while work:
        ref = work.pop()
        if ref not in seen:
            seen.add(ref)
            work.extend(graph[ref])
    require(seen == set(graph) and cargo_ref((WIRE, version)) in graph[root], "disconnected SBOM")
    return len(items)
