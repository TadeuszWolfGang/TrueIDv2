"""One-way Windows distribution packaging and offline verification.

The release workflow verifies the source identity independently, then checks
artifact IDs, wrapper digests and attestations. No publisher executes an EXE.
"""

import argparse
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import zipfile

if __package__:
    from . import windows_pe as pe, windows_sbom as sbom
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import windows_pe as pe
    import windows_sbom as sbom

ROOT, REPO = sbom.ROOT, "TadeuszWolfGang/TrueIDv2"
EXE, require, sha = pe.EXE, pe.require, sbom.sha
TARGETS = {"msvc": "x86_64-pc-windows-msvc", "mingw": "x86_64-pc-windows-gnu"}
# Review new direct imports before a release. API sets are contracts that
# Windows resolves to host libraries, so compare their names on the PE itself.
WINDOWS_DLLS = frozenset(
    """
advapi32.dll bcrypt.dll bcryptprimitives.dll crypt32.dll kernel32.dll ntdll.dll
oleaut32.dll userenv.dll wevtapi.dll ws2_32.dll
api-ms-win-core-synch-l1-2-0.dll api-ms-win-core-winrt-error-l1-1-0.dll
""".split()
)
UCRT_DLLS = {"ucrtbase.dll"} | {
    f"api-ms-win-crt-{api}-l1-1-0.dll"
    for api in (
        "conio",
        "convert",
        "environment",
        "filesystem",
        "heap",
        "locale",
        "math",
        "multibyte",
        "private",
        "process",
        "runtime",
        "stdio",
        "string",
        "time",
        "utility",
    )
}
RUNTIME_DLLS = {
    "msvc": {"vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll", "msvcp140_1.dll", "msvcp140_2.dll"},
    "mingw": {"msvcrt.dll"},
}
MEMBERS = sorted(
    [
        EXE,
        "LICENSE",
        "README.md",
        "PRIVACY.md",
        sbom.NOTICE,
        "agent-config.example.toml",
        "verify_trueid_agent.ps1",
    ]
)
NASM = "a93276636266516421cc9b422f47476c21f7a2949f1ae251556b2f1d33a3be04"
WINLIBS = "206f9fc067234f48ae077550658dae06bd75d99110c1b3166887b7090cbd7fa0"
LIMIT = 96 << 20
FIXED = (1980, 1, 1, 0, 0, 0)
SMOKE_KEYS = set(
    """
binary_sha256 binary_bytes signature dlls lifecycle graceful_exit_proven termination_cause_proven
dry_run_termination dry_run_native_exit dry_run_process_closed transitive_dlls
""".split()
)
BUILD_KEYS = set(
    """
schema_version purpose mode target host variant version binary_sha256 binary_bytes
cargo_lock_sha256 checkout_commit checkout_tree workflow_ref workflow_sha ref run_id
run_attempt runner runner_version toolchain rustc cargo c_compiler resource_compiler
linker linker_sha256 job dry_run_termination dry_run_native_exit dry_run_process_closed
graceful_exit_proven termination_cause_proven signature dlls lifecycle transitive_dlls
nasm powershell_version dotnet_framework_description tree_sha256
""".split()
)


def version():
    value = sbom.toml("crates/agent/Cargo.toml")["package"]["version"]
    pe.expected_strings(value)
    require(sbom.toml("crates/agent-wire/Cargo.toml")["package"]["version"] == value, "wrong wire version")
    records = [p for p in sbom.toml("Cargo.lock")["package"] if "source" not in p]
    require(records and all(p["version"] == value for p in records), "workspace version mismatch")
    return value


def pin():
    return sbom.toml("rust-toolchain.toml")["toolchain"]["channel"]


def aws_version():
    matches = [p["version"] for p in sbom.toml("Cargo.lock")["package"] if p["name"] == "aws-lc-sys"]
    require(len(matches) == 1, "review AWS-LC selection")
    return matches[0]


def lock_sha():
    return sha((ROOT / "Cargo.lock").read_bytes())


def stem(variant):
    require(variant in TARGETS, "unknown variant")
    return f"trueid-{version()}-agent-windows-x64-{variant}"


def encoded(obj):
    return (json.dumps(obj, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def regular(path, limit=LIMIT):
    p = Path(path)
    require(p.is_file() and not p.is_symlink() and 0 < p.stat().st_size <= limit, "bad file " + p.name)
    return p.read_bytes()


def _plain(value):
    return (
        isinstance(value, str)
        and 0 < len(value) <= 256
        and value.isprintable()
        and not re.search(r"[/\\]|[A-Za-z]:|@|(?i:password|bearer |token=)", value)
    )


def _hash(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value)


def _objects(records, *, modules):
    names = set()
    require(isinstance(records, list) and len(records) <= 512, "bad object inventory")
    for item in records:
        require(
            set(item) == ({"name", "version", "sha256"} if modules else {"name", "sha256"}),
            "bad object fields",
        )
        name = item["name"].lower()
        require(
            re.fullmatch(r"[\w.-]+\.(?:dll|obj|o)", name, re.ASCII)
            and name.endswith(".dll") == modules
            and name not in names
            and _hash(item["sha256"]),
            "bad native inventory",
        )
        if modules:
            require(item["version"] is None or _plain(item["version"]), "invalid module version")
        names.add(name)
    return names


def source(m):
    return {
        k: m[v]
        for k, v in {
            "commit": "checkout_commit",
            "tree": "checkout_tree",
            "ref": "ref",
            "workflow": "workflow_ref",
            "sha": "workflow_sha",
            "run": "run_id",
            "attempt": "run_attempt",
        }.items()
    }


def inspect_image(binary, variant):
    info = pe.inspect(binary, version())
    unknown = set(info["dlls"]) - WINDOWS_DLLS - UCRT_DLLS - RUNTIME_DLLS[variant]
    require(not unknown, "unreviewed direct import: " + ", ".join(sorted(unknown)))
    return info


def validate_measurement(m, variant, binary):
    require(
        set(m) == BUILD_KEYS and type(m["schema_version"]) is int and m["schema_version"] == 2,
        "wrong build measurement schema",
    )
    require(
        m["mode"] in ("unsigned", "validation", "local") and m["signature"] == "NotSigned",
        "expected explicit unsigned measurement",
    )
    require(
        m["variant"] == variant and m["target"] == TARGETS[variant] and m["host"] == TARGETS["msvc"],
        "wrong target or host",
    )
    require(m["version"] == version() and m["cargo_lock_sha256"] == lock_sha(), "wrong version or lockfile")
    require(
        m["binary_sha256"] == sha(binary)
        and type(m["binary_bytes"]) is int
        and m["binary_bytes"] == len(binary),
        "binary changed",
    )
    offline = m["mode"] == "local"
    if not offline:
        require(
            _plain(m["job"])
            and m["runner"] in ("win25", "win25-vs2026")
            and re.fullmatch(r"[0-9.]+", m["runner_version"]),
            "unexpected runner image",
        )
    if variant == "msvc":
        for field, tool in (("c_compiler", "cl"), ("linker", "link"), ("resource_compiler", "rc")):
            require(
                re.fullmatch(tool + r"\.exe [1-9][0-9]*(?:\.[0-9]+){3}", m[field]),
                "expected numeric Visual C++ or Windows SDK version for " + tool,
            )
    else:
        require(
            m["linker_sha256"] == WINLIBS
            and m["c_compiler"] == m["linker"]
            and m["linker"] == "WinLibs GCC 16.2.0 POSIX SEH MinGW-w64 14.0.0 UCRT r2"
            and "windres" in m["resource_compiler"].lower(),
            "unexpected MinGW toolchain",
        )
    for field in (
        "toolchain",
        "rustc",
        "cargo",
        "c_compiler",
        "linker",
        "resource_compiler",
        "powershell_version",
        "dotnet_framework_description",
    ):
        require(_plain(m[field]), "bad or unsanitized build field " + field)
    require(
        m["rustc"].split()[:2] == ["rustc", pin()]
        and m["cargo"].split()[:2] == ["cargo", pin()]
        and m["toolchain"] == pin() + "-" + m["host"]
        and _hash(m["linker_sha256"])
        and _hash(m["tree_sha256"]),
        "toolchain mismatch",
    )
    require(
        m["dry_run_process_closed"] is True
        and m["termination_cause_proven"] is False
        and m["graceful_exit_proven"] is False
        and type(m["dry_run_native_exit"]) is int
        and (m["dry_run_termination"], m["dry_run_native_exit"])
        in (("NATURAL_ZERO", 0), ("STOP_REQUESTED_SETTLED_SENTINEL", -1))
        and m["lifecycle"] in ("passed", "not-run"),
        "unsettled process or exaggerated smoke claim",
    )
    nasm = m["nasm"]
    require(
        set(nasm)
        == {"version", "sha256", "source_assembly", "prebuilt", "object_count", "objects", "aws_lc_sys"}
        and nasm["source_assembly"] is True
        and nasm["prebuilt"] is False
        and nasm["sha256"] == NASM
        and nasm["version"] == "2.16.03"
        and nasm["aws_lc_sys"] == aws_version()
        and type(nasm["object_count"]) is int
        and 26 == nasm["object_count"] == len(_objects(nasm["objects"], modules=False)),
        "missing NASM evidence",
    )
    # Basenames from the locked aws-lc-sys builder/cc_builder/win_x86_64.rs.
    # Do not accept an unrelated set with the same object count.
    names = sorted(row["name"] for row in nasm["objects"])
    require(
        sha(("\n".join(names) + "\n").encode())
        == "ece7d6eaccbfdd73081c4a1309032c8ad55c74064459fe9c109bc30b73c22ac2",
        "unexpected AWS-LC object set",
    )
    info = inspect_image(binary, variant)
    modules = _objects(m["transitive_dlls"], modules=True)
    if m["dry_run_termination"] == "STOP_REQUESTED_SETTLED_SENTINEL":
        require("kernel32.dll" in modules, "missing loaded module evidence")
    require(
        sorted(m["dlls"]) == info["dlls"]
        and not any(
            name.startswith(("libgcc", "libstdc", "libwinpthread")) for name in set(info["dlls"]) | modules
        ),
        "unverified or forbidden runtime DLL",
    )
    if offline:
        require(
            m["purpose"] == "offline-test-only"
            and all(value is None for value in source(m).values())
            and all(m[k] is None for k in ("runner", "runner_version", "job")),
            "offline build cannot claim hosted provenance",
        )
        return info
    for item in ("checkout_commit", "checkout_tree", "workflow_sha"):
        require(re.fullmatch(r"[0-9a-f]{40}", m[item]), "invalid git identifier")
    require(m["checkout_commit"] == m["workflow_sha"], "wrong workflow revision")
    if m["mode"] == "unsigned":
        require(
            m["purpose"] == "unsigned-release-input"
            and m["job"] == variant
            and m["workflow_ref"] == REPO + "/.github/workflows/release.yml@" + m["ref"]
            and m["ref"] == "refs/tags/v" + version()
            and m["run_attempt"] == "1",
            "invalid unsigned build source",
        )
    else:
        require(
            m["purpose"] == "ci-build-candidate-only"
            and re.fullmatch(r"refs/(?:heads|pull)/[A-Za-z0-9._/-]+", m["ref"]),
            "invalid validation source",
        )
    require(
        re.fullmatch(
            r"[\w.-]+/[\w.-]+/\.github/workflows/[\w.-]+\.ya?ml@" + re.escape(m["ref"]), m["workflow_ref"]
        )
        and all(re.fullmatch(r"[1-9]\d*", m[k]) for k in ("run_id", "run_attempt")),
        "invalid workflow ref/run/attempt",
    )
    return info


def _text(path):
    return regular(ROOT / path).decode("utf-8").replace("\r\n", "\n").encode()


def supporting(variant):
    base = f"https://github.com/{REPO}/blob/v{version()}/docs"
    runtime = (
        "Install the Microsoft Visual C++ x64 runtime from Microsoft before launch."
        if variant == "msvc"
        else "Use a Windows system with the Universal C Runtime."
    )
    guide = f"""# TrueID Identity Agent {version()} for Windows Server x64 ({variant})

Unsigned pre-approval build. Read [PRIVACY.md](PRIVACY.md) before installation.
[Code signing policy]({base}/CODE_SIGNING.md) · [Integration guide]({base}/INTEGRATION_GUIDE.md)

1. Compare the ZIP SHA-256 with the published SHA256SUMS. Check the ZIP and
   EXE GitHub attestations against the reviewed source as described in the
   release notes. The separate receipt lists the file hashes.
2. Extract into a fresh access-controlled directory. Run these PowerShell checks
   before executing the agent. Expect NotSigned for this unsigned build only.

~~~powershell
Get-FileHash .\\{EXE} -Algorithm SHA256
Get-AuthenticodeSignature .\\{EXE} | Select-Object Status
(Get-Item .\\{EXE}).VersionInfo | Select-Object ProductName,FileVersion,OriginalFilename
~~~

3. {runtime} Do not copy arbitrary DLLs.
   Upgrade the engine first. Stop the old service and drain its queue before
   changing the source or destination. Back up the configuration, certificates
   and stopped queue, including SQLite sidecars. Keep private keys protected.
4. Copy the example to a private config.toml and follow the integration guide.
   Select authorized sources, your engine's certificate name and mTLS
   credentials. Production mode sends AD or DHCP observations and heartbeats
   to that engine. A local sample uses no live sources. Press Ctrl+C to exit.

~~~powershell
.\\{EXE} --config .\\agent-config.example.toml run --dry-run
~~~

5. **Before installing** review the automatic LocalSystem service, boot-time
   collection, privileges, log access and local data retention. The service
   needs read access to config and keys and write access to its queue directory.
   Restrict write access to administrators and LocalSystem. In an elevated
   PowerShell window use your true absolute configuration path.

~~~powershell
.\\{EXE} --config C:\\TrueID\\config.toml install
Get-Service TrueIDAgent
~~~

Only start the service when ready to collect data. To remove it, stop it if
running and execute .\\{EXE} uninstall as administrator. Confirm removal using
Get-Service. Keep the queue, keys, logs and configuration until authorized
cleanup. The optional verify_trueid_agent.ps1 script inspects a running service.
Use its restart option only during an authorized maintenance window.
"""
    example = r"""# Example only. Set an authorized server and private credential paths.
[target]
server = "engine.example.invalid"
ad_port = 5615
dhcp_port = 5617

[tls]
ca_cert = 'C:\TrueID\certs\ca.pem'
client_cert = 'C:\TrueID\certs\agent.pem'
client_key = 'C:\TrueID\certs\agent-key.pem'

[agent]
mode = "both"
buffer_size = 1000

[connection]
reconnect_interval_secs = 5
keepalive_secs = 30
"""
    return {
        "LICENSE": _text("LICENSE"),
        "PRIVACY.md": _text("docs/PRIVACY.md"),
        "verify_trueid_agent.ps1": _text("scripts/windows/verify_trueid_agent.ps1"),
        "agent-config.example.toml": example.encode(),
        "README.md": guide.encode(),
    }


def archive(members):
    require(sorted(members) == MEMBERS, "unexpected file set")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", allowZip64=False) as z:
        for name in MEMBERS:
            info = zipfile.ZipInfo(name, FIXED)
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            z.writestr(info, members[name])
    return buf.getvalue()


def read_archive(data):
    require(len(data) <= LIMIT, "oversized package")
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        require(z.namelist() == MEMBERS and not z.comment, "unexpected member list or comment")
        pos = 0
        for member in z.infolist():
            require(
                member.date_time == FIXED
                and member.compress_type == zipfile.ZIP_STORED
                and member.header_offset == pos
                and member.create_system == 3
                and member.external_attr == (stat.S_IFREG | 0o644) << 16
                and not (member.flag_bits or member.extra or member.comment)
                and member.orig_filename == member.filename
                and 0 < member.file_size == member.compress_size <= LIMIT,
                "unsafe ZIP member",
            )
            local = member.FileHeader()
            require(data[pos : pos + len(local)] == local, "noncanonical local header")
            pos += len(local) + member.file_size
        require(
            z.start_dir == pos and len(data) == pos + sum(46 + len(n) for n in MEMBERS) + 22,
            "unexpected ZIP data",
        )
        return {name: z.read(name) for name in MEMBERS}


def _record(name, data):
    return {"name": name, "bytes": len(data), "sha256": sha(data)}


def _receipt(variant, measured, members, bundle, bill, info):
    name = stem(variant)
    return {
        "schema": "trueid-windows-release/v1",
        "mode": "unsigned",
        "purpose": (
            "local-rehearsal"
            if measured["mode"] == "local"
            else "unsigned-release"
            if measured["mode"] == "unsigned"
            else "validation-only"
        ),
        "variant": variant,
        "version": version(),
        "source": source(measured),
        "metadata": measured,
        "pe": info,
        "members": [_record(n, members[n]) for n in MEMBERS],
        "exe": _record(EXE, members[EXE]),
        "zip": _record(name + ".zip", bundle),
        "sbom": _record(name + ".cdx.json", bill),
    }


def _write(directory, name, data):
    with (directory / name).open("xb") as file:
        file.write(data)


def _extracted(receipt, report, binary):
    require(
        set(report) == SMOKE_KEYS and report["lifecycle"] == "passed",
        "missing extracted executable and lifecycle evidence",
    )
    measured = receipt["metadata"]
    for key in ("binary_bytes", "binary_sha256", "signature", "dlls"):
        require(report[key] == measured[key], "extracted executable mismatch")
    validate_measurement({**measured, **report}, receipt["variant"], binary)
    return report


def verify(directory, variant, extract=None, *, pending=False):
    """Check all public bytes against this checkout. The caller pins source and artifact identity."""
    directory = Path(directory)
    name = stem(variant)
    bundle = regular(directory / (name + ".zip"))
    bill = regular(directory / (name + ".cdx.json"), 8 << 20)
    suffix = ".receipt.pending" if pending else ".receipt.json"
    record = regular(directory / (name + suffix), 1 << 20)
    receipt, document = sbom.loads(record), sbom.loads(bill)
    require(encoded(document) == bill, "unexpected SBOM encoding")
    members = read_archive(bundle)
    for n, data in supporting(variant).items():
        require(members[n] == data, "unreviewed support file")
    measurement = receipt["metadata"]
    info = validate_measurement(measurement, variant, members[EXE])
    sbom.validate(document, TARGETS[variant], version(), members[sbom.NOTICE], measurement, info)
    expected = _receipt(variant, measurement, members, bundle, bill, info)
    if not pending:
        expected["extracted"] = _extracted(expected, receipt["extracted"], members[EXE])
    require(record == encoded(expected), "receipt does not bind package contents")
    if extract is not None:
        dest = Path(extract)
        dest.mkdir(mode=0o700, parents=True, exist_ok=False)
        for key in MEMBERS:
            _write(dest, key, members[key])
            require(regular(dest / key) == members[key], "extracted member mismatch")
    return expected


def seal(directory, variant, report_path):
    """Bind the Windows test result without altering the package or executable."""
    receipt = verify(directory, variant, pending=True)
    report = sbom.loads(regular(report_path, 1 << 20))
    bundle = regular(directory / receipt["zip"]["name"])
    require(sha(bundle) == receipt["zip"]["sha256"], "package changed after extraction")
    receipt["extracted"] = _extracted(receipt, report, read_archive(bundle)[EXE])
    _write(directory, stem(variant) + ".receipt.json", encoded(receipt))
    result = verify(directory, variant)
    (directory / (stem(variant) + ".receipt.pending")).unlink()
    return result


def _check_build_source(measured, local):
    if local:
        require(
            "GITHUB_ACTIONS" not in os.environ and measured["mode"] == "local",
            "local testing cannot issue release evidence",
        )
        return
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=ROOT, text=True).strip()
    require((commit, tree) == (measured["checkout_commit"], measured["checkout_tree"]), "stale source")
    require(os.environ.get("GITHUB_ACTIONS") == "true", "hosted packaging or explicit --local required")
    require(
        source(measured)
        == {
            "commit": os.environ["GITHUB_SHA"],
            "tree": tree,
            "ref": os.environ["GITHUB_REF"],
            "workflow": os.environ["GITHUB_WORKFLOW_REF"],
            "sha": os.environ["GITHUB_WORKFLOW_SHA"],
            "run": os.environ["GITHUB_RUN_ID"],
            "attempt": os.environ["GITHUB_RUN_ATTEMPT"],
        }
        and measured["job"] == os.environ["GITHUB_JOB"],
        "build identity mismatch",
    )
    event = os.environ["GITHUB_EVENT_NAME"]
    if measured["mode"] == "unsigned":
        require(
            event == "workflow_dispatch" and os.environ["GITHUB_REPOSITORY"] == REPO,
            "unsigned release requires canonical tag dispatch",
        )
    else:
        require(event in {"pull_request", "push", "workflow_dispatch"}, "untrusted validation event")
    require(
        not subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=normal"], cwd=ROOT),
        "unclean release sources",
    )


def package(variant, exe, measurement, out, *, local=False, cache=None, rust_docs=None):
    """Only build and validation jobs invoke Cargo or the packager."""
    require(
        not out.exists()
        and exe.name == EXE
        and measurement.name == "build.json"
        and exe.parent == measurement.parent,
        "require new package directory and sibling build outputs",
    )
    require(local or (cache is None and rust_docs is None), "cache overrides require --local")
    binary = regular(exe)
    measured = sbom.loads(regular(measurement, 1 << 20))
    _check_build_source(measured, local)
    require(
        measured["tree_sha256"] == sha(regular(measurement.parent / "tree.txt")), "stale dependency tree"
    )
    info = validate_measurement(measured, variant, binary)
    bill, notices = sbom.generate(
        measurement.parent,
        variant,
        TARGETS[variant],
        version(),
        measured,
        info,
        cache=cache,
        rust_docs=rust_docs,
    )
    members = {**supporting(variant), EXE: binary, sbom.NOTICE: notices}
    bundle = archive(members)
    encoded_bill = encoded(bill)
    result = _receipt(variant, measured, members, bundle, encoded_bill, info)
    require(regular(exe) == binary, "changed executable")
    _check_build_source(measured, local)
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    _write(out, result["zip"]["name"], bundle)
    _write(out, result["sbom"]["name"], encoded_bill)
    _write(out, stem(variant) + ".receipt.pending", encoded(result))
    return verify(out, variant, pending=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("package", "verify", "seal", "inventory", "inspect-pe"):
        p = commands.add_parser(command)
        p.add_argument("--variant", choices=TARGETS, required=True)
        if command in {"inventory", "package"}:
            p.add_argument(
                "--measurement",
                type=Path,
                required=True,
                help="build.json path. inventory only reads sibling tree.txt and metadata.json",
            )
            p.add_argument("--out", type=Path, required=True)
            p.add_argument("--crate-cache", type=Path, help="directory with SHA-256-checked .crate files")
            p.add_argument("--rust-docs", type=Path, help="path to installed Rust copyright inventory")
        if command in {"package", "inspect-pe"}:
            p.add_argument("--exe", type=Path, required=True)
        if command == "package":
            p.add_argument("--local", action="store_true", help="explicit validation-only measurement")
        if command in {"verify", "seal"}:
            p.add_argument("--directory", type=Path, required=True)
        if command == "seal":
            p.add_argument("--report", type=Path, required=True)
        if command == "verify":
            p.add_argument("--extract", type=Path, help="producer smoke destination or sealed extraction")
            p.add_argument(
                "--pending", action="store_true", help="producer-only extraction before lifecycle test"
            )
    args = parser.parse_args()
    variant = args.variant
    if args.command == "inspect-pe":
        data = regular(args.exe)
        print(
            encoded(
                {"exe": _record(EXE, data), "claimed_variant": variant, "pe": inspect_image(data, variant)}
            ).decode()
        )
    elif args.command == "inventory":
        bill, notices = sbom.generate(
            args.measurement.parent,
            variant,
            TARGETS[variant],
            version(),
            cache=args.crate_cache,
            rust_docs=args.rust_docs,
        )
        args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
        _write(args.out, stem(variant) + ".cdx.json", encoded(bill))
        _write(args.out, sbom.NOTICE, notices)
        print("Source inventory only:", TARGETS[variant], len(bill["components"]) + 1, sha(encoded(bill)))
    else:
        if args.command == "package":
            result = package(
                variant,
                args.exe,
                args.measurement,
                args.out,
                local=args.local,
                cache=args.crate_cache,
                rust_docs=args.rust_docs,
            )
        elif args.command == "seal":
            result = seal(args.directory, variant, args.report)
        else:
            if args.pending:
                require(
                    args.extract and not (args.directory / (stem(variant) + ".receipt.json")).exists(),
                    "--pending requires a producer extraction before sealing",
                )
            result = verify(args.directory, variant, args.extract, pending=args.pending)
        print(result["purpose"], variant, "EXE", result["exe"]["sha256"], "ZIP", result["zip"]["sha256"])


if __name__ == "__main__":
    try:
        main()
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        subprocess.CalledProcessError,
        zipfile.BadZipFile,
    ) as exc:
        sys.exit(f"Windows release check refused ({type(exc).__name__}): {exc}")
