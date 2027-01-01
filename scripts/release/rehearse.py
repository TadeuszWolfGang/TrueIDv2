"""Offline release checks and scoped evidence. No dispatch, upload, signer or Git mutations."""

import argparse
import hashlib
from pathlib import Path
import re
import sys
import unittest
import xml.etree.ElementTree as ET

if __package__:
    from . import release as r
else:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from scripts.release import release as r

START = "<!-- BEGIN checked inputs -->"
END = "<!-- END checked inputs -->"


def configuration(text, ref):
    """Review the exact inert artifact contract, without claiming server validation."""
    r.require(ref == "refs/tags/v" + r.version(), "unverified version parameter")
    namespace = "{http://signpath.io/artifact-configuration/v1}"

    def shape(node):
        r.require(not (node.text or "").strip() and not (node.tail or "").strip(), "unexpected text")
        r.require(node.tag.startswith(namespace), "namespace")
        return (node.tag[len(namespace) :], node.attrib, [shape(c) for c in node])

    name = "net-identity-agent.exe"
    attrs = {
        "path": name,
        "product-name": "TrueID",
        "product-version": "${version}",
        "file-version": "${version}",
        "company-name": "TadeuszWolfGang",
        "original-filename": name,
    }
    expected = (
        "artifact-configuration",
        {},
        [
            ("parameters", {}, [("parameter", {"name": "version", "required": "true"}, [])]),
            ("zip-file", {}, [("pe-file", attrs, [("authenticode-sign", {}, [])])]),
        ],
    )
    r.require("<!" not in text and shape(ET.fromstring(text)) == expected, "signing configuration changed")
    return ref.removeprefix("refs/tags/v") + ".0"


def future_input(transport, expected_transport, expected_exe, ref):
    """Offline shape and equality check. Never a signing request."""
    import tempfile
    from scripts.release import windows

    configuration((r.ROOT / "scripts/release/signpath.xml").read_text(), ref)
    with tempfile.TemporaryDirectory() as work:
        root = Path(work) / "input"
        r.extract(transport, root, {windows.EXE}, expected_transport)
        exe = root / windows.EXE
        r.require(r.digest(exe) == expected_exe, "changed signing input")
        return windows.pe.inspect(windows.regular(exe), r.version())


def contracts():
    v = r.versions()
    configuration((r.ROOT / "scripts/release/signpath.xml").read_text(), "refs/tags/v" + v)
    r.notes()
    for name in (r.WORKFLOW, ".github/workflows/windows-agent-smoke.yml",
                 ".github/workflows/release-validation.yml"):
        text = (r.ROOT / name).read_text()
        uses = re.findall(r"(?m)^\s*(?:- )?uses: (\S+)", text)
        r.require(
            uses
            and all(
                re.fullmatch(r"(?:actions/[\w-]+|docker/setup-buildx-action)@[0-9a-f]{40}", x) for x in uses
            ),
            "action pin",
        )
        r.require(
            "pull_request_target" not in text
            and "secrets." not in text
            and text.count("persist-credentials: false") == text.count("uses: actions/checkout@"),
            "unsafe validation",
        )
        if name == r.WORKFLOW:
            r.require(
                text.count("create-storage-record: false") == text.count("uses: actions/attest@") == 4
                and text.count("attestations: write") == text.count("id-token: write") == 2
                and text.count("contents: write") == 2
                and "workflow_dispatch:" in text
                and "inputs.mode == 'unsigned'" in text
                and "github.ref_protected" in text,
                "release permissions or proof drift",
            )
        else:
            r.require(": write" not in text and "contents: read" in text, "unsafe validation permissions")
    return v


UNTRACKED = (
    ".gitattributes",
    ".github/workflows/release.yml",
    "crates/agent/build.rs",
    "crates/agent/build",
    "crates/agent/tests",
    "scripts/windows",
    "scripts/release",
    "docs/windows",
    "docs/PRIVACY.md",
    "docs/CODE_SIGNING.md",
    "docs/releases",
    ".github/workflows/release-validation.yml",
    "apps/engine/src/dns_privacy.rs",
)


def snapshot_base(candidate):
    # Freeze this release's source only while that version is the candidate.
    return "v0.8.1" if candidate == "0.8.2" else None


def manifest(tag):
    version = r.version()
    path = f"docs/releases/v{version}/SIGNPATH.md"
    r.require(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag), "expected baseline tag")
    base = r.git("rev-parse", "--verify", "refs/tags/" + tag + "^{commit}")
    if version == "0.8.2":
        r.require(tag == snapshot_base(version) and base == r.BASELINE, "moved release baseline")
    tree = r.git("rev-parse", base + "^{tree}")
    changed = set(r.git("diff", "--name-only", base, "--").splitlines())
    new = set(
        r.git(
            "ls-files",
            "--others",
            "--exclude-standard",
            "--",
            *UNTRACKED,
        ).splitlines()
    )
    rows = []
    for name in sorted((changed | new) - {path}):
        r.require(re.fullmatch(r"[\w./-]+", name) and ".." not in Path(name).parts, "scope")
        r.require((r.ROOT / name).resolve() == r.ROOT / name, "linked manifest input")
        rows.append(f"{r.digest(r.ROOT / name)}  {name}\n")
    aggregate = hashlib.sha256("".join(rows).encode()).hexdigest()
    assets = "\n".join(sorted(r.inventory() | {"SHA256SUMS"}))
    body = (
        f"Baseline `{tag}` commit `{base}`, tree `{tree}`.\n\n"
        f"Scoped changes excluding this page, {len(rows)} files. SHA-256 of the UTF-8 lines with LF below "
        f"`{aggregate}`.\n\n"
        + chr(96) * 3
        + "text\n"
        + "".join(rows)
        + chr(96) * 3
        + "\n\nIntended release inventory (names only)\n\n"
        + chr(96) * 3
        + "text\n"
        + assets
        + "\n"
        + chr(96) * 3
    )
    return r.ROOT / path, START + "\n" + body + "\n" + END


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--candidate", action="store_true")
    mode.add_argument("--release-ready", action="store_true", help="Require final date and pinned evidence")
    mode.add_argument("--check", metavar="BASE_TAG")
    mode.add_argument("--update", metavar="BASE_TAG")
    args = parser.parse_args()
    version = contracts()
    if args.release_ready:
        r.require(r.versions(release=True) == version and snapshot_base(version), "no pinned release snapshot")
    suite = unittest.defaultTestLoader.loadTestsFromNames(
        ["scripts.release." + p.stem for p in sorted((r.ROOT / "scripts/release").glob("test_*.py"))]
    )
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful() or result.skipped or not result.testsRun:
        raise SystemExit(1)
    if args.candidate or args.release_ready:
        args.check = snapshot_base(version)
    if args.check or args.update:
        path, block = manifest(args.check or args.update)
        text = path.read_text(encoding="utf-8")
        r.require(
            text.count(START) == text.count(END) == 1 and text.index(START) < text.index(END),
            "manifest markers",
        )
        expected = text[: text.index(START)] + block + text[text.index(END) + len(END) :]
        if args.check:
            r.require(expected == text, "review scope and update stale release evidence")
        elif expected != text:
            path.write_text(expected, encoding="utf-8", newline="\n")
    print("Offline rehearsal only. No signing, attestations or releases. Intended assets for v" + version)
    print("\n".join(sorted(r.inventory() | {"SHA256SUMS"})))


if __name__ == "__main__":
    main()
