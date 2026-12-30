"""TrueID unsigned release. The rehearsal is entirely local. Remote gates never infer a tag."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[2]
REPO = "TadeuszWolfGang/TrueIDv2"
URL = "https://github.com/" + REPO
WORKFLOW = ".github/workflows/release.yml"
PREDICATE = "https://slsa.dev/provenance/v1"
GH = "2.107.0"
VARIANTS = ("msvc", "mingw")
PLATFORMS = ("amd64", "arm64", "sycope")
REQUIRED = {
    "windows-agent-smoke": ["windows-agent-smoke", "windows-agent-mingw"],
    "windows-web-jwt": ["windows-web-jwt"],
    "CodeQL": ["Analyze (rust)"],
    "security-scan": ["sast", "integration", "dependency-audit", "container-scan", "dast"],
    "glibc-compat": ["glibc-compat"],
    "sdk-image-scan": ["sdk-image-scan"],
    "sycope-acceptance": ["acceptance"],
    "python-dependency-audit": ["audit"],
    "live-auth-acceptance": ["live auth acceptance (producer-only)"],
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def unique(items):
    result = {}
    for key, value in items:
        require(key not in result, "duplicate JSON property")
        result[key] = value
    return result


def loads(value):
    return json.loads(value, object_pairs_hook=unique)


def dump(path, obj):
    with path.open("x", encoding="utf-8", newline="\n") as f:
        json.dump(obj, f, sort_keys=True, indent=2, allow_nan=False)
        f.write("\n")


def digest(path):
    require(path.is_file() and not path.is_symlink(), "regular file required")
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def toml(p):
    return tomllib.loads((ROOT / p).read_text(encoding="utf-8"))


def version():
    return toml("crates/agent/Cargo.toml")["package"]["version"]


def versions():
    v = version()
    require(
        re.fullmatch(r"(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){2}", v)
        and max(map(int, v.split("."))) <= 65535,
        "noncanonical version",
    )
    pkgs = [toml(p + "/Cargo.toml")["package"] for p in toml("Cargo.toml")["workspace"]["members"]]
    locked = [(p["name"], p["version"]) for p in toml("Cargo.lock")["package"] if "source" not in p]
    require(
        all(p["version"] == v for p in pkgs) and sorted(locked) == sorted((p["name"], v) for p in pkgs),
        "workspace/lock drift",
    )
    require(f"\n  version: {v}\n" in (ROOT / "docs/openapi.yaml").read_text(), "OpenAPI drift")
    require(f"## [{v}]" in (ROOT / "CHANGELOG.md").read_text(), "missing changelog")
    pin = toml("rust-toolchain.toml")["toolchain"]["channel"]
    require(re.fullmatch(r"\d+\.\d+\.\d+", pin), "floating Rust pin")
    return v


def identity(env, commit, tree):
    ref = "refs/tags/v" + version()
    workflow = REPO + "/" + WORKFLOW + "@" + ref
    for key, value in dict(
        GITHUB_REPOSITORY=REPO,
        GITHUB_EVENT_NAME="workflow_dispatch",
        GITHUB_REF=ref,
        GITHUB_REF_PROTECTED="true",
        GITHUB_WORKFLOW_REF=workflow,
        GITHUB_SHA=commit,
        GITHUB_WORKFLOW_SHA=commit,
        GITHUB_RUN_ATTEMPT="1",
        RUNNER_ENVIRONMENT="github-hosted",
        RELEASE_MODE="unsigned",
    ).items():
        require(env.get(key) == value, "wrong release context: " + key)
    require(all(re.fullmatch("[0-9a-f]{40}", x) for x in (commit, tree)), "bad object ID")
    run = env["GITHUB_RUN_ID"]
    require(re.fullmatch("[1-9][0-9]{0,19}", run), "invalid run")
    return dict(commit=commit, tree=tree, ref=ref, workflow=workflow, sha=commit, run=run, attempt="1")


def peel(obj, read_tag):
    for _ in range(6):
        sha = obj["sha"]
        require(re.fullmatch("[0-9a-f]{40}", sha), "bad tag object")
        if obj["type"] == "commit":
            return sha
        require(obj["type"] == "tag", "tag must resolve to a commit")
        obj = read_tag(sha)["object"]
    raise ValueError("tag nesting")


def cli(*args, json_output=True, output=None, stdin=None):
    cmd = ["gh", *args]
    p = subprocess.run(cmd, check=True, stdout=output or subprocess.PIPE, input=stdin, timeout=360)
    if output is None:
        return loads(p.stdout) if json_output else p.stdout


def api(path, **kw):
    return cli("api", "repos/" + REPO + "/" + path, **kw)


def require_checks(runs, commit, jobs):
    # The newest *push* per required workflow must be complete, on main, at this exact commit.
    for name, checks in REQUIRED.items():
        path = ".github/workflows/" + ("codeql" if name == "CodeQL" else name) + ".yml"
        matches = [r for r in runs if r["path"] == path and r["name"] == name]
        require(matches, "missing " + name)
        run = max(matches, key=lambda x: x["id"])
        require(
            run["head_sha"] == commit
            and run["head_branch"] == "main"
            and run["event"] == "push"
            and run["head_repository"]["full_name"] == REPO
            and run["conclusion"] == "success",
            "unverified main check: " + name,
        )
        actual = jobs(run["id"])
        require(
            actual
            and all(j["conclusion"] == "success" and j["head_sha"] == commit for j in actual)
            and set(checks) <= {j["name"] for j in actual},
            "failed or incomplete jobs: " + name,
        )


def approvals(environments, history, actor):
    """Check actual separate human decisions, including after an environment bypass."""
    for env in environments:
        ids = {
            x["reviewer"]["id"]
            for rule in env["protection_rules"]
            if rule["type"] == "required_reviewers" and rule.get("prevent_self_review") is True
            for x in rule["reviewers"]
            if x["type"] == "User"
        }
        matches = [
            a
            for a in history
            if any(e["id"] == env["id"] and e["name"] == env["name"] for e in a["environments"])
        ]
        require(
            len(matches) == 1
            and len(matches[0]["environments"]) == 1
            and matches[0]["state"] == "approved"
            and matches[0]["user"]["type"] == "User"
            and matches[0]["user"]["id"] in ids - {actor},
            "unverified approval: " + env["name"],
        )


def context():
    versions()
    require(
        not git("status", "--porcelain", "--untracked-files=all")
        and not git("ls-files", "--others", "-i", "--exclude-standard"),
        "dirty or ambient inputs",
    )
    s = identity(os.environ, git("rev-parse", "HEAD"), git("rev-parse", "HEAD^{tree}"))
    require(cli("version", json_output=False).decode().split()[2] == GH, "unexpected gh version")
    tip = s["commit"]
    require(api("branches/main")["protected"] is True, "unprotected main")
    tag = peel(api("git/ref/" + s["ref"][5:])["object"], lambda sha: api("git/tags/" + sha))
    require(api("git/ref/heads/main")["object"]["sha"] == tag == tip, "tag/main drift")
    require(api("git/commits/" + tip)["tree"]["sha"] == s["tree"], "tree drift")
    run = api("actions/runs/" + s["run"])
    require(
        run["head_sha"] == tip
        and run["run_attempt"] == 1
        and run["event"] == "workflow_dispatch"
        and run["path"] == WORKFLOW
        and run["repository"]["full_name"] == REPO
        and run["head_branch"] == s["ref"].split("/")[-1]
        and run["status"] == "in_progress",
        "run drift",
    )
    require_checks(
        api("actions/runs?event=push&head_sha=" + tip + "&branch=main&per_page=100")["workflow_runs"],
        tip,
        lambda i: api(f"actions/runs/{i}/jobs?filter=latest&per_page=100")["jobs"],
    )
    prs = api("commits/" + tip + "/pulls")
    require(
        any(
            p["base"]["ref"] == "main"
            and p["base"]["repo"]["full_name"] == REPO
            and p["merged_at"]
            and p["merge_commit_sha"] == tip
            and approved(p, tip)
            for p in prs
        ),
        "reviewed merge to main required",
    )
    checks = api("commits/" + tip + "/check-runs?per_page=100")
    require(
        0 < checks["total_count"] == len(checks["check_runs"])
        and all(
            c["conclusion"] == "success"
            for c in checks["check_runs"]
            if c["check_suite"]["id"] != run["check_suite_id"]
        ),
        "main check drift",
    )
    require(not api("code-scanning/alerts?ref=refs/heads/main&state=open&per_page=1"), "open CodeQL alerts")
    envs = []
    for name in ("trueid-stage", "trueid-publish"):
        env = api("environments/" + name)
        require(env["name"] == name, "environment drift")
        envs.append(env)
        rules = env["protection_rules"]
        require(
            any(
                x["type"] == "required_reviewers" and x["reviewers"] and x.get("prevent_self_review")
                for x in rules
            ),
            "missing protected environment " + name,
        )
    if os.environ["GITHUB_JOB"] in ("stage", "publish", "observe"):
        history = api("actions/runs/" + s["run"] + "/approvals")
        approvals(envs[:1] if os.environ["GITHUB_JOB"] == "stage" else envs, history, run["actor"]["id"])
    return s


def approved(pr, tip):
    reviews = api(f"pulls/{pr['number']}/reviews?per_page=100")
    require(len(reviews) < 100, "review pagination requires manual resolution")
    last = {}
    for review in reviews:
        if review["state"] in ("CHANGES_REQUESTED", "DISMISSED", "APPROVED"):
            last[review["user"]["login"]] = review
    return any(
        x["state"] == "APPROVED"
        and x["commit_id"] == pr["head"]["sha"]
        and name != pr["user"]["login"]
        and x["user"]["type"] == "User"
        and x["author_association"] in ("OWNER", "MEMBER", "COLLABORATOR")
        for name, x in last.items()
    ) and not any(x["state"] == "CHANGES_REQUESTED" for x in last.values())


def winbase(v):
    require(v in VARIANTS, "unknown variant")
    return f"trueid-{version()}-agent-windows-x64-{v}"


def members(group):
    if group in VARIANTS:
        return {winbase(group) + s for s in (".zip", ".receipt.json", ".cdx.json")}
    if group == "sycope":
        return {f"trueid-{version()}-sycope.zip"}
    require(group in PLATFORMS, "unknown platform")
    return {f"trueid-{version()}-{kind}-linux-{group}.tar.gz" for kind in ("docker", "systemd")}


def inventory():
    return set.union(*(members(x) for x in PLATFORMS + VARIANTS)) | {
        f"trueid-{version()}-verification.json"
    }


def exact(folder, names):
    files = list(folder.iterdir())
    require(
        {p.name for p in files} == names
        and all(p.is_file() and not p.is_symlink() and p.stat().st_size > 0 for p in files),
        "unexpected or missing files",
    )


def checksums(folder):
    return "".join(f"{digest(folder / n)}  {n}\n" for n in sorted(inventory())).encode()


def seal(folder):
    exact(folder, inventory())
    with (folder / "SHA256SUMS").open("xb") as f:
        f.write(checksums(folder))


def verify_sums(folder):
    exact(folder, inventory() | {"SHA256SUMS"})
    require((folder / "SHA256SUMS").read_bytes() == checksums(folder), "SHA256SUMS mismatch")


def extract(raw, folder, expected, sha):
    require(digest(raw) == sha, "transport checksum mismatch")
    with zipfile.ZipFile(raw) as z:
        entries = z.infolist()
        require(len(entries) == len(expected) and set(z.namelist()) == expected, "wrapper contents")
        require(
            all(
                e.orig_filename == e.filename
                and "/" not in e.filename
                and "\\" not in e.filename
                and stat.S_IFMT(e.external_attr >> 16) in (0, stat.S_IFREG)
                and 0 < e.file_size <= 1024**3
                for e in entries
            ),
            "unsafe transport",
        )
        folder.mkdir()
        for e in entries:
            with z.open(e) as src, (folder / e.filename).open("xb") as dst:
                shutil.copyfileobj(src, dst)


def statement(rows, s, file):
    # Verify the CLI's parsed, cryptographically verified statement. Never trust raw bundle metadata.
    expected = {"repository": URL, "path": WORKFLOW, "ref": s["ref"]}
    invocation = URL + f"/actions/runs/{s['run']}/attempts/{s['attempt']}"
    require(len(rows) == 1, "one verified statement required")
    result = rows[0]["verificationResult"]
    uri = URL + "/" + WORKFLOW + "@" + s["ref"]
    cert = result["signature"]["certificate"]
    expected_claims = dict(
        sourceRepositoryURI=URL,
        sourceRepositoryDigest=s["commit"],
        sourceRepositoryRef=s["ref"],
        buildSignerURI=uri,
        buildSignerDigest=s["commit"],
        buildConfigURI=uri,
        buildConfigDigest=s["commit"],
        buildTrigger="workflow_dispatch",
        runInvocationURI=invocation,
        runnerEnvironment="github-hosted",
        sourceRepositoryVisibilityAtSigning="public",
    )
    require(all(cert.get(k) == v for k, v in expected_claims.items()), "wrong signed workflow identity")
    st = result["statement"]
    require(
        st["_type"] == "https://in-toto.io/Statement/v1" and st["predicateType"] == PREDICATE,
        "wrong attestation type",
    )
    require(st["subject"] == [{"name": file.name, "digest": {"sha256": digest(file)}}], "wrong subject")
    b = st["predicate"]["buildDefinition"]
    require(
        b["externalParameters"]["workflow"] == expected
        and b["resolvedDependencies"]
        == [{"uri": "git+" + URL + "@" + s["ref"], "digest": {"gitCommit": s["commit"]}}],
        "wrong source",
    )
    require(st["predicate"]["runDetails"]["metadata"]["invocationId"] == invocation, "wrong run/attempt")


def verify_release(d, folder, s, rid, draft, title, body):
    verify_sums(folder)
    require(
        d["id"] == rid
        and d["tag_name"] == "v" + version()
        and d["target_commitish"] == s["commit"]
        and d["draft"] is draft
        and d["prerelease"] is False
        and d["name"] == title
        and d["body"].replace("\r\n", "\n").strip() == body.strip(),
        "release identity drift",
    )
    a = d["assets"]
    names = inventory() | {"SHA256SUMS"}
    require(
        len(a) == len(names) == len({p["id"] for p in a}) and {p["name"] for p in a} == names, "asset set"
    )
    for p in a:
        f = folder / p["name"]
        require(
            p["state"] == "uploaded"
            and p["digest"] == "sha256:" + digest(f)
            and p["size"] == f.stat().st_size,
            "release asset integrity",
        )


def wrapper_metadata(meta, item, group, s, now):
    aid = item["id"]
    want = item["digest"].removeprefix("sha256:")
    require(
        re.fullmatch(r"[1-9]\d{0,19}", aid) and re.fullmatch("[0-9a-f]{64}", want),
        "invalid artifact outputs",
    )
    run = meta["workflow_run"]
    require(
        meta["id"] == int(aid)
        and meta["name"] == f"{group}-{s['run']}-{s['attempt']}"
        and run["id"] == int(s["run"])
        and run["head_sha"] == s["commit"]
        and meta["digest"] == "sha256:" + want
        and meta["expired"] is False
        and dt.datetime.fromisoformat(meta["expires_at"]) > now + dt.timedelta(minutes=15)
        and now - dt.timedelta(days=6)
        < dt.datetime.fromisoformat(meta["created_at"])
        <= now + dt.timedelta(minutes=1),
        "stale or substituted Actions artifact",
    )
    return want


def fetch(folder, group, expected, s, items):
    item = items[group]
    aid = item["id"]
    require(isinstance(aid, str) and re.fullmatch(r"[1-9]\d{0,19}", aid), "bad artifact id")
    route = "actions/artifacts/" + aid
    info = api(route)
    sha = wrapper_metadata(info, item, group, s, dt.datetime.now(dt.timezone.utc))
    raw = folder / (group + ".transport")
    with raw.open("xb") as f:
        api(route + "/zip", output=f)
    require(raw.stat().st_size == info["size_in_bytes"], "transport size mismatch")
    extract(raw, folder / group, expected, sha)
    return folder / group


def windows_check(folder, v, s, extract_to=None):
    if __package__:
        from . import windows
    else:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import windows
    receipt = windows.verify(folder, v, extract_to)
    require(
        receipt["source"] == s
        and receipt["metadata"]["mode"] == "unsigned"
        and receipt["purpose"] == "unsigned-release"
        and receipt["extracted"]["lifecycle"] == "passed",
        "source mismatch or not an explicitly unsigned release",
    )
    return receipt


def fileproof(file, bundle, s):
    args = [
        "attestation",
        "verify",
        str(file),
        "--repo",
        REPO,
        "--signer-workflow",
        REPO + "/" + WORKFLOW,
        "--source-ref",
        s["ref"],
        "--source-digest",
        s["commit"],
        "--signer-digest",
        s["commit"],
        "--predicate-type",
        PREDICATE,
        "--deny-self-hosted-runners",
        "--format",
        "json",
    ]
    if bundle is not None:
        args += ["--bundle", str(bundle)]
    statement(cli(*args), s, file)


def check_proof(folder, record, s, public=False):
    require(
        set(record) == {"schema", "source", "transports", "bundles", "platforms"}
        and record["source"] == s
        and record["schema"] == "trueid-verification/v1",
        "invalid verification material",
    )
    require(set(record["bundles"]) == set(VARIANTS), "missing variant")
    require(
        set(record["transports"]) == set(VARIANTS + PLATFORMS + ("proof-msvc", "proof-mingw")),
        "invalid transport inventory",
    )
    wrappers = record["transports"].values()
    require(
        len({x["id"] for x in wrappers}) == len(wrappers)
        and all(
            set(x) == {"id", "digest"}
            and re.fullmatch(r"[1-9][0-9]{0,19}", x["id"])
            and re.fullmatch("(?:sha256:)?[0-9a-f]{64}", x["digest"])
            for x in wrappers
        ),
        "invalid artifact IDs/digests",
    )
    binaries = set()
    for v in VARIANTS:
        require(set(record["bundles"][v]) == {"zip", "exe"}, "invalid proof subjects")
        with tempfile.TemporaryDirectory() as work:
            exe_dir = Path(work) / "agent"
            receipt = windows_check(folder, v, s, exe_dir)
            sha = receipt["exe"]["sha256"]
            require(sha not in binaries, "same EXE used for different build variants")
            binaries.add(sha)
            for k, subject in [
                ("zip", folder / (winbase(v) + ".zip")),
                ("exe", exe_dir / "net-identity-agent.exe"),
            ]:
                bundle = Path(work) / (k + ".json")
                # gh accepts JSON-lines bundles. Reject multiple subjects and multiple records.
                bundle.write_text(json.dumps(record["bundles"][v][k], separators=(",", ":")) + "\n")
                fileproof(subject, bundle, s)
                if public:
                    fileproof(subject, None, s)
    platform_hashes = {n: digest(folder / n) for p in PLATFORMS for n in members(p)}
    require(record["platforms"] == platform_hashes, "changed non-Windows input")


def record_name():
    return f"trueid-{version()}-verification.json"


def assemble(work, out, s, items):
    out.mkdir()
    record = {
        "schema": "trueid-verification/v1",
        "source": s,
        "transports": items,
        "bundles": {},
        "platforms": {},
    }
    for group in VARIANTS + PLATFORMS:
        inputs = fetch(work, group, members(group), s, items)
        for f in inputs.iterdir():
            if group in PLATFORMS:
                record["platforms"][f.name] = digest(f)
            with f.open("rb") as src, (out / f.name).open("xb") as dst:
                shutil.copyfileobj(src, dst)
    for v in VARIANTS:
        proof = fetch(work, "proof-" + v, {"zip.json", "exe.json"}, s, items)
        record["bundles"][v] = {k: loads((proof / (k + ".json")).read_bytes()) for k in ("zip", "exe")}
    check_proof(out, record, s)
    dump(out / record_name(), record)
    seal(out)
    verify_sums(out)


def notes():
    src = ROOT / "docs/releases/template.md"
    body = src.read_text().replace("@VERSION@", version()).replace("@REPO@", URL)
    require(
        all(
            "/releases/download/v" + version() + "/" + n in body
            for n in inventory()
            if n.endswith((".zip", ".tar.gz"))
        ),
        "release notes missing archive",
    )
    require(
        all(
            item in body
            for item in (
                "Code signing policy",
                "CODE_SIGNING.md",
                "PRIVACY.md",
                "unsigned",
                "Active Directory",
                "DHCP",
                "operator",
                "SignPath Foundation signing is planned",
                "Approval and onboarding have not been established.",
            )
        ),
        "release policies missing",
    )
    return "TrueID v" + version() + " — unsigned Windows builds and verification", body


def draft(s, folder):
    verify_sums(folder)
    title, body = notes()
    tag = "v" + version()
    releases = api("releases?per_page=100")
    require(
        len(releases) < 100 and not any(x["tag_name"] == tag for x in releases),
        "release exists or ambiguous history",
    )
    data = {
        "name": title,
        "tag_name": tag,
        "target_commitish": s["commit"],
        "draft": True,
        "prerelease": False,
        "body": body,
    }
    # Create once. An interrupted or colliding draft always requires manual review.
    d = cli(
        "api",
        "--method",
        "POST",
        "repos/" + REPO + "/releases",
        "--input",
        "-",
        stdin=json.dumps(data).encode(),
    )
    rid = d["id"]
    require(
        isinstance(rid, int)
        and rid > 0
        and d["draft"]
        and d["tag_name"] == tag
        and d["target_commitish"] == s["commit"]
        and not d["assets"],
        "unexpected draft",
    )
    for n in sorted(inventory() | {"SHA256SUMS"}):
        p = folder / n
        a = cli(
            "api",
            "--method",
            "POST",
            f"https://uploads.github.com/repos/{REPO}/releases/{rid}/assets?name={n}",
            "-H",
            "Content-Type: application/octet-stream",
            "--input",
            str(p),
        )
        require(
            a["name"] == n and a["digest"] == "sha256:" + digest(p) and a["size"] == p.stat().st_size,
            "uploaded asset mismatch",
        )
    created = api(f"releases/{rid}")
    verify_release(created, folder, s, rid, True, title, body)
    return str(rid), asset_ids(created)


def asset_ids(d):
    return hashlib.sha256(
        json.dumps(sorted((a["name"], a["id"]) for a in d["assets"])).encode()
    ).hexdigest()


def publish(s, folder, rid, ids):
    require(re.fullmatch("[1-9][0-9]*", rid), "no validated draft ID")
    title, body = notes()
    route = "releases/" + rid
    d = api(route)
    verify_release(d, folder, s, int(rid), True, title, body)
    require(asset_ids(d) == ids, "draft asset IDs changed")
    releases = api("releases?per_page=100")
    require(
        len(releases) < 100 and [r["id"] for r in releases if r["tag_name"] == d["tag_name"]] == [int(rid)],
        "competing draft",
    )
    # Keep the read/check window short. GitHub does not expose a release-wide transaction.
    require(api(route) == d, "concurrent draft edit")
    result = cli(
        "api",
        "--method",
        "PATCH",
        "repos/" + REPO + "/" + route,
        "-F",
        "draft=false",
        "-F",
        "prerelease=false",
        "-f",
        "make_latest=true",
    )
    verify_release(result, folder, s, int(rid), False, title, body)
    require(asset_ids(result) == ids, "asset substitution")


def anonymous(route):
    # No gh credentials, browser cookies, netrc or public asset downloads.
    return loads(
        subprocess.check_output(
            [
                "curl",
                "-q",
                "--proto",
                "=https",
                "-fsS",
                "--max-time",
                "45",
                "https://api.github.com/repos/" + REPO + "/" + route,
            ]
        )
    )


def observe(s, folder, rid, ids):
    title, body = notes()
    tag = "v" + version()
    data = anonymous("releases/tags/" + tag)
    verify_release(data, folder, s, int(rid), False, title, body)
    require(
        asset_ids(data) == ids
        and data["html_url"] == URL + "/releases/tag/" + tag
        and anonymous("commits/" + tag)["sha"] == s["commit"],
        "wrong public identity",
    )
    for a in data["assets"]:
        require(
            a["browser_download_url"] == URL + "/releases/download/" + tag + "/" + a["name"], "wrong link"
        )
        print(a["id"], a["name"], a["size"], a["digest"])
    check_proof(folder, loads((folder / record_name()).read_bytes()), s, public=True)
    print("Public metadata and attestations verified against staged bytes. No public binary downloads.")


def output(name, value):
    require(re.fullmatch(r"[a-z0-9]+", value), "invalid output")
    with open(os.environ["GITHUB_OUTPUT"], "a") as f:
        f.write(name + "=" + value + "\n")


def verify_public(folder, tag, commit, run):
    """Read-only check from a separately reviewed checkout and an independently chosen run."""
    require(
        tag == "v" + versions()
        and re.fullmatch("[0-9a-f]{40}", commit)
        and re.fullmatch("[1-9][0-9]{0,19}", run),
        "expected reviewed tag, full SHA and run ID",
    )
    require(
        git("rev-parse", "HEAD") == git("rev-parse", "refs/tags/" + tag + "^{commit}") == commit
        and not git("status", "--porcelain", "--untracked-files=all"),
        "unreviewed checkout",
    )
    require(cli("version", json_output=False).decode().split()[2] == GH, "unexpected gh version")
    ref = "refs/tags/" + tag
    s = dict(
        commit=commit,
        tree=git("rev-parse", "HEAD^{tree}"),
        ref=ref,
        workflow=REPO + "/" + WORKFLOW + "@" + ref,
        sha=commit,
        run=run,
        attempt="1",
    )
    info = anonymous("actions/runs/" + run)
    require(
        info["id"] == int(run)
        and info["repository"]["full_name"] == REPO
        and info["head_sha"] == commit
        and info["event"] == "workflow_dispatch"
        and info["head_branch"] == tag
        and info["path"] == WORKFLOW
        and info["run_attempt"] == 1
        and info["conclusion"] == "success",
        "public workflow run mismatch",
    )
    d = anonymous("releases/tags/" + tag)
    observe(s, folder, str(d["id"]), asset_ids(d))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "step", choices=("gate", "attest", "assemble", "stage", "publish", "observe", "inventory", "verify")
    )
    parser.add_argument("--directory", type=Path)
    parser.add_argument("--tag")
    parser.add_argument("--commit")
    parser.add_argument("--run-id")
    parser.add_argument("--variant", choices=VARIANTS)
    args = parser.parse_args()
    if args.step == "verify":
        require(all([args.directory, args.tag, args.commit, args.run_id]), "missing independent identity")
        verify_public(args.directory, args.tag, args.commit, args.run_id)
        return
    if args.step == "inventory":
        versions()
        print("\n".join(sorted(inventory() | {"SHA256SUMS"})))
        return
    require(
        os.environ.get("GITHUB_JOB")
        == ("proof-" + str(args.variant) if args.step == "attest" else args.step),
        "wrong workflow job",
    )
    s = context()
    base = Path(os.environ["RUNNER_TEMP"]) / "release"
    base.mkdir()
    if args.step == "gate":
        output("commit", s["commit"])
        return
    items = loads(os.environ["ARTIFACTS"])
    if args.step == "attest":
        v = args.variant
        folder = fetch(base, v, members(v), s, items)
        windows_check(folder, v, s, base / "extracted")
        return
    if args.step == "assemble":
        assemble(base, base / "final", s, items)
        return
    folder = fetch(base, "final", inventory() | {"SHA256SUMS"}, s, items)
    verify_sums(folder)
    check_proof(folder, loads((folder / record_name()).read_bytes()), s)
    if args.step == "stage":
        rid, ids = draft(s, folder)
        output("rid", rid)
        output("ids", ids)
    else:
        func = publish if args.step == "publish" else observe
        func(s, folder, os.environ["DRAFT_ID"], os.environ["ASSET_IDS"])


if __name__ == "__main__":
    main()
