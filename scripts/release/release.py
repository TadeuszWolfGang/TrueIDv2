"""TrueID unsigned release. The rehearsal is entirely local. Remote gates never infer a tag."""

from __future__ import annotations

import argparse
from contextvars import ContextVar
import time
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
if not __package__:
    sys.path.insert(0, str(ROOT))
    sys.modules["scripts.release.release"] = sys.modules[__name__]

REPO_ID = 1152658244
BASELINE = "a7126bb7d68a1e8c2a3561e4671e4551e98be664"
REPO = "TadeuszWolfGang/TrueIDv2"
URL = "https://github.com/" + REPO
WORKFLOW = ".github/workflows/release.yml"
PREDICATE = "https://slsa.dev/provenance/v1"
GH = "2.107.0"
VARIANTS = ("msvc", "mingw")
PLATFORMS = ("amd64", "arm64", "sycope")
REQUIRED = {
    "release-validation": ["release-contracts", "package-linux-amd64", "package-linux-arm64", "package-sycope"],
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
    timeout = read_timeout(120) if READ_DEADLINE.get() is not None else None
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True, timeout=timeout).strip()


def toml(p):
    return tomllib.loads((ROOT / p).read_text(encoding="utf-8"))


def version():
    return toml("crates/agent/Cargo.toml")["package"]["version"]


def versions(*, release=False):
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
    if release:
        text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        headings = re.findall(r"^## +\[([^\]\n]+)\]([^\n]*)$", text, re.M)
        require(headings and headings[0][0] == v and sum(key == v for key, _ in headings) == 1,
                "missing, wrong or duplicate release heading")
        date = re.fullmatch(r" — (\d{4}-\d{2}-\d{2})", headings[0][1])
        require(date and dt.date.fromisoformat(date[1]) <= dt.datetime.now(dt.timezone.utc).date(),
                "finalize the release date")
    pin = toml("rust-toolchain.toml")["toolchain"]["channel"]
    require(re.fullmatch(r"\d+\.\d+\.\d+", pin), "floating Rust pin")
    return v


def identity(env, commit, tree):
    ref = "refs/tags/v" + version()
    workflow = REPO + "/" + WORKFLOW + "@" + ref
    for key, value in dict(
        GITHUB_REPOSITORY=REPO,
        GITHUB_REPOSITORY_ID=str(REPO_ID),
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


READ_DEADLINE = ContextVar("check_deadline", default=None)
WRITE_LEASE = ContextVar("owner_policy_lease", default=None)
_WRITE_GRANT = ContextVar("release_write_grant", default=None)
PROOF_JOBS = ("proof-msvc", "proof-mingw")
# actions/attest runs after this gate and is outside cli()'s write lease.
# Keep one minute past the configured job cap so both later attest steps still
# have remaining > 1 if runner cancellation lags timeout-minutes.
ATTEST_SAFETY_SECONDS = 60


def attest_lease_limit():
    """Seconds a proof lease must strictly exceed: configured timeout plus safety."""
    text = (ROOT / WORKFLOW).read_text(encoding="utf-8")
    require("\njobs:\n" in text, "proof job timeout drifted")
    jobs = text.split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([a-z0-9-]+):\n", jobs, flags=re.M)
    bodies = dict(zip(parts[1::2], parts[2::2]))
    limits = []
    for name in PROOF_JOBS:
        require(name in bodies, "proof job timeout drifted")
        found = re.findall(r"^    timeout-minutes: ([1-9][0-9]*)$", bodies[name], re.M)
        require(found == ["20"], "proof job timeout drifted")
        limits.append(int(found[0]) * 60 + ATTEST_SAFETY_SECONDS)
    require(limits[0] == limits[1], "proof job timeout drifted")
    return limits[0]


def read_timeout(limit):
    deadline = READ_DEADLINE.get()
    if deadline is None:
        return limit
    remaining = deadline - time.monotonic()
    require(remaining > 0, "check deadline exceeded during evidence read")
    return min(limit, remaining)


def _cli_read(args):
    repo = "repos/" + REPO
    owner = "users/" + REPO.split("/")[0]
    match args:
        case ("version",):
            return True
        case ("attestation", "verify", file, "--repo", project, "--signer-workflow", workflow,
              "--source-ref", ref, "--source-digest", commit, "--signer-digest", signer,
              "--predicate-type", predicate, "--deny-self-hosted-runners", "--format", "json", *bundle):
            return (
                file and not file.startswith("-") and project == REPO and workflow == REPO + "/" + WORKFLOW
                and ref.startswith("refs/tags/v") and re.fullmatch("[0-9a-f]{40}", commit)
                and signer == commit and predicate == PREDICATE
                and (not bundle or (len(bundle) == 2 and bundle[0] == "--bundle" and not bundle[1].startswith("-")))
            )
        case ("api", "--include", "-H", "Cache-Control: no-cache", target):
            return target == repo
        case ("api", target) | ("api", "--include", target):
            if target in ("user", owner, owner + "/ssh_signing_keys?per_page=100"):
                return True
            param = r"[a-z_]+=[A-Za-z0-9._/-]+"
            return re.fullmatch(re.escape(repo) + rf"(?:/[A-Za-z0-9][A-Za-z0-9._-]*)*(?:\?{param}(?:&{param})*)?", target)
    return False


def _cli_write(args, stdin, lease):
    run, job, _, _, commit, tag, rid = lease
    source = (run, commit, "refs/tags/" + tag)
    grant = _WRITE_GRANT.get()
    releases = "repos/" + REPO + "/releases"
    match args:
        case ("POST", target, "--input", "-"):
            return (job == "stage" and grant is None and target == releases and type(stdin) is bytes
                    and stdin == _draft_payload(tag, commit, *notes()))
        case ("POST", target, "-H", "Content-Type: application/octet-stream", "--input", path):
            if job != "stage" or stdin is not None or not grant:
                return False
            expected_source, draft_id, asset = grant
            return (source == expected_source and asset is not None and path == str(asset)
                    and target == f"https://uploads.github.com/{releases}/{draft_id}/assets?name={asset.name}")
        case ("PATCH", target, "-F", "draft=false", "-F", "prerelease=false", "-f", "make_latest=true"):
            return (job == "publish" and stdin is None and grant == (source, rid, None)
                    and rid == os.getenv("DRAFT_ID") and target == releases + "/" + rid)
    return False


def cli(*args, json_output=True, output=None, stdin=None):
    cmd = ["gh", *args]
    timeout = read_timeout(360)
    require(all(type(arg) is str for arg in args), "invalid gh arguments")
    if args[:3] in (("api", "--method", "POST"), ("api", "--method", "PATCH")):
        from scripts.release import policy

        lease = WRITE_LEASE.get()
        require(lease and len(lease) == 7 and lease[:3] == (
            os.getenv("GITHUB_RUN_ID"), os.getenv("GITHUB_JOB"), os.getenv("TRUEID_POLICY")
        ) and lease[4] == os.getenv("GITHUB_SHA") and "refs/tags/" + lease[5] == os.getenv("GITHUB_REF"),
                "missing current policy lease")
        allowed = _cli_write(args[2:], stdin, lease)
        remaining = lease[3] - policy.now()
        require(1 < remaining <= policy.LIFETIME, "expired policy before remote write")
        require(allowed, "unsupported gh write")
        _WRITE_GRANT.set(None)
        timeout = min(timeout, remaining - 1)
    else:
        # gh api can infer a write from fields or input without an explicit method.
        require(stdin is None and _cli_read(args), "unsupported gh command")
    p = subprocess.run(cmd, check=True, stdout=output or subprocess.PIPE, input=stdin, timeout=timeout)
    if output is None:
        return loads(p.stdout) if json_output else p.stdout


def api(path, **kw):
    return cli("api", "repos/" + REPO + "/" + path, **kw)


def list_page(route):
    # Array endpoints have no total_count. Check the Link header without following arbitrary URLs.
    raw = cli("api", "--include", "repos/" + REPO + "/" + route, json_output=False)
    headers, sep, body = raw.replace(b"\r\n", b"\n").partition(b"\n\n")
    require(sep and re.match(rb"HTTP/\S+ 200\b", headers), "missing page headers")
    links = [h for h in headers.splitlines() if h.lower().startswith(b"link:")]
    require(len(links) <= 1, "ambiguous pagination links")
    return loads(body), any(b'rel="next"' in h for h in links)


def pages(path, key=None, *, read=None):
    """Stable bounded traversal. Saturated search results, truncation and duplicates refuse."""
    def scan():
        rows, seen = [], set()
        total = None
        for number in range(1, 101):
            route = path + ("&" if "?" in path else "?") + f"per_page=100&page={number}"
            if key:
                obj = (read or api)(route)
                require(isinstance(obj, dict) and key in obj and "total_count" in obj, "missing page")
                if total is None:
                    total = obj["total_count"]
                require(type(total) is int and total == obj["total_count"] and 0 <= total <= 10000,
                        "page count drift")
                require(not (key == "workflow_runs" and total >= 1000), "ambiguous run search limit")
                batch = obj[key]
                require(isinstance(batch, list) and len(batch) == min(100, total - len(rows)),
                        "truncated page")
                more = len(rows) + len(batch) < total
            else:
                batch, more = list_page(route)
                if not more and len(batch) == 100:
                    # Even a stripped next-link must not conceal a later veto.
                    probe, continues = list_page(route.rsplit("=", 1)[0] + "=" + str(number + 1))
                    require(probe == [] and not continues, "missing next-page link")
                require(isinstance(batch, list) and len(batch) <= 100 and (not more or len(batch) == 100)
                        and (number == 1 or batch), "truncated collection")
            for item in batch:
                require(isinstance(item, dict), "malformed collection")
                identity = item.get("id", item.get("sha", json.dumps(item, sort_keys=True)))
                require(identity is not None and identity not in seen, "duplicate evidence or repeated page")
                seen.add(identity)
                rows.append(item)
            if not more:
                return rows, number
        raise ValueError("unbounded evidence")

    rows, count = scan()
    if count > 1:
        require(scan() == (rows, count), "page content drift")
    return rows


def require_checks(runs, commit, jobs):
    from scripts.release import checks

    return checks.require_checks(runs, commit, jobs)


def producer_success(run, jobs, s):
    from scripts.release import checks

    return checks.producer_success(run, jobs, s)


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


def tag_identity(s, read):
    ref = s["ref"]
    tag = read("git/ref/" + ref[5:])
    obj = tag["object"]
    require(tag["ref"] == ref and obj["type"] == "tag"
            and obj["sha"] == git("rev-parse", "--verify", ref), "annotated tag drift")
    annotated = read("git/tags/" + obj["sha"])
    require(annotated["sha"] == obj["sha"] and annotated["tag"] == ref.split("/")[-1]
            and annotated["object"] == dict(annotated["object"], type="commit", sha=s["commit"]),
            "wrong annotated tag target")
    require(read("git/commits/" + s["commit"])["tree"]["sha"] == s["tree"], "tree drift")


def current(s):
    from scripts.release import checks

    require(api("branches/main")["protected"] is True, "unprotected main")
    tag_identity(s, api)
    main = api("git/ref/heads/main")
    require(main["ref"] == "refs/heads/main" and main["object"]["type"] == "commit"
            and main["object"]["sha"] == s["commit"], "main drift")
    run = api("actions/runs/" + s["run"])
    checks.release_run(run, s)
    checks.definition(run, api)
    require(run["status"] == "in_progress" and run["actor"]["type"] == "User", "run drift")
    return run


def context():
    from scripts.release import checks, policy, reviews

    WRITE_LEASE.set(None)
    versions(release=True)
    require(
        not git("status", "--porcelain", "--untracked-files=all")
        and not git("ls-files", "--others", "-i", "--exclude-standard"),
        "dirty or ambient inputs",
    )
    s = identity(os.environ, git("rev-parse", "HEAD"), git("rev-parse", "HEAD^{tree}"))
    require(cli("version", json_output=False).decode().split()[2] == GH, "unexpected gh version")
    job = os.environ["GITHUB_JOB"]
    rid = _draft_id(os.getenv("DRAFT_ID")) if job == "publish" else None

    def verify(run):
        signed, envs, expires = policy.authorize(s, run)
        for pr in reviews.coverage(s["commit"], s["tree"], signed=signed):
            checks.pr_comparison(pr)
        require(not pages("code-scanning/alerts?ref=refs/heads/main&state=open"), "open CodeQL alerts")
        require(envs[0]["id"] != envs[1]["id"], "same approval environment")
        if job in ("stage", "publish"):
            history = pages("actions/runs/" + s["run"] + "/approvals")
            approvals(envs[:1] if job == "stage" else envs, history, run["actor"]["id"])
        again = current(s)
        require(all(run[k] == again[k] for k in ("workflow_id", "check_suite_id", "actor")), "producer drift")
        reviews._policy(signed)
        return expires

    expires = checks.wait(s, None, rid, verify=verify)
    require(type(expires) is int, "expired policy after authorization")
    remaining = expires - policy.now()
    require(type(remaining) is int and 0 < remaining <= policy.LIFETIME, "expired policy after authorization")
    if job in ("stage", "publish"):
        require(remaining > 1, "expired policy before remote write")
        WRITE_LEASE.set((s["run"], job, os.environ["TRUEID_POLICY"], expires,
                         s["commit"], s["ref"].removeprefix("refs/tags/"), rid))
    if job in PROOF_JOBS:
        require(remaining > attest_lease_limit(), "attestation outside validated policy window")
    return s


def approved(pr, tip, minimum=1):
    from scripts.release import reviews

    return reviews.approved(pr, tip, minimum)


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
        type(a) is list and len(a) == len(names)
        and all(type(p) is dict and type(p.get("id")) is int and p["id"] > 0 for p in a)
        and len({p["id"] for p in a}) == len(names) and {p["name"] for p in a} == names,
        "asset set",
    )
    for p in a:
        f = folder / p["name"]
        require(
            p["state"] == "uploaded"
            and type(p.get("size")) is int and p["size"] == f.stat().st_size
            and p["digest"] == "sha256:" + digest(f),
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


def _draft_id(value):
    require(type(value) is str and re.fullmatch("[1-9][0-9]{0,19}", value), "no validated draft ID")
    return value


def _release_id(data):
    rid = data.get("id")
    require(type(rid) is int and 0 < rid < 10**20, "invalid release ID")
    return rid


def _draft_payload(tag, commit, title, body):
    data = {
        "name": title,
        "tag_name": tag,
        "target_commitish": commit,
        "draft": True,
        "prerelease": False,
        "body": body,
    }
    return json.dumps(data).encode()


def draft(s, folder):
    verify_sums(folder)
    title, body = notes()
    tag = "v" + version()
    releases = pages("releases")
    require(
        s["ref"] == "refs/tags/" + tag and not any(x["tag_name"] == tag for x in releases),
        "release exists or ambiguous history",
    )
    # Create once. An interrupted or colliding draft always requires manual review.
    d = cli(
        "api",
        "--method",
        "POST",
        "repos/" + REPO + "/releases",
        "--input",
        "-",
        stdin=_draft_payload(tag, s["commit"], title, body),
    )
    rid = _release_id(d)
    require(
        d["draft"] is True
        and d["prerelease"] is False
        and d["tag_name"] == tag
        and d["target_commitish"] == s["commit"]
        and d["name"] == title
        and d["body"].replace("\r\n", "\n").strip() == body.strip()
        and d["assets"] == [],
        "unexpected draft",
    )
    source = (s["run"], s["commit"], s["ref"])
    for n in sorted(inventory() | {"SHA256SUMS"}):
        p = folder / n
        token = _WRITE_GRANT.set((source, str(rid), p))
        try:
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
        finally:
            _WRITE_GRANT.reset(token)
        require(
            a["name"] == n and a["digest"] == "sha256:" + digest(p) and a["size"] == p.stat().st_size,
            "uploaded asset mismatch",
        )
    created = api(f"releases/{rid}")
    require(_release_id(created) == rid, "draft ID changed")
    verify_release(created, folder, s, rid, True, title, body)
    return str(rid), asset_ids(created)


def asset_ids(d):
    return hashlib.sha256(
        json.dumps(sorted((a["name"], a["id"]) for a in d["assets"])).encode()
    ).hexdigest()


def publish(s, folder, rid, ids):
    from scripts.release import policy

    _draft_id(rid)
    title, body = notes()
    route = "releases/" + rid

    def checked_snapshot(data):
        require(_release_id(data) == int(rid), "draft ID changed")
        verify_release(data, folder, s, int(rid), True, title, body)
        require(asset_ids(data) == ids, "draft asset IDs changed")
        # Preserve JSON types even in nested fields outside the asset-ID digest.
        return policy.canonical(data)

    d = api(route)
    snapshot = checked_snapshot(d)
    releases = pages("releases")
    require(
        [_release_id(r) for r in releases if r["tag_name"] == d["tag_name"]] == [int(rid)],
        "competing draft",
    )
    # Keep the read/check window short. GitHub does not expose a release-wide transaction.
    require(checked_snapshot(api(route)) == snapshot, "concurrent draft edit")
    source = (s["run"], s["commit"], s["ref"])
    token = _WRITE_GRANT.set((source, rid, None))
    try:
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
    finally:
        _WRITE_GRANT.reset(token)
    require(_release_id(result) == int(rid), "release ID changed")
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
            ],
            timeout=read_timeout(45),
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



def output(name, value):
    require(re.fullmatch(r"[a-z0-9]+", value), "invalid output")
    with open(os.environ["GITHUB_OUTPUT"], "a") as f:
        f.write(name + "=" + value + "\n")


def verify_public(folder, tag, commit, run, rid, ids, sums):
    """Repeatable consumer verification with independently preserved staging anchors."""
    from scripts.release import checks

    require(
        tag == "v" + versions(release=True)
        and re.fullmatch("[0-9a-f]{40}", commit)
        and all(re.fullmatch("[1-9][0-9]{0,19}", i) for i in (run, rid))
        and all(re.fullmatch("[0-9a-f]{64}", i) for i in (ids, sums)),
        "missing trusted tag, commit, run, release, asset identities or checksum anchor",
    )
    require(
        git("rev-parse", "HEAD") == git("rev-parse", "refs/tags/" + tag + "^{commit}") == commit
        and not git("status", "--porcelain", "--untracked-files=all")
        and not git("ls-files", "--others", "-i", "--exclude-standard"),
        "unreviewed checkout",
    )
    require(cli("version", json_output=False).decode().split()[2] == GH, "unexpected gh version")
    ref = "refs/tags/" + tag
    s = dict(
        commit=commit, tree=git("rev-parse", "HEAD^{tree}"), ref=ref,
        workflow=REPO + "/" + WORKFLOW + "@" + ref, sha=commit, run=run, attempt="1",
    )
    route = "actions/runs/" + run
    tag_identity(s, anonymous)
    info = anonymous(route)
    checks.definition(info, anonymous, active=False)
    jobs = pages(route + "/attempts/1/jobs", "jobs", read=anonymous)
    producer_success(info, jobs, s)
    require(digest(folder / "SHA256SUMS") == sums, "staged checksum anchor changed")
    observe(s, folder, rid, ids)
    tag_identity(s, anonymous)
    again = anonymous(route)
    checks.release_run(again, s)
    require(checks.complete(again) and again["check_suite_id"] == info["check_suite_id"]
            and again["workflow_id"] == info["workflow_id"]
            and digest(folder / "SHA256SUMS") == sums, "producer or local evidence drift")
    print("Verified original publication and all four attestations. No public binary downloads.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "step", choices=("gate", "attest", "assemble", "stage", "publish", "inventory", "verify")
    )
    parser.add_argument("--directory", type=Path)
    parser.add_argument("--tag")
    parser.add_argument("--commit")
    parser.add_argument("--run-id")
    parser.add_argument("--release-id")
    parser.add_argument("--asset-ids-sha256")
    parser.add_argument("--sums-sha256")
    parser.add_argument("--variant", choices=VARIANTS)
    args = parser.parse_args()
    if args.step == "verify":
        require(all([args.directory, args.tag, args.commit, args.run_id]), "missing independent identity")
        require(args.release_id and args.asset_ids_sha256 and args.sums_sha256, "missing staging evidence")
        try:
            verify_public(args.directory, args.tag, args.commit, args.run_id, args.release_id,
                          args.asset_ids_sha256, args.sums_sha256)
        except (OSError, subprocess.SubprocessError, KeyError, TypeError, ValueError):
            print("UNVERIFIED: stop promotion and reconcile the same attempt read-only", file=sys.stderr)
            raise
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
    require(context() == s, "pre-write promotion identity changed")
    if args.step == "stage":
        rid, ids = draft(s, folder)
        output("rid", rid)
        output("ids", ids)
        print("Preserve independent staging record", s["run"], s["commit"], s["tree"],
              rid, ids, digest(folder / "SHA256SUMS"))
    else:
        publish(s, folder, os.environ["DRAFT_ID"], os.environ["ASSET_IDS"])


if __name__ == "__main__":
    main()
