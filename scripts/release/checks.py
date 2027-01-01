"""Read-only, SHA-bound reconciliation of workflow runs, attempt jobs and checks."""

import re
import subprocess
import time
from time import sleep

from scripts.release import release as r

ACTIONS = (15368, "github-actions")
SECURITY = (57789, "github-advanced-security")
PRODUCER = {
    "dispatch",
    "gate",
    "msvc",
    "mingw",
    "amd64",
    "arm64",
    "sycope",
    "proof-msvc",
    "proof-mingw",
    "assemble",
    "stage",
    "publish",
}


def repository(run):
    return all(
        run[key]["id"] == r.REPO_ID and run[key]["full_name"] == r.REPO
        for key in ("repository", "head_repository")
    )


def definition(run, read, *, active=True):
    ident = run["workflow_id"]
    r.require(type(ident) is int and ident > 0, "missing workflow ID")
    wf = read(f"actions/workflows/{ident}")
    r.require(
        wf["id"] == ident
        and wf["name"] == run["name"]
        and wf["path"] == run["path"]
        and (not active or wf["state"] == "active"),
        "untrusted workflow definition",
    )


def release_run(run, s):
    r.require(
        repository(run)
        and run["id"] == int(s["run"])
        and run["head_sha"] == s["commit"]
        and run["head_branch"] == s["ref"].split("/")[-1]
        and run["event"] == "workflow_dispatch"
        and run["path"] == r.WORKFLOW
        and run["name"] == "coordinated-release"
        and run["run_attempt"] == 1
        and run["check_suite_id"] > 0,
        "release run identity or attempt",
    )


def complete(row):
    return row["status"] == "completed" and row["conclusion"] == "success"


def job_identity(job, run):
    return (
        job["run_id"] == run["id"]
        and job["head_sha"] == run["head_sha"]
        and job["run_attempt"] == run["run_attempt"]
        and job["id"] > 0
    )


def producer_success(run, jobs, s):
    release_run(run, s)
    r.require(
        complete(run)
        and len(jobs) == len(PRODUCER) == len({j["id"] for j in jobs})
        and {j["name"] for j in jobs} == PRODUCER,
        "incomplete original producer",
    )
    for job in jobs:
        name = job["name"]
        steps = job["steps"]
        r.require(
            job_identity(job, run) and complete(job) and steps and all(map(complete, steps)),
            "original producer job or step failed: " + name,
        )
        critical = []
        if name in ("stage", "publish"):
            critical = ["Validate and " + name]
        elif name.startswith("proof-"):
            critical = ["Attest exe", "Attest zip"]
        for label in critical:
            r.require(sum(step["name"] == label for step in steps) == 1, "missing step: " + label)


SCHEDULED = frozenset({"CodeQL", "security-scan", "sdk-image-scan", "python-dependency-audit"})


def _bind_jobs(run, actual, bound):
    name = run["name"]
    required = r.REQUIRED[name]
    r.require(
        sorted(j["name"] for j in actual) == sorted(required), "missing or duplicated jobs: " + name
    )
    for job in actual:
        jid = job["id"]
        r.require(
            job_identity(job, run)
            and complete(job)
            and jid not in bound
            and job["check_run_url"] == f"https://api.github.com/repos/{r.REPO}/check-runs/{jid}",
            "invalid attempt job: " + job["name"],
        )
        bound[jid] = (job["name"], run["check_suite_id"])


def bind_schedules(runs, push, bound):
    """Accept only known main schedules, after all mandatory push jobs were independently bound."""
    workflows = {x["name"]: x for x in push}
    for run in runs:
        if run["event"] != "schedule":
            continue
        name = run["name"]
        source = workflows.get(name)
        r.require(
            name in SCHEDULED and source and repository(run) and complete(run)
            and run["run_attempt"] == 1 and run["head_branch"] == "main"
            and all(run[k] == source[k] for k in ("workflow_id", "path", "head_sha"))
            and run["id"] != source["id"] and run["check_suite_id"] != source["check_suite_id"],
            "unverified main schedule: " + name,
        )
        _bind_jobs(run, attempt_jobs(run), bound)


def require_checks(runs, commit, jobs):
    """Exactly one main push per required definition. No name-only or older success fallback."""
    bound = {}
    for name in r.REQUIRED:
        path = ".github/workflows/" + name.lower() + ".yml"
        matches = [run for run in runs if run["name"] == name or run["path"] == path]
        r.require(len(matches) == 1, "missing or ambiguous main push: " + name)
        run = matches[0]
        r.require(
            run["path"] == path
            and run["name"] == name
            and repository(run)
            and run["head_sha"] == commit
            and run["head_branch"] == "main"
            and run["event"] == "push"
            and complete(run)
            and run["run_attempt"] == 1,
            "unverified main check: " + name,
        )
        _bind_jobs(run, jobs(run["id"]), bound)
    return bound


def issuer(check):
    return check["app"]["id"], check["app"]["slug"]


def attempt_jobs(run):
    return r.pages(f"actions/runs/{run['id']}/attempts/1/jobs", "jobs")


def refused(run, suite, s):
    """Only a dispatch/gate refusal before any production is recoverable."""
    release_run(run, {**s, "run": str(run["id"])})
    definition(run, r.api)
    r.require(
        run["status"] == "completed" and run["conclusion"] == "failure", "concurrent or ambiguous promotion"
    )
    jobs = attempt_jobs(run)
    by_name = {j["name"]: j for j in jobs}
    r.require(
        len(jobs) == len(by_name) == len(PRODUCER)
        and set(by_name) == PRODUCER
        and len(suite) == len(jobs)
        and len({j["id"] for j in jobs}) == len(jobs),
        "incomplete historical release",
    )
    refused_at = "gate" if complete(by_name["dispatch"]) else "dispatch"
    checks = {c["id"]: c for c in suite}
    for job in jobs:
        name = job["name"]
        expected = "failure" if name == refused_at else "success" if name == "dispatch" else "skipped"
        check = checks.get(job["id"])
        r.require(
            job_identity(job, run)
            and job["status"] == "completed"
            and job["conclusion"] == expected
            and check
            and issuer(check) == ACTIONS
            and check["name"] == name
            and check["status"] == "completed"
            and check["conclusion"] == expected,
            "unreconciled prior release side effects",
        )
        if expected == "skipped":
            r.require(not job.get("steps"), "historical skipped job ran steps")
    r.require(
        not r.pages(f"actions/runs/{run['id']}/artifacts", "artifacts"), "prior promotion left artifacts"
    )


def _positive_int(value):
    return type(value) is int and value > 0


def _valid_sha(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value) is not None


def _comparison_identity(pr):
    """Project both PR representations onto the fields supplied by Checks."""
    r.require(
        isinstance(pr, dict) and _positive_int(pr.get("id")) and _positive_int(pr.get("number")),
        "invalid CodeQL PR identity",
    )
    sides = []
    for key in ("head", "base"):
        side = pr.get(key)
        r.require(
            isinstance(side, dict) and isinstance(side.get("ref"), str) and side["ref"]
            and _valid_sha(side.get("sha")) and isinstance(side.get("repo"), dict)
            and _positive_int(side["repo"].get("id")) and side["repo"]["id"] == r.REPO_ID,
            "invalid CodeQL PR " + key,
        )
        sides.append((side["ref"], side["sha"]))
    return pr["id"], pr["number"], *sides


def _comparison_pages(*args):
    try:
        return r.pages(*args)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"invalid CodeQL comparison evidence: {exc}") from exc


def _pr_analysis(number, base, head):
    ref = f"refs/pull/{number}/merge"
    rows = _comparison_pages(f"code-scanning/analyses?ref={ref}&tool_name=CodeQL")
    seen_ids = set()
    commits = {}
    matched = False
    for row in rows:
        sha = row.get("commit_sha")
        analysis_id = row.get("id")
        r.require(
            row.get("ref") == ref and _positive_int(analysis_id)
            and _valid_sha(sha) and analysis_id not in seen_ids,
            "invalid or duplicate CodeQL PR analysis",
        )
        seen_ids.add(analysis_id)
        if sha not in commits:
            commits[sha] = r.api("git/commits/" + sha)
        commit = commits[sha]
        r.require(isinstance(commit, dict) and commit.get("sha") == sha, "wrong CodeQL merge commit")
        parents = commit.get("parents")
        r.require(
            isinstance(parents, list) and len(parents) == 2
            and all(isinstance(p, dict) and _valid_sha(p.get("sha")) for p in parents),
            "invalid CodeQL merge parents",
        )
        # Only the second parent can establish that a scan belongs to an earlier head.
        if parents[1]["sha"] != head:
            continue
        tool = row.get("tool")
        tree = commit.get("tree")
        r.require(
            not matched and parents[0]["sha"] == base
            and row.get("analysis_key") == ".github/workflows/codeql.yml:analyze"
            and row.get("category") == "/language:rust"
            and isinstance(tool, dict) and tool.get("name") == "CodeQL"
            and row.get("error") == "" and _positive_int(row.get("rules_count"))
            and type(row.get("results_count")) is int and row["results_count"] >= 0
            and isinstance(tree, dict) and _valid_sha(tree.get("sha"))
            and tree["sha"] == r.git("rev-parse", head + "^{tree}"),
            "ambiguous or invalid CodeQL analysis for reviewed PR merge",
        )
        matched = True
    r.require(matched, "missing CodeQL analysis for reviewed PR merge")


def pr_comparison(pr):
    """Bind the independent GHAS verdict and Rust merge analysis to the reviewed PR."""
    identity = _comparison_identity(pr)
    number, head = pr["number"], pr["head"]["sha"]
    rows = _comparison_pages(f"commits/{head}/check-runs?filter=all", "check_runs")
    r.require(all(isinstance(x.get("name"), str) and x["name"] for x in rows), "unnamed check in CodeQL evidence")
    verdicts = [x for x in rows if x["name"] == "CodeQL"]
    r.require(len(verdicts) == 1, "missing or ambiguous independent PR CodeQL comparison")
    check = verdicts[0]
    app, output = check.get("app"), check.get("output")
    summary = (
        f"[View all branch alerts](/{r.REPO}/security/code-scanning?"
        f"query=pr%3A{number}+tool%3ACodeQL+is%3Aopen)."
    )
    r.require(
        _positive_int(check.get("id")) and check.get("head_sha") == head
        and isinstance(app, dict) and _positive_int(app.get("id"))
        and (app["id"], app.get("slug")) == SECURITY
        and check.get("status") == "completed" and check.get("conclusion") == "success"
        and isinstance(output, dict) and output.get("summary") == summary,
        "invalid independent PR CodeQL comparison",
    )
    links = check.get("pull_requests")
    r.require(
        isinstance(links, list)
        and (not links or (len(links) == 1 and _comparison_identity(links[0]) == identity)),
        "conflicting or ambiguous CodeQL PR linkage",
    )
    _pr_analysis(number, pr["base"]["sha"], head)


_SARIF_ID = re.compile(
    r"\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z"
)
_NIL_SARIF = "00000000-0000-0000-0000-000000000000"
_MARKER_PREFIX = "codeql-ingestion-"
_MARKER_SUFFIX = "-marker"
_MARKER_STEP = "Publish the public CodeQL ingestion marker"


def _push_codeql(sha, check):
    """The trusted first-attempt main push. A schedule cannot take its place."""
    runs = r.pages("actions/runs?head_sha=" + sha, "workflow_runs")
    found = [
        run for run in runs
        if run.get("event") == "push"
        and run.get("name") == "CodeQL"
        and run.get("path") == ".github/workflows/codeql.yml"
    ]
    r.require(len(found) == 1, "missing or ambiguous CodeQL push")
    run = found[0]
    r.require(
        repository(run)
        and type(run.get("id")) is int
        and run["id"] > 0
        and run.get("head_sha") == sha
        and run.get("head_branch") == "main"
        and complete(run)
        and run.get("run_attempt") == 1
        and run.get("check_suite_id") == check["check_suite"]["id"],
        "unverified CodeQL push workflow",
    )
    return run


def _marker_step(run, check):
    jobs = attempt_jobs(run)
    found = [job for job in jobs if job.get("name") == "Analyze (rust)"]
    r.require(len(found) == 1, "missing or ambiguous CodeQL analyze job")
    job = found[0]
    steps = job.get("steps")
    r.require(isinstance(steps, list) and all(isinstance(step, dict) for step in steps), "missing CodeQL marker step")
    markers = [step for step in steps if step.get("name") == _MARKER_STEP]
    r.require(
        job_identity(job, run)
        and complete(job)
        and job.get("id") == check["id"]
        and len(markers) == 1 and complete(markers[0]),
        "missing CodeQL marker step or ambiguous result",
    )


def _marker_uuid(run, sha):
    """One unexpired reserved artifact. Its name is the sarif-id; time is not consulted."""
    rows = r.pages(f"actions/runs/{run['id']}/artifacts", "artifacts")
    r.require(len(rows) == 1, "missing or ambiguous CodeQL ingestion marker")
    art = rows[0]
    name = art.get("name")
    prefix, suffix = _MARKER_PREFIX, _MARKER_SUFFIX
    r.require(
        isinstance(name, str) and name.startswith(prefix) and name.endswith(suffix),
        "malformed CodeQL ingestion marker",
    )
    run_s, dash, rest = name[len(prefix):-len(suffix)].partition("-")
    attempt_s, dash2, uuid = rest.partition("-")
    r.require(
        dash == "-"
        and dash2 == "-"
        and run_s == str(run["id"])
        and attempt_s == "1"
        and run.get("run_attempt") == 1
        and _SARIF_ID.fullmatch(uuid) is not None
        and uuid.lower() != _NIL_SARIF,
        "malformed CodeQL ingestion marker",
    )
    r.require(art.get("expired") is False, "expired CodeQL ingestion marker")
    bound = art.get("workflow_run")
    r.require(isinstance(bound, dict), "malformed CodeQL ingestion marker")
    r.require(
        type(bound.get("id")) is int
        and bound["id"] == run["id"]
        and bound.get("head_branch") == "main"
        and bound.get("head_sha") == sha
        and type(bound.get("repository_id")) is int
        and bound["repository_id"] == r.REPO_ID
        and type(bound.get("head_repository_id")) is int
        and bound["head_repository_id"] == r.REPO_ID,
        "untrusted CodeQL ingestion marker",
    )
    return uuid


def _one_analysis(sha, uuid):
    rows = r.pages(
        "code-scanning/analyses?ref=refs/heads/main&tool_name=CodeQL&sarif_id=" + uuid
    )
    r.require(len(rows) == 1, "missing, ambiguous or unsuccessful CodeQL analysis for main push")
    item = rows[0]
    tool = item.get("tool")
    r.require(
        item.get("commit_sha") == sha
        and item.get("ref") == "refs/heads/main"
        and isinstance(tool, dict)
        and tool.get("name") == "CodeQL"
        and item.get("category") == "/language:rust"
        and item.get("analysis_key") == ".github/workflows/codeql.yml:analyze"
        and item.get("sarif_id") == uuid
        and item.get("error") == ""
        and type(item.get("id")) is int
        and item["id"] > 0
        and type(item.get("rules_count")) is int
        and item["rules_count"] > 0
        and type(item.get("results_count")) is int
        and item["results_count"] >= 0,
        "missing, ambiguous or unsuccessful CodeQL analysis for main push",
    )


def main_analysis(sha, push_jobs, checks):
    """Bind the public main push to one Rust ingestion by analyze@v4 sarif-id, never by time."""
    found = [c for c in checks if c["name"] == "Analyze (rust)" and c["id"] in push_jobs]
    r.require(len(found) == 1, "missing or ambiguous CodeQL push check")
    check = found[0]
    r.require(
        push_jobs[check["id"]] == (check["name"], check["check_suite"]["id"])
        and check["head_sha"] == sha and issuer(check) == ACTIONS and complete(check),
        "invalid CodeQL push binding",
    )
    run = _push_codeql(sha, check)
    _marker_step(run, check)
    _one_analysis(sha, _marker_uuid(run, sha))


def reconcile(s, current, expected_draft):
    sha = s["commit"]
    runs = r.pages("actions/runs?head_sha=" + sha, "workflow_runs")
    # 'latest' collapses attempts and may hide a failure. Reconcile all returned IDs.
    checks = r.pages("commits/" + sha + "/check-runs?filter=all", "check_runs")
    suites = {x["check_suite_id"]: x for x in runs}
    r.require(
        len(suites) == len(runs) and all(x["head_sha"] == sha for x in runs + checks),
        "suite collision or commit drift",
    )
    own = suites.get(current["check_suite_id"])
    r.require(
        own
        and own["id"] == current["id"]
        and own["workflow_id"] == current["workflow_id"]
        and own["status"] == "in_progress",
        "missing active release suite",
    )
    release_run(own, s)
    releases = [x for x in r.pages("releases") if x["tag_name"] == s["ref"].split("/")[-1]]
    if expected_draft is not None:
        r.require(
            len(releases) == 1
            and type(releases[0].get("id")) is int
            and releases[0]["id"] == int(expected_draft)
            and releases[0]["draft"] is True
            and releases[0]["target_commitish"] == sha,
            "competing or changed draft",
        )
    else:
        r.require(not releases, "release already allocated")
    excluded = {own["check_suite_id"]}
    for sid, run in suites.items():
        if sid in excluded:
            continue
        if run["path"] == r.WORKFLOW or run["workflow_id"] == own["workflow_id"]:
            r.require(run["workflow_id"] == own["workflow_id"], "release workflow substitution")
            refused(run, [c for c in checks if c["check_suite"]["id"] == sid], s)
            excluded.add(sid)

    # Public legacy statuses have a separate permission from Checks. Keep the token scoped.
    def status_page(route):
        page = r.anonymous(route)
        r.require(
            page.get("sha") == sha
            and page["repository"]["id"] == r.REPO_ID
            and page["repository"]["full_name"] == r.REPO,
            "public status identity",
        )
        return page

    pending = []
    for status in r.pages("commits/" + sha + "/status", "statuses", read=status_page):
        if status["state"] == "pending":
            pending.append(status["context"])
        else:
            r.require(status["state"] == "success", "failed commit status: " + status["context"])
    relevant = []
    for c in checks:
        if c["check_suite"]["id"] in excluded:
            r.require(issuer(c) == ACTIONS, "unexpected release check issuer")
            continue
        relevant.append(c)
    for row in [x for x in runs if x["check_suite_id"] not in excluded] + relevant:
        if row["status"] in ("queued", "in_progress", "pending", "requested", "waiting"):
            pending.append(row["name"])
        else:
            r.require(complete(row), "unsuccessful check or workflow: " + row["name"])
    if pending:
        return pending
    push = [x for x in runs if x["event"] == "push" and x["head_branch"] == "main"]
    by_id = {x["id"]: x for x in push}
    for run in push:
        definition(run, r.api)
    bound = require_checks(push, sha, lambda i: attempt_jobs(by_id[i]))
    main_analysis(sha, bound, relevant)
    bind_schedules(runs, push, bound)
    # A comparison may coexist with a push but cannot replace the ingestion evidence.
    security = [c for c in relevant if c["name"] == "CodeQL"]
    r.require(
        not security or (len(security) == 1 and issuer(security[0]) == SECURITY
                         and security[0]["check_suite"]["id"] not in suites),
        "ambiguous or untrusted CodeQL comparison",
    )
    match_checks(bound, relevant)
    return []


def match_checks(bound, relevant):
    names = {name for name, _ in bound.values()}
    for c in relevant:
        if c["name"] in names or c["id"] in bound:
            r.require(
                issuer(c) == ACTIONS and bound.pop(c["id"], None) == (c["name"], c["check_suite"]["id"]),
                "misleading or duplicate check: " + c["name"],
            )
    r.require(not bound, "missing attempt check run")


def wait(s, current, expected_draft, timeout=120, *, verify=None):
    deadline = time.monotonic() + timeout
    backoff = 2
    token = r.READ_DEADLINE.set(deadline)
    waiting = "initial evidence"
    try:
        if current is None:
            current = r.current(s)
        while True:
            r.require(time.monotonic() < deadline, "check deadline exceeded: " + waiting)
            pending = reconcile(s, current, expected_draft)
            if pending:
                waiting = ", ".join(sorted(set(pending)))
            left = deadline - time.monotonic()
            r.require(left > 0, "check deadline exceeded: " + waiting)
            if not pending:
                break
            sleep(min(left, backoff))
            backoff = min(20, backoff * 2)
        if verify is not None:
            waiting = "final verification"
            result = verify(current)
            r.require(time.monotonic() < deadline, "check deadline exceeded: " + waiting)
            return result
    except subprocess.TimeoutExpired as exc:
        raise ValueError("check read timed out: " + waiting) from exc
    finally:
        r.READ_DEADLINE.reset(token)
