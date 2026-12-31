"""Read-only, SHA-bound reconciliation of workflow runs, attempt jobs and checks."""

import subprocess
import time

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


def require_checks(runs, commit, jobs):
    """Exactly one main push per required definition. No name-only or older success fallback."""
    bound = {}
    for name, required in r.REQUIRED.items():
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
        actual = jobs(run["id"])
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
    if expected_draft:
        r.require(
            len(releases) == 1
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
    security = [c for c in relevant if c["name"] == "CodeQL"]
    r.require(
        len(security) == 1
        and issuer(security[0]) == SECURITY
        and security[0]["check_suite"]["id"] not in suites,
        "missing or ambiguous independent CodeQL",
    )
    names = {name for name, _ in bound.values()}
    for c in relevant:
        if c["name"] in names or c["id"] in bound:
            r.require(
                issuer(c) == ACTIONS and bound.pop(c["id"], None) == (c["name"], c["check_suite"]["id"]),
                "misleading or duplicate check: " + c["name"],
            )
    r.require(not bound, "missing attempt check run")
    return []


def wait(s, current, expected_draft, timeout=120):
    deadline = time.monotonic() + timeout
    backoff = 2
    token = r.READ_DEADLINE.set(deadline)
    waiting = "initial evidence"
    try:
        while True:
            r.require(time.monotonic() < deadline, "check deadline exceeded: " + waiting)
            pending = reconcile(s, current, expected_draft)
            if pending:
                waiting = ", ".join(sorted(set(pending)))
            left = deadline - time.monotonic()
            r.require(left > 0, "check deadline exceeded: " + waiting)
            if not pending:
                return
            time.sleep(min(left, backoff))
            backoff = min(20, backoff * 2)
    except subprocess.TimeoutExpired as exc:
        raise ValueError("check read timed out: " + waiting) from exc
    finally:
        r.READ_DEADLINE.reset(token)
