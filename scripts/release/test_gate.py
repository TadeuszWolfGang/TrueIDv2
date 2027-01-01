"""Direct release decisions with synthetic, attempt-specific GitHub responses only."""

import copy
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

from scripts.release import rehearse, release as r
from scripts.release.test_release import fixture

REAL_CLI = r.cli
REAL_GIT = r.git


def evidence(s, attempt=1):
    """Provide one workflow, suite and independently identified check per job."""
    runs, jobs, checks, definitions = [], {}, [], {}
    repo = dict(full_name=r.REPO, id=1152658244)
    for i, (name, required) in enumerate(r.REQUIRED.items(), 1):
        path = ".github/workflows/" + name.lower() + ".yml"
        definitions["actions/workflows/" + str(i)] = dict(id=i, path=path, state="active", name=name)
        run = dict(
            id=i,
            run_attempt=attempt,
            workflow_id=i,
            head_sha=s["commit"],
            head_branch="main",
            event="push",
            status="completed",
            conclusion="success",
            name=name,
            path=path,
            repository=repo,
            head_repository=repo,
            check_suite_id=i + 100,
        )
        runs.append(run)
        jobs[i] = []
        for n in required:
            num = 1000 + len(checks)
            jobs[i].append(
                dict(
                    name=n,
                    id=num,
                    run_id=i,
                    run_attempt=attempt,
                    head_sha=s["commit"],
                    status="completed",
                    conclusion="success",
                    check_run_url=f"https://api.github.com/repos/{r.REPO}/check-runs/{num}",
                )
            )
            checks.append(
                dict(
                    id=num,
                    name=n,
                    head_sha=s["commit"],
                    status="completed",
                    conclusion="success",
                    app=dict(id=15368, slug="github-actions"),
                    check_suite=dict(id=i + 100),
                )
            )
    checks.append(
        dict(
            id=8000,
            name="CodeQL",
            status="completed",
            head_sha=s["commit"],
            conclusion="success",
            app=dict(id=57789, slug="github-advanced-security"),
            check_suite=dict(id=9000),
        )
    )
    return runs, jobs, checks, definitions


def producer(s):
    repo = dict(id=1152658244, full_name=r.REPO)
    return dict(
        id=int(s["run"]),
        repository=repo,
        head_repository=repo,
        head_sha=s["commit"],
        head_branch=s["ref"].split("/")[-1],
        path=r.WORKFLOW,
        name="coordinated-release",
        workflow_id=88,
        event="workflow_dispatch",
        check_suite_id=888,
        status="completed",
        run_attempt=1,
        conclusion="success",
        actor=dict(id=1, type="User"),
    )


def producer_jobs(s):
    names = (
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
    )
    return [
        dict(
            id=2000 + i,
            run_id=int(s["run"]),
            head_sha=s["commit"],
            run_attempt=1,
            name=name,
            conclusion="success",
            status="completed",
            steps=[
                dict(name=label, status="completed", conclusion="success")
                for label in (
                    ["Attest exe", "Attest zip"] if name.startswith("proof-") else ["Validate and " + name]
                )
            ],
        )
        for i, name in enumerate(names)
    ]


class Decisions(unittest.TestCase):
    def test_release_changelog(self):
        old = Path.read_text
        target = r.version()
        title = f"## [{target}] — "

        def verify(body, production):
            def read(path, *args, **kwargs):
                if path.name == "CHANGELOG.md":
                    return body
                return old(path, *args, **kwargs)

            with patch.object(Path, "read_text", read):
                if production:
                    return r.versions(release=True)
                return r.versions()

        self.assertEqual(verify(title + "Unreleased", False), target)
        valid = title + "2026-12-29"
        for text in (
            "",
            title + "Unreleased",
            valid + "\n" + valid,
            title + "2026-02-30",
            title + "2026-11-31",
            valid + " rc1",
            "## [1.0.0] — 2026-12-29\n" + valid,
            "## [1.0.0] — 2026-12-29",
            valid + "\n" + title + "Unreleased",
            title + "2999-01-01",
            valid + "\n## [" + target + "]",
        ):
            with self.subTest(body=text), self.assertRaises(ValueError):
                verify(text, True)
        self.assertEqual(verify(valid + "\n## [0.8.1] — 2026-12-28", True), target)

    def test_release_ready_requires_a_date_not_just_a_green_candidate(self):
        import sys

        original = Path.read_text

        def pending(path, *args, **kwargs):
            if path.name == "CHANGELOG.md":
                return f"## [{r.version()}] — Unreleased\n"
            return original(path, *args, **kwargs)

        with (
            patch.object(Path, "read_text", pending),
            patch.object(sys, "argv", ["rehearse", "--release-ready"]),
            patch.object(unittest.defaultTestLoader, "loadTestsFromNames", side_effect=AssertionError),
        ):
            with self.assertRaisesRegex(ValueError, "finalize the release date"):
                rehearse.main()
        self.assertIn("scripts/release/rehearse.py --release-ready", (r.ROOT / r.WORKFLOW).read_text())
        for path in ("scripts/release/policy.py", "scripts/release/test_policy.py"):
            self.assertTrue(any(path.startswith(p + "/") for p in rehearse.UNTRACKED))

    def test_snapshot_transition(self):
        self.assertEqual(rehearse.snapshot_base("0.8.2"), "v0.8.1")
        self.assertIsNone(rehearse.snapshot_base("0.8.3"))
        with patch.object(r, "version", return_value="0.8.2"), patch.object(r, "git", return_value="a" * 40):
            with self.assertRaisesRegex(ValueError, "moved release baseline"):
                rehearse.manifest("v0.8.1")
        for name in (
            ".github/workflows/release-validation.yml",
            "apps/engine/src/dns_privacy.rs",
            "scripts/release/test_gate.py",
        ):
            self.assertTrue(any(name == p or name.startswith(p + "/") for p in rehearse.UNTRACKED))
        self.assertNotIn("plans", rehearse.UNTRACKED)

    def test_duplicate_job_and_foreign_workflow(self):
        runs, jobs, _, _ = evidence(fixture())
        r.require_checks(runs, fixture()["commit"], jobs.get)
        for change in (
            dict(repository=dict(id=123, full_name=r.REPO)),
            dict(run_attempt=2),
            dict(event="pull_request"),
            dict(status="in_progress"),
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                r.require_checks([{**runs[0], **change}, *runs[1:]], fixture()["commit"], jobs.get)
        jobs[1].append(jobs[1][0].copy())
        with self.assertRaises(ValueError):
            r.require_checks(runs, fixture()["commit"], jobs.get)

    def test_paginated_evidence(self):
        rows = [dict(id=i, conclusion="success") for i in range(1, 202)]
        rows[-1]["conclusion"] = "failure"

        def page(i, n=201):
            return dict(total_count=n, jobs=rows[100 * i : 100 * i + 100])

        good = [page(i) for i in range(3)]
        with patch.object(r, "api", side_effect=good * 2):
            self.assertEqual(r.pages("test?filter=all", "jobs"), rows)
        for bad in (
            [page(0), page(0)],
            [page(0), page(1, 199)],
            [page(0), page(2)],
            [page(0), {}],
            [dict(total_count=1, jobs=[])],
            good + [page(0), page(1), dict(total_count=201, jobs=[dict(id=222)])],
        ):
            with (
                self.subTest(n=len(bad)),
                patch.object(r, "api", side_effect=bad),
                self.assertRaises(ValueError),
            ):
                r.pages("test", "jobs")
        with patch.object(r, "api", side_effect=subprocess.CalledProcessError(1, "read")):
            with self.assertRaises(subprocess.CalledProcessError):
                r.pages("test", "jobs")

    def test_paginated_review_links_and_saturation(self):
        full = [{"id": i} for i in range(1, 101)]
        more = [{"id": 101}]
        with patch.object(r, "list_page", side_effect=[(full, True), (more, False)] * 2):
            self.assertEqual(len(r.pages("reviews")), 101)
        with patch.object(r, "list_page", side_effect=[(full, False), ([], False)] * 2):
            self.assertEqual(len(r.pages("reviews")), 100)
        for replies in (
            [(full, False), (more, False)],
            [(more, True)],
            [(full, True), ([], False)],
            [(full, True), (full, True)],
        ):
            with patch.object(r, "list_page", side_effect=replies), self.assertRaises(ValueError):
                r.pages("reviews")

    def test_exact_promotion_permissions(self):
        import re

        workflow = (r.ROOT / r.WORKFLOW).read_text()
        trigger, jobs = workflow.split("\njobs:\n")
        self.assertIn("default: refuse", trigger)
        self.assertIn("      policy:\n        type: string", trigger)
        self.assertEqual(workflow.count("TRUEID_POLICY: ${{ inputs.policy }}"), 6)
        self.assertEqual(workflow.count("inputs.policy"), 6)
        self.assertEqual(re.findall(r"^  ([a-z_]+):$", trigger, re.M), ["workflow_dispatch"])
        parts = re.split(r"^  ([a-z0-9-]+):\n", jobs, flags=re.M)
        names = set()
        for name, body in zip(parts[1::2], parts[2::2], strict=True):
            names.add(name)
            grants = sorted(re.findall(r"^      ([\w-]+): write$", body, re.M))
            expected = []
            if name in ("proof-msvc", "proof-mingw"):
                expected = ["attestations", "id-token"]
                variant = name.removeprefix("proof-")
                validate = body.index("release.py attest --variant " + variant)
                attestations = [m.start() for m in re.finditer(r"uses: actions/attest@", body)]
                self.assertEqual(attestations, sorted(attestations))
                self.assertEqual(len(attestations), 2)
                self.assertLess(validate, attestations[0])
                self.assertEqual(re.findall(r"^    timeout-minutes: ([1-9][0-9]*)$", body, re.M), ["20"])
                self.assertNotIn("continue-on-error", body)
                self.assertIsNone(re.search(r"(?m)^[ \t]+if:", body))
            if name in ("stage", "publish"):
                expected = ["contents"]
                self.assertIn("environment: trueid-" + name, body)
            self.assertEqual(grants, expected)
        from scripts.release.checks import PRODUCER

        self.assertEqual(names, PRODUCER)
        self.assertEqual(r.ATTEST_SAFETY_SECONDS, 60)
        self.assertEqual(r.attest_lease_limit(), 20 * 60 + 60)
        smoke = (r.ROOT / ".github/workflows/windows-agent-smoke.yml").read_text()
        self.assertIn("python-version: '3.14.11'", smoke)
        for name in ("windows-agent-smoke", "windows-agent-mingw"):
            self.assertEqual(smoke.count("check: " + name), 1)
        self.assertEqual(workflow.count("python-version: '3.14.11'"), 2)
        self.assertEqual(workflow.count("python-version: '3.11.14'"), 1)

    def test_verified_steps(self):
        s = fixture()
        jobs = producer_jobs(s)
        r.producer_success(producer(s), jobs, s)
        for k, v in (
            ("id", 100),
            ("event", "pull_request"),
            ("run_attempt", 2),
            ("head_sha", "a" * 40),
            ("conclusion", "failure"),
            ("path", "other.yml"),
        ):
            with self.subTest(key=k), self.assertRaises(ValueError):
                r.producer_success({**producer(s), k: v}, jobs, s)
        for i in range(len(jobs)):
            bad = copy.deepcopy(jobs)
            bad[i]["steps"][0]["conclusion"] = "failure"
            with self.assertRaises(ValueError):
                r.producer_success(producer(s), bad, s)
            for change in (
                dict(run_attempt=2),
                dict(steps=[]),
                dict(conclusion="failure"),
                dict(steps=[dict(name="publish", status="completed", conclusion="success")]),
            ):
                if "steps" in change and change["steps"] and jobs[i]["name"] not in ("publish", "stage"):
                    continue
                with self.subTest(i=i, change=change), self.assertRaises(ValueError):
                    r.producer_success(producer(s), jobs[:i] + [{**jobs[i], **change}] + jobs[i + 1 :], s)
        with self.assertRaises(ValueError):
            r.producer_success(producer(s), jobs[:-1], s)

    def test_ci_validation_only(self):
        src = (r.ROOT / ".github/workflows/release-validation.yml").read_text()
        self.assertEqual(src.count("branches: [main]"), 2)
        for term in (
            "pull_request:",
            "push:",
            "contents: read",
            "fetch-depth: 0",
            "rehearse.py --candidate",
            "platforms.py",
            "amd64",
            "arm64",
            "sycope",
        ):
            self.assertIn(term, src)
        for term in (
            ": write",
            "secrets.",
            "github.token",
            "release.py ",
            "pull_request_target",
            "upload-artifact",
            "environment:",
            "attest@",
            "paths:",
            "cache@",
            "workflow_dispatch",
        ):
            self.assertNotIn(term, src)
        for name in r.REQUIRED["release-validation"]:
            self.assertIn(name, src)
        workflow = (r.ROOT / r.WORKFLOW).read_text()
        self.assertNotIn("  observe:", workflow)
        self.assertEqual(workflow.count("fetch-depth: 0"), 6)
        for job in ("stage", "publish"):
            self.assertIn("name: Validate and " + job, workflow)


class Gate(unittest.TestCase):
    """Call the production gate with only the clock, filesystem and remote reads isolated."""

    def setUp(self):
        from scripts.release.test_reviews import Fixture
        from scripts.release import checks, reviews

        # A synthetic cycle for these two integrations. Production coverage pins its own cycle.
        self.enterContext(patch.object(reviews, "CYCLE", r.version()))
        self.f = f = Fixture(2)
        s = self.s = dict(fixture(), commit=f.tip, tree=f.tree, sha=f.tip)
        self.runs, self.jobs, self.checks, defs = evidence(s)
        self.pr_checks = {
            f"commits/{head}/check-runs?filter=all": [dict(self.checks[-1], head_sha=head)]
            for head in (f.api["pulls/1"]["head"]["sha"], f.api["pulls/2"]["head"]["sha"])
        }
        for number in (1, 2):
            pr = f.api[f"pulls/{number}"]
            head = pr["head"]["sha"]
            link = dict(id=pr["id"], number=number)
            for side in ("head", "base"):
                link[side] = dict(ref=pr[side]["ref"], sha=pr[side]["sha"], repo=dict(id=r.REPO_ID))
            check = self.pr_checks[f"commits/{head}/check-runs?filter=all"][0]
            check.update(
                id=8000 + number, pull_requests=[link] if number == 1 else [],
                output=dict(summary=f"[View all branch alerts](/{r.REPO}/security/code-scanning?"
                                    f"query=pr%3A{number}+tool%3ACodeQL+is%3Aopen)."),
            )
            ref = f"refs/pull/{number}/merge"
            sha = f"{number:040x}"
            f.pages[f"code-scanning/analyses?ref={ref}&tool_name=CodeQL"] = [
                dict(id=700 + number, ref=ref, commit_sha=sha, tool=dict(name="CodeQL"),
                     analysis_key=".github/workflows/codeql.yml:analyze", category="/language:rust",
                     error="", rules_count=20, results_count=0)
            ]
            f.api["git/commits/" + sha] = dict(
                sha=sha, parents=[dict(sha=pr["base"]["sha"]), dict(sha=head)],
                tree=dict(sha=f.git["rev-parse", head + "^{tree}"]),
            )
        self.sarif = "6f1e5c3a-9b7d-4e2a-8c1f-0a2b3c4d5e6f"
        self.codeql_run = next(
            run for run in self.runs if run["name"] == "CodeQL" and run["event"] == "push"
        )
        self.analyses = [
            dict(id=600, ref="refs/heads/main", commit_sha=f.tip, tool=dict(name="CodeQL"),
                 analysis_key=".github/workflows/codeql.yml:analyze", category="/language:rust",
                 sarif_id=self.sarif, created_at="2026-03-01T13:02:00Z", error="",
                 rules_count=20, results_count=0)
        ]
        f.pages["code-scanning/analyses?ref=refs/heads/main&tool_name=CodeQL&sarif_id=" + self.sarif] = (
            self.analyses
        )
        # Same SHA and interval, different uploads. Time must not choose either of these.
        f.pages["code-scanning/analyses?ref=refs/heads/main&tool_name=CodeQL"] = [
            dict(self.analyses[0], id=698, sarif_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),
            dict(self.analyses[0], id=699, sarif_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),
        ]
        for job in self.checks:
            if job["name"] == "Analyze (rust)":
                job.update(started_at="2026-03-01T13:01:00Z", completed_at="2026-03-01T13:03:00Z")
        for bucket in self.jobs.values():
            for job in bucket:
                if job["name"] == "Analyze (rust)":
                    job["steps"] = [
                        dict(name="Publish the public CodeQL ingestion marker",
                             status="completed", conclusion="success")
                    ]
        self.markers = [
            dict(
                id=6100,
                name=(
                    f"codeql-ingestion-{self.codeql_run['id']}-{self.codeql_run['run_attempt']}-"
                    f"{self.sarif}-marker"
                ),
                expired=False,
                workflow_run=dict(
                    id=self.codeql_run["id"], head_branch="main", head_sha=s["commit"],
                    repository_id=r.REPO_ID, head_repository_id=r.REPO_ID,
                ),
            )
        ]
        self.artifacts = {f"actions/runs/{self.codeql_run['id']}/artifacts": self.markers}
        self.run = dict(producer(s), status="in_progress", conclusion=None)
        self.runs.append(self.run)
        self.statuses = []
        f.api.update(defs)
        oid = "a" * 40
        f.api.update(
            {
                "branches/main": {"protected": True},
                "git/ref/" + s["ref"][5:]: dict(ref=s["ref"], object=dict(sha=oid, type="tag")),
                "git/tags/" + oid: dict(tag=s["ref"][10:], sha=oid, object=dict(type="commit", sha=f.tip)),
                "git/commits/" + f.tip: dict(tree=dict(sha=f.tree)),
                "actions/runs/123": self.run,
                "actions/workflows/88": dict(id=88, path=r.WORKFLOW, name=self.run["name"], state="active"),
            }
        )
        f.git.update(
            {
                ("status", "--porcelain", "--untracked-files=all"): "",
                ("ls-files", "--others", "-i", "--exclude-standard"): "",
                ("rev-parse", "HEAD"): f.tip,
                ("rev-parse", "HEAD^{tree}"): f.tree,
                ("rev-parse", "--verify", s["ref"]): oid,
            }
        )
        f.env.update(
            GITHUB_REPOSITORY=r.REPO,
            GITHUB_REPOSITORY_ID=str(r.REPO_ID),
            GITHUB_EVENT_NAME="workflow_dispatch",
            GITHUB_REF=s["ref"],
            GITHUB_REF_PROTECTED="true",
            GITHUB_WORKFLOW_REF=s["workflow"],
            GITHUB_SHA=f.tip,
            GITHUB_WORKFLOW_SHA=f.tip,
            GITHUB_RUN_ATTEMPT="1",
            GITHUB_RUN_ID="123",
            RUNNER_ENVIRONMENT="github-hosted",
            GITHUB_JOB="gate",
            RELEASE_MODE="unsigned",
        )
        self.alerts = "code-scanning/alerts?ref=refs/heads/main&state=open"
        f.pages[self.alerts] = []
        f.pages["releases"] = []
        self.history = f.pages["actions/runs/123/approvals"] = []
        for i, name in enumerate(("trueid-stage", "trueid-publish"), 1):
            env = dict(name=name, id=i)
            f.api["environments/" + name] = dict(
                env,
                can_admins_bypass=False,
                protection_rules=[
                    dict(
                        type="required_reviewers",
                        prevent_self_review=True,
                        reviewers=[dict(type="User", reviewer=dict(id=i + 19))],
                    )
                ],
            )
            self.history.append(dict(environments=[env], state="approved", user=dict(id=i + 19, type="User")))

        def reply(route):
            path, _, page = route.rpartition("per_page=100&page=")
            if not path:
                return f.api[route]
            path = path[:-1]
            if path == "actions/runs?head_sha=" + f.tip:
                rows, key = self.runs, "workflow_runs"
            elif path == "commits/" + f.tip + "/check-runs?filter=all":
                rows, key = self.checks, "check_runs"
            elif path.endswith("/deployment-branch-policies"):
                rows, key = f.pages[path], "branch_policies"
            elif path in self.pr_checks:
                rows, key = self.pr_checks[path], "check_runs"
            elif path.endswith("/artifacts"):
                rows, key = self.artifacts.get(path, []), "artifacts"
            else:
                ident = int(path.split("/")[2])
                self.assertEqual(path, f"actions/runs/{ident}/attempts/1/jobs")
                rows, key = self.jobs[ident], "jobs"
            start = (int(page) - 1) * 100
            return {"total_count": len(rows), key: rows[start : start + 100]}

        def read(route):
            self.assertTrue(route.endswith("per_page=100&page=1"))
            return f.pages[route.rsplit("per_page=", 1)[0][:-1]], False

        self.enterContext(patch.object(r, "list_page", side_effect=read))

        def statuses(route):
            self.assertEqual(route, "commits/" + f.tip + "/status?per_page=100&page=1")
            return dict(
                sha=f.tip,
                repository=dict(id=r.REPO_ID, full_name=r.REPO),
                total_count=len(self.statuses),
                statuses=self.statuses,
            )

        self.enterContext(patch.object(r, "anonymous", side_effect=statuses))
        self.api = self.enterContext(patch.object(r, "api", side_effect=reply))
        self.enterContext(patch.object(r, "git", side_effect=lambda *keys: f.git[keys]))
        self.enterContext(patch.object(r, "cli", return_value=("gh version " + r.GH).encode()))
        self.clock = self.enterContext(patch.object(checks, "sleep", side_effect=AssertionError))
        self.enterContext(patch.dict(r.os.environ, f.env, clear=True))
        text = Path.read_text

        def dated(path, *args, **kwargs):
            if path.name == "CHANGELOG.md":
                return f"## [{r.version()}] — 2026-01-03"
            return text(path, *args, **kwargs)

        self.enterContext(patch.object(Path, "read_text", dated))
        from scripts.release import test_policy

        test_policy.operator(self)

    def test_main_analysis_without_pr_only_comparison(self):
        self.checks.pop()  # A main push normally has no GHAS PR comparison.
        try:
            got = r.context()
        except ValueError as exc:
            self.fail("public push sarif-id was not accepted: " + str(exc))
        self.assertEqual(got, self.s)
        row = self.analyses[0]
        for k, v in (("commit_sha", "e" * 40), ("ref", "refs/heads/other"), ("error", "incomplete"),
                     ("category", "/language:go"), ("tool", {"name": "other"}), ("rules_count", 0),
                     ("analysis_key", "another:analyze"),
                     ("sarif_id", "cccccccc-cccc-4ccc-8ccc-cccccccccccc")):
            with self.subTest(field=k), patch.dict(row, {k: v}), self.assertRaisesRegex(ValueError, "CodeQL"):
                r.context()
        # A later clock on a second row is still a second ingestion, not a schedule escape.
        self.analyses.append(dict(row, id=601, created_at="2099-01-01T00:00:00Z"))
        with self.assertRaisesRegex(ValueError, "CodeQL"):
            r.context()
        self.analyses.pop()
        with patch.dict(row, {"created_at": "not-a-time"}):
            self.assertEqual(r.context(), self.s)
        job = next(j for j in self.jobs[self.codeql_run["id"]] if j["name"] == "Analyze (rust)")
        skipped = dict(name="Retain the private Rust report", status="completed", conclusion="skipped")
        with patch.dict(job, {"steps": job["steps"] + [skipped]}):
            self.assertEqual(r.context(), self.s)
        src = (r.ROOT / ".github/workflows/codeql.yml").read_text()
        self.assertIn("id: analyze\n", src)
        self.assertIn("SARIF_ID: ${{ steps.analyze.outputs.sarif-id }}", src)
        self.assertIn(
            "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2", src
        )
        self.assertIn("name: Publish the public CodeQL ingestion marker", src)
        self.assertIn(
            "name: codeql-ingestion-${{ github.run_id }}-${{ github.run_attempt }}-"
            "${{ steps.ingestion.outputs.sarif_id }}-marker",
            src,
        )
        self.assertIn("retention-days: 90", src)
        self.assertIn("retention-days: 7", src)
        self.assertIn("name: codeql-rust", src)
        self.assertEqual(src.count("uses: actions/upload-artifact@v7\n"), 1)
        self.assertNotIn("actions: write", src)
        self.assertIn('cron: "0 6 * * 1"', src)
        for items in self.pr_checks.values():
            for change in (dict(head_sha=self.f.tip), dict(app={"id": 12, "slug": "other"}),
                           dict(conclusion="failure")):
                with patch.dict(items[0], change), self.assertRaisesRegex(ValueError, "CodeQL"):
                    r.context()
            missing = items.pop()
            with self.assertRaisesRegex(ValueError, "CodeQL"):
                r.context()
            items.append(missing)

    def test_codeql_other_pr_same_head(self):
        self.assertEqual(r.context(), self.s)
        check = next(iter(self.pr_checks.values()))[0]
        link = check["pull_requests"][0]
        for change in (dict(id=902), dict(number=2), dict(number=True)):
            with self.subTest(change=change), patch.dict(link, change), \
                    self.assertRaisesRegex(ValueError, "CodeQL"):
                r.context()

    def test_codeql_pr_unique_trusted_check(self):
        checks = next(iter(self.pr_checks.values()))
        check = checks[0]
        for change in (dict(id=True), dict(status="queued"), dict(conclusion="failure"),
                       dict(head_sha=self.f.tip), dict(app=dict(check["app"], id=42))):
            with self.subTest(change=change), patch.dict(check, change), \
                    self.assertRaisesRegex(ValueError, "CodeQL"):
                r.context()
        checks.append(dict(check, id=8100))
        with self.assertRaisesRegex(ValueError, "CodeQL"):
            r.context()
        del checks[1]["name"]
        with self.assertRaisesRegex(ValueError, "CodeQL"):
            r.context()

    def test_codeql_pr_link_and_summary(self):
        linked, merged = (items[0] for items in self.pr_checks.values())
        link = linked["pull_requests"][0]
        for side in ("head", "base"):
            for change in (dict(ref="other"), dict(sha="f" * 40), dict(repo={}), dict(repo=dict(id=42))):
                with self.subTest(side=side, change=change), patch.dict(link[side], change), \
                        self.assertRaisesRegex(ValueError, "CodeQL"):
                    r.context()
        for value in (None, {}, [link, link], [{}]):
            with patch.dict(linked, pull_requests=value), self.assertRaisesRegex(ValueError, "CodeQL"):
                r.context()
        for check in (linked, merged):
            summary = check["output"]["summary"]
            for output in ({}, dict(summary=summary[:-1]), dict(summary=summary + " extra"),
                           dict(summary=summary.replace("pr%3A", "pr%3A9"))):
                with patch.dict(check, output=output), self.assertRaisesRegex(ValueError, "CodeQL"):
                    r.context()
            for key in ("output", "pull_requests"):
                with patch.dict(check), self.assertRaisesRegex(ValueError, "CodeQL"):
                    del check[key]
                    r.context()

    def test_codeql_reviewed_branch_identity(self):
        pr = self.f.api["pulls/2"]
        associated = self.f.pages[f"commits/{pr['merge_commit_sha']}/pulls"][0]
        for ref in ("other", ""):
            with patch.dict(associated["head"], ref=ref), self.assertRaisesRegex(ValueError, "PR identity"):
                r.context()
        with patch.dict(associated["head"], ref=""), patch.dict(pr["head"], ref=""), \
                self.assertRaisesRegex(ValueError, "PR identity"):
            r.context()

    def test_codeql_pr_analysis_evidence(self):
        for number in (1, 2):
            route = f"code-scanning/analyses?ref=refs/pull/{number}/merge&tool_name=CodeQL"
            with patch.dict(self.f.pages, {route: []}), self.assertRaisesRegex(ValueError, "CodeQL"):
                r.context()
        row = self.f.pages["code-scanning/analyses?ref=refs/pull/2/merge&tool_name=CodeQL"][0]
        for key, value in (
            ("ref", "refs/pull/1/merge"), ("analysis_key", "another:analyze"),
            ("category", "/language:go"), ("tool", {}), ("id", True), ("error", "incomplete"),
            ("rules_count", 0), ("rules_count", True), ("results_count", -1), ("results_count", False),
            ("commit_sha", "A" * 40), ("commit_sha", "../other"),
        ):
            with self.subTest(field=key, value=value), patch.dict(row, {key: value}), \
                    self.assertRaisesRegex(ValueError, "CodeQL"):
                r.context()

    def test_codeql_pr_merge_parents_and_tree(self):
        row = self.f.pages["code-scanning/analyses?ref=refs/pull/2/merge&tool_name=CodeQL"][0]
        merge = self.f.api["git/commits/" + row["commit_sha"]]
        base, head = merge["parents"]
        other = dict(sha="f" * 40)
        for change in (
            dict(sha=other["sha"]), dict(tree=other), dict(parents=[head, base]),
            dict(parents=[base]), dict(parents=[base, head, other]),
            dict(parents=[other, head]), dict(parents=[base, other]),
        ):
            with self.subTest(change=change), patch.dict(merge, change), \
                    self.assertRaisesRegex(ValueError, "CodeQL"):
                r.context()

    def test_codeql_pr_older_head_not_duplicate(self):
        rows = self.f.pages["code-scanning/analyses?ref=refs/pull/1/merge&tool_name=CodeQL"]
        current = self.f.api["git/commits/" + rows[0]["commit_sha"]]
        sha = "e" * 40
        older = self.f.api["git/commits/" + sha] = dict(
            sha=sha, parents=[current["parents"][0], dict(sha="d" * 40)], tree=dict(sha="c" * 40),
        )
        rows.insert(0, dict(rows[0], id=799, commit_sha=sha))
        self.assertEqual(r.context(), self.s)
        rows.reverse()
        self.assertEqual(r.context(), self.s)
        with patch.dict(older["parents"][1], sha="bad"), self.assertRaisesRegex(ValueError, "CodeQL"):
            r.context()
        with patch.dict(older, tree=current["tree"], parents=current["parents"]), \
                self.assertRaisesRegex(ValueError, "CodeQL"):
            r.context()
        with patch.dict(older, parents=[dict(sha="b" * 40), current["parents"][1]]), \
                self.assertRaisesRegex(ValueError, "CodeQL"):
            r.context()
        rows[1] = dict(rows[0], id=798)
        with self.assertRaisesRegex(ValueError, "CodeQL"):
            r.context()

    def test_codeql_pr_repeated_scans_of_older_merge(self):
        from scripts.release import checks

        rows = self.f.pages["code-scanning/analyses?ref=refs/pull/1/merge&tool_name=CodeQL"]
        target = rows[0]
        base, head = self.f.api["git/commits/" + target["commit_sha"]]["parents"]
        sha = "e" * 40
        self.f.api["git/commits/" + sha] = dict(
            sha=sha, parents=[base, dict(sha="d" * 40)], tree=dict(sha="c" * 40),
        )
        old = dict(target, id=799, commit_sha=sha)
        repeat = dict(old, id=798)
        for scans in ([old, repeat, target], [target, repeat, old]):
            with self.subTest(first=scans[0]["id"]):
                rows[:] = scans
                self.assertEqual(r.context(), self.s)

        # Bypass pagination's own ID check to exercise the comparison directly.
        for scans in ([target, dict(target, id=798)], [target, old, dict(old)],
                      [target, dict(old, id=target["id"])]):
            with self.subTest(ids=[row["id"] for row in scans]), patch.object(r, "pages", return_value=scans), \
                    self.assertRaisesRegex(ValueError, "CodeQL"):
                checks._pr_analysis(1, base["sha"], head["sha"])

    def schedule(self, name, ident):
        run = next(v for v in self.runs if v["name"] == name and v["event"] == "push")
        scheduled = dict(run, id=ident, check_suite_id=ident + 100, event="schedule")
        self.runs.append(scheduled)
        jobs = self.jobs[ident] = []
        for src in self.jobs[run["id"]]:
            jid = 10000 + len(self.checks)
            jobs.append(dict(src, id=jid, run_id=ident,
                             check_run_url=f"https://api.github.com/repos/{r.REPO}/check-runs/{jid}"))
            check = next(c for c in self.checks if c["id"] == src["id"])
            self.checks.append(dict(check, id=jid, check_suite={"id": scheduled["check_suite_id"]}))
        return scheduled, jobs, self.checks[-1]

    def test_schedule_is_distinct_and_fully_bound(self):
        for n, name in enumerate(("security-scan", "sdk-image-scan", "python-dependency-audit") * 2, 300):
            run, jobs, check = self.schedule(name, n)
        self.assertEqual(r.context(), self.s)
        for target, key, wrong in (
            (run, "run_attempt", 2), (run, "workflow_id", 2), (run, "event", "workflow_dispatch"),
            (run, "head_branch", "release"), (run, "conclusion", "failure"),
            (check, "conclusion", "failure"), (check, "id", 67890), (check["app"], "id", 57789),
            (jobs[0], "run_id", 4), (jobs[0], "run_attempt", 2), (jobs[0], "conclusion", "cancelled"),
            (jobs[0], "check_run_url", "https://example.invalid/"),
        ):
            with self.subTest(key=key), patch.dict(target, {key: wrong}), self.assertRaises(ValueError):
                r.context()
        lost = self.checks.pop()
        with self.assertRaises(ValueError):
            r.context()
        self.checks.append(lost)
        jobs.append(jobs[0].copy())
        with self.assertRaises(ValueError):
            r.context()
        jobs.pop()
        self.runs.remove(next(v for v in self.runs if v["name"] == run["name"] and v["event"] == "push"))
        with self.assertRaisesRegex(ValueError, "missing or ambiguous main push"):
            r.context()

    def test_overlapping_rust_scans_need_unambiguous_ingestion(self):
        scheduled, _, other = self.schedule("CodeQL", 401)
        other.update(started_at="2026-03-01T13:00:00Z", completed_at="2026-03-01T13:04:00Z")
        with patch.dict(self.analyses[0], {"created_at": "not-a-time"}):
            try:
                got = r.context()
            except ValueError as exc:
                self.fail("overlapping scans must keep the push sarif-id: " + str(exc))
        self.assertEqual(got, self.s)
        push_key = f"actions/runs/{self.codeql_run['id']}/artifacts"
        moved = self.artifacts.pop(push_key)
        self.artifacts[f"actions/runs/{scheduled['id']}/artifacts"] = moved
        with self.assertRaisesRegex(ValueError, "CodeQL"):
            r.context()
        self.artifacts[push_key] = moved
        del self.artifacts[f"actions/runs/{scheduled['id']}/artifacts"]
        marker = self.markers[0]
        run_id = self.codeql_run["id"]
        for name in (
            f"codeql-ingestion-{run_id}-2-{self.sarif}-marker",
            f"codeql-ingestion-{run_id + 3}-1-{self.sarif}-marker",
            f"codeql-ingestion-{run_id}-1-00000000-0000-0000-0000-000000000000-marker",
            f"codeql-ingestion-{run_id}-1-not-a-uuid-marker",
            f"codeql-ingestion-{run_id}-1-{self.sarif}",
            f"ingestion-{run_id}-1-{self.sarif}-marker",
        ):
            with self.subTest(name=name), patch.dict(marker, {"name": name}), self.assertRaisesRegex(
                ValueError, "CodeQL"
            ):
                r.context()
        bound = marker["workflow_run"]
        for key, value in (
            ("head_sha", "b" * 40),
            ("head_branch", "release"),
            ("id", bound["id"] + 1),
            ("repository_id", 1),
            ("head_repository_id", 1),
        ):
            with self.subTest(key=key), patch.dict(bound, {key: value}), self.assertRaisesRegex(
                ValueError, "CodeQL"
            ):
                r.context()
        with patch.dict(marker, {"expired": True}), self.assertRaisesRegex(ValueError, "CodeQL"):
            r.context()
        self.markers.append(dict(marker, id=6101))
        with self.assertRaisesRegex(ValueError, "CodeQL"):
            r.context()
        self.markers.pop()
        job = next(j for j in self.jobs[run_id] if j["name"] == "Analyze (rust)")
        for steps in (
            [dict(job["steps"][0], conclusion="failure")],
            [job["steps"][0], dict(job["steps"][0], conclusion="skipped")],
            [],
            [dict(job["steps"][0], name="Publish the scheduled CodeQL ingestion marker")],
        ):
            with self.subTest(steps=steps), patch.dict(job, {"steps": steps}), self.assertRaisesRegex(
                ValueError, "CodeQL"
            ):
                r.context()

    def test_unexpected_schedule_denied(self):
        self.schedule("release-validation", 510)
        with self.assertRaises(ValueError):
            r.context()

    def test_signed_view_with_redacted_bypass_fields(self):
        self.f.api["rulesets/44"].pop("bypass_actors")
        self.f.api["rulesets/52"].pop("bypass_actors")
        self.f.api["environments/trueid-stage"].pop("can_admins_bypass")
        self.assertEqual(r.context(), self.s)
        for obj, change in (
            (self.f.api["rulesets/44"], dict(bypass_actors=[{"actor_id": 4}])),
            (self.f.api["rulesets/52"], dict(bypass_actors=None)),
            (self.f.api["environments/trueid-stage"], dict(can_admins_bypass=True)),
            (self.f.api["rulesets/44"], dict(updated_at="2026-03-01T13:59:59Z")),
            (self.f.api["environments/trueid-stage"], dict(id=14)),
            (r.os.environ, dict(TRUEID_V082_REVIEWER_IDS="20,21,22")),
            (self.run["actor"], dict(id=8)),
        ):
            with self.subTest(change=change), patch.dict(obj, change), self.assertRaises(ValueError):
                r.context()

    def test_expired_or_forged_evidence(self):
        from scripts.release import policy, test_policy

        for value in ("", "bogus", r.os.environ["TRUEID_POLICY"] + "AA", "0.0.%%%%"):
            with patch.dict(r.os.environ, TRUEID_POLICY=value), self.assertRaises(ValueError):
                r.context()
        for when in (self.issued - 1, self.issued + policy.LIFETIME):
            with patch.object(policy, "now", return_value=when), self.assertRaisesRegex(ValueError, "policy"):
                r.context()
        with patch.object(policy, "now", return_value=self.issued + policy.LIFETIME - 1):
            self.assertEqual(policy.authorize(self.s, self.run)[2], self.issued + policy.LIFETIME)
        with patch.object(policy, "now", return_value=self.issued + policy.DISPATCH_WINDOW), patch.dict(
            self.run, created_at="2026-03-01T14:10:00Z"
        ):
            self.assertEqual(r.context(), self.s)
        with patch.object(policy, "now", return_value=self.issued + policy.DISPATCH_WINDOW + 50), patch.dict(
            self.run, created_at="2026-03-01T14:10:01Z"
        ), self.assertRaises(ValueError):
            r.context()
        with patch.dict(self.run, created_at="2026-03-01T14:30:00Z"), self.assertRaises(ValueError):
            r.context()
        alternate = test_policy.ephemeral(self.tmp / "alternate")
        test_policy.issue(self, alternate)
        with self.assertRaisesRegex(ValueError, "signature"):
            r.context()

    def test_pre_dispatch_collect_and_live_key_revocation(self):
        from scripts.release import policy

        self.runs.remove(self.run)
        document = policy.prepare(41, self.controls, manual=True)
        value = r.loads(document)
        self.assertEqual(value["previous_release_runs"], [])
        self.assertEqual(value["commit"], self.f.tip)
        self.assertEqual(value["tag_object"], "a" * 40)
        self.assertEqual(value["reviewers"], [20, 21])
        self.assertEqual(set(value["environments"]), set(policy.ENVS))
        self.assertEqual(value["expires"] - value["issued"], policy.LIFETIME)
        self.assertEqual([x["ruleset_id"] for x in value["main_required_status_checks"]], [60])
        self.assertEqual(value["manual_assertions"], {"reviewer_eligibility_and_mfa_verified": True})
        self.assertNotIn("tag_creators_verified", value)
        self.assertEqual(
            value["environments"]["trueid-stage"]["deployment_branch_policy"],
            {"id": 701, "name": "v*", "type": "tag"},
        )
        self.assertEqual(
            value["environments"]["trueid-stage"]["administrator_bypass"],
            {"source": "owner_attestation", "can_admins_bypass": False},
        )
        import hashlib

        self.assertEqual(value["creation_principals_sha256"], hashlib.sha256(policy.canonical([
            {"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"},
        ])).hexdigest())
        self.assertNotIn(b"bypass_actors", document)
        del self.f.api["rulesets/44"]["bypass_actors"]
        with self.assertRaisesRegex(ValueError, "bypass"):
            policy.prepare(41, self.controls, manual=True)
        self.runs.append(self.run)
        self.assertEqual(r.context(), self.s)
        self.signers.clear()
        with self.assertRaisesRegex(ValueError, "signing key"):
            r.context()

    def test_signed_metadata_is_exact(self):
        from scripts.release import policy

        for key in ("tree", "commit", "ref"):
            altered = dict(self.s, **{key: "d" * 40})
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "signature|current release"):
                policy.authorize(altered, self.run)
        with patch.dict(self.f.git, {("rev-parse", "--verify", self.s["ref"]): "b" * 40}):
            with self.assertRaisesRegex(ValueError, "signature"):
                policy.authorize(self.s, self.run)
        with patch.dict(self.f.api["rulesets/52"], rules=[{"type": "update"}]):
            with self.assertRaisesRegex(ValueError, "immutable"):
                r.context()

    def test_owner_prepare_does_not_treat_missing_admin_bypass_as_false(self):
        from scripts.release import policy

        with self.assertRaises(ValueError):
            policy.prepare(41)
        self.f.api["environments/trueid-stage"]["can_admins_bypass"] = False
        with self.assertRaises(ValueError):
            policy.prepare(41, self.controls, manual=False)
        missing = self.tmp / "missing-environment-controls.json"
        with self.assertRaises(ValueError):
            policy.prepare(41, missing, manual=True)
        self.assertFalse(missing.exists())
        document = policy.prepare(41, self.controls, manual=True)
        attested = {"source": "owner_attestation", "can_admins_bypass": False}
        self.assertEqual(r.loads(document)["environments"]["trueid-stage"]["administrator_bypass"], attested)
        self.f.api["environments/trueid-stage"].pop("can_admins_bypass")
        again = policy.prepare(41, self.controls, manual=True)
        self.assertEqual(r.loads(again)["environments"]["trueid-stage"]["administrator_bypass"], attested)
        self.f.api["environments/trueid-publish"]["can_admins_bypass"] = None
        with self.assertRaisesRegex(ValueError, "administrator bypass"):
            policy.prepare(41, self.controls, manual=True)
        self.f.api["environments/trueid-publish"]["can_admins_bypass"] = True
        with self.assertRaisesRegex(ValueError, "administrator bypass"):
            policy.prepare(41, self.controls, manual=True)
        self.f.api["environments/trueid-publish"]["can_admins_bypass"] = False
        drifted = self.tmp / "drifted-environment-controls.json"
        drifted.write_bytes(self.controls.read_bytes().replace(b"2026-03-01T14:00:00Z", b"2026-03-01T14:00:01Z"))
        with self.assertRaises(ValueError):
            policy.prepare(41, drifted, manual=True)
        allowed = self.tmp / "measured-false.json"
        allowed.write_bytes(self.controls.read_bytes().replace(b"false", b"true"))
        with self.assertRaises(ValueError):
            policy.prepare(41, allowed, manual=True)

    def test_null_deployment_branch_policy_is_rejected(self):
        from scripts.release import policy

        stage = self.f.api["environments/trueid-stage"]
        policies = self.f.pages["environments/trueid-stage/deployment-branch-policies"]
        saved_summary, saved_rows = stage["deployment_branch_policy"], list(policies)
        try:
            stage["deployment_branch_policy"] = None
            with self.assertRaisesRegex(ValueError, "null deployment branch policy"):
                r.context()
            stage["deployment_branch_policy"] = dict(protected_branches=True, custom_branch_policies=True)
            with self.assertRaises(ValueError):
                r.context()
            stage["deployment_branch_policy"] = saved_summary
            samples = [
                [dict(id=701, name="v*", type="branch")],
                [dict(id=701, name="*", type="tag")],
                [dict(id=701, name="v**", type="tag")],
                [dict(id=701, name="refs/tags/v*", type="tag")],
                [dict(id=701, name="v*", type="unknown")],
                [dict(id=701, name="v*", type="tag"), dict(id=703, name="v*", type="tag")],
                [dict(message="error")],
                [dict(id=0, name="v*", type="tag")],
                [],
            ]
            for rows in samples:
                with self.subTest(rows=rows):
                    policies[:] = rows
                    with self.assertRaises(ValueError):
                        r.context()
            policies[:] = [dict(id=701, name="v*", type="tag", node_id="MDQ6")]
            self.assertEqual(r.context(), self.s)
            policies[:] = [dict(id=701, name="v*", type="tag", extra=True)]
            with self.assertRaises(ValueError):
                r.context()
        finally:
            stage["deployment_branch_policy"] = saved_summary
            policies[:] = saved_rows
        digest = r.os.environ["TRUEID_POLICY"].split(".")[2]
        data, _, _ = policy.statement(
            self.s, self.issued, 41, collecting=False, exclude_run=self.run["id"], creators_sha256=digest,
        )
        record = r.loads(data)
        self.assertEqual(record["environments"]["trueid-stage"]["deployment_branch_policy"],
                         {"id": 701, "name": "v*", "type": "tag"})
        self.assertEqual(record["environments"]["trueid-publish"]["deployment_branch_policy"]["id"], 702)

    def test_creation_principals_must_match_when_revealed(self):
        import hashlib

        from scripts.release import policy

        issued, key_id, digest, signature = r.os.environ["TRUEID_POLICY"].split(".")
        self.assertEqual(digest, hashlib.sha256(policy.canonical([
            {"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"},
        ])).hexdigest())
        self.f.api["rulesets/51"]["bypass_actors"] = [
            dict(actor_type="RepositoryRole", actor_id=9, bypass_mode="always")
        ]
        with self.assertRaisesRegex(ValueError, "contradictory tag creators"):
            r.context()
        self.f.api["rulesets/51"].pop("bypass_actors")
        self.assertEqual(r.context(), self.s)
        flipped = digest[:-1] + ("0" if digest[-1] != "0" else "1")
        with patch.dict(r.os.environ, TRUEID_POLICY=".".join((issued, key_id, flipped, signature))), \
                self.assertRaises(ValueError):
            r.context()

    def test_owner_rejects_second_effective_pr_disagreement(self):
        from scripts.release import policy

        pages = r.pages

        def read(path, *args, **kwargs):
            nonlocal seen
            rows = pages(path, *args, **kwargs)
            if path == "rules/branches/main":
                seen += 1
                if seen == 2:
                    rows = copy.deepcopy(rows)
                    rows[0]["parameters"].update(change)
            return rows

        with patch.object(r, "pages", read):
            for change in (
                dict(required_approving_review_count=2, dismiss_stale_reviews_on_push=False),
                dict(required_approving_review_count=True),
                dict(dismiss_stale_reviews_on_push=1),
                dict(require_code_owner_review=True),
            ):
                with self.subTest(change=change):
                    seen = 0
                    with self.assertRaisesRegex(ValueError, "mandatory main review"):
                        policy.prepare(41, self.controls, manual=True)
                    self.assertEqual(seen, 2)

    def test_owner_rejects_matched_pr_drift_below_unchanged_maximum(self):
        from scripts.release import policy

        active = self.f.pages["rules/branches/main"]
        detail = self.f.api["rulesets/44"]
        stronger = dict(active[0]["parameters"], required_approving_review_count=3)
        active.append(dict(active[0], ruleset_id=45, parameters=stronger))
        self.f.api["rulesets/45"] = dict(detail, id=45, rules=[dict(type="pull_request", parameters=stronger)])
        pages = r.pages

        def read(path, *args, **kwargs):
            nonlocal seen
            if path == "rules/branches/main":
                seen += 1
                if seen == 2:
                    for rule in (active[0], detail["rules"][0]):
                        rule["parameters"]["required_approving_review_count"] = count
            return pages(path, *args, **kwargs)

        with patch.object(r, "pages", read):
            seen, count = 0, 1
            self.assertEqual(set(r.loads(policy.prepare(41, self.controls, manual=True))["branch"]), {"44", "45"})
            self.assertEqual(seen, 2)
            seen, count = 0, 2
            with self.assertRaisesRegex(ValueError, "signed main rules|mandatory main review"):
                policy.prepare(41, self.controls, manual=True)
            self.assertEqual(seen, 2)

    def test_stage_rejects_effective_pr_disagreement_on_each_read(self):
        pages = r.pages

        def read(path, *args, **kwargs):
            nonlocal seen
            rows = pages(path, *args, **kwargs)
            if path == "rules/branches/main":
                seen += 1
                if seen == drift:
                    rows = copy.deepcopy(rows)
                    rows[0]["parameters"].update(required_approving_review_count=2, dismiss_stale_reviews_on_push=False)
            return rows

        with patch.dict(r.os.environ, GITHUB_JOB="stage"), patch.object(r, "pages", read):
            seen, drift = 0, None
            self.assertEqual(r.context(), self.s)
            self.assertIsNotNone(r.WRITE_LEASE.get())
            self.assertEqual(seen, 4)
            for drift in (1, 2, 3, 4):
                with self.subTest(drift=drift):
                    seen = 0
                    with self.assertRaisesRegex(ValueError, "mandatory main review"):
                        r.context()
                    self.assertIsNone(r.WRITE_LEASE.get())
                    self.assertEqual(seen, drift)

    def test_main_pr_exact_detail_coverage_and_types(self):
        from scripts.release import policy

        effective = self.f.pages["rules/branches/main"][0]
        detail = self.f.api["rulesets/44"]
        status = self.f.api["rulesets/60"]
        rule = detail["rules"][0]
        for target, change in (
            (detail, dict(rules=[])),
            (detail, dict(rules=[rule, rule])),
            (status, dict(rules=[*status["rules"], rule])),
            (effective, dict(ruleset_source="other/repo")),
            (detail, dict(enforcement="evaluate")),
            (detail, dict(target="tag")),
            (detail, dict(source_type="Organization")),
            (detail, dict(id=44.0)),
        ):
            with self.subTest(change=change), patch.dict(target, change), self.assertRaises(ValueError):
                policy.statement(self.s, self.issued, 41, collecting=True, controls=self.controls, manual=True)
        for change in (
            dict(required_approving_review_count=True), dict(required_approving_review_count=0),
            dict(required_approving_review_count=1.0), dict(dismiss_stale_reviews_on_push=1),
        ):
            with self.subTest(change=change), patch.dict(effective["parameters"], change), \
                    patch.dict(rule["parameters"], change), self.assertRaises(ValueError):
                policy.statement(self.s, self.issued, 41, collecting=True, controls=self.controls, manual=True)
        with patch.dict(effective["parameters"], require_code_owner_review=True), \
                patch.dict(rule["parameters"], require_code_owner_review=1), self.assertRaises(ValueError):
            policy.statement(self.s, self.issued, 41, collecting=True, controls=self.controls, manual=True)

    def test_unsigned_main_pr_requires_unique_unredacted_evidence(self):
        from scripts.release import reviews

        active = self.f.pages["rules/branches/main"]
        active[:] = [active[0]]
        detail = self.f.api["rulesets/44"]
        del detail["updated_at"], detail["conditions"]
        self.assertEqual(reviews._policy()[0], 1)
        with patch.dict(detail):
            del detail["bypass_actors"]
            with self.assertRaisesRegex(ValueError, "bypass"):
                reviews._policy()
        # Exercise the policy check independently of pagination's duplicate filter.
        with patch.object(r, "pages", return_value=active * 2), self.assertRaises(ValueError):
            reviews._policy()

    def test_no_owner_statement_without_main_check_protection(self):
        from scripts.release import policy

        active = self.f.pages["rules/branches/main"]
        active[:] = [row for row in active if row["type"] != "required_status_checks"]
        with self.assertRaisesRegex(ValueError, "missing required status checks"):
            policy.prepare(41, self.controls, manual=True)

    def test_stage_rejects_missing_status_on_either_coverage_read(self):
        pages = r.pages

        def read(path, *args, **kwargs):
            nonlocal seen
            rows = pages(path, *args, **kwargs)
            if path == "rules/branches/main":
                seen += 1
                if seen == missing:
                    return [row for row in rows if row["ruleset_id"] != 60]
            return rows

        with patch.dict(r.os.environ, GITHUB_JOB="stage"), patch.object(r, "pages", read):
            # Authorization sees both rules. Only one subsequent observation loses status checks.
            for missing in (2, 3):
                with self.subTest(missing=missing):
                    seen = 0
                    with self.assertRaisesRegex(ValueError, "missing required status checks"):
                        r.context()
                    self.assertIsNone(r.WRITE_LEASE.get())
                    self.assertEqual(seen, missing)

    def test_stage_rejects_status_drift_during_coverage(self):
        detail = self.f.api["rulesets/60"]
        params = detail["rules"][0]["parameters"]
        pages = r.pages

        def read(path, *args, **kwargs):
            nonlocal seen
            if path == "rules/branches/main":
                seen += 1
                if seen == 3:
                    target.update(change)
            return pages(path, *args, **kwargs)

        with patch.dict(r.os.environ, GITHUB_JOB="stage"), patch.object(r, "pages", read):
            for target, change in (
                (params, dict(strict_required_status_checks_policy=False)),
                (params["required_status_checks"][0], dict(integration_id=42)),
                (detail, dict(updated_at="2026-03-01T14:01:00Z")),
                (detail, dict(bypass_actors=[dict(actor_id=4)])),
                (detail, dict(source="other/repo")),
                (detail, dict(target="tag")),
                (detail, dict(enforcement="evaluate")),
            ):
                with self.subTest(change=change), patch.dict(target):
                    seen = 0
                    with self.assertRaisesRegex(ValueError, "signed main rules|bypass|status checks"):
                        r.context()
                    self.assertIsNone(r.WRITE_LEASE.get())
                    self.assertEqual(seen, 3)

    def test_stage_rechecks_signed_rules_after_final_producer_read(self):
        current = r.current
        self.f.api["rulesets/60"].pop("bypass_actors")

        def revalidate(s):
            nonlocal seen
            run = current(s)
            seen += 1
            if seen == 2:
                detail["updated_at"] = "2026-03-01T14:01:00Z"
            return run

        with patch.dict(r.os.environ, GITHUB_JOB="stage"):
            self.assertEqual(r.context(), self.s)
            self.assertIsNotNone(r.WRITE_LEASE.get())
            for rid in (60, 44):
                detail = self.f.api[f"rulesets/{rid}"]
                with self.subTest(rid=rid), patch.dict(detail), patch.object(r, "current", revalidate):
                    seen = 0
                    with self.assertRaisesRegex(ValueError, "signed main rules"):
                        r.context()
                    self.assertIsNone(r.WRITE_LEASE.get())
                    self.assertEqual(seen, 2)

    def test_status_checks_outside_the_pr_projection_are_signed(self):
        from scripts.release import policy, test_policy

        params = {
            "required_status_checks": [{"context": "Analyze (rust)", "integration_id": 15368}],
            "strict_required_status_checks_policy": True,
        }
        self.f.api["rulesets/60"]["rules"][0]["parameters"] = dict(params)
        self.f.pages["rules/branches/main"][-1]["parameters"] = dict(params)
        with self.assertRaises(ValueError):
            r.context()
        test_policy.issue(self)
        signed, _, _ = policy.authorize(self.s, self.run)
        digest = r.os.environ["TRUEID_POLICY"].split(".")[2]
        data, branch, _ = policy.statement(
            self.s, self.issued, 41, collecting=False, exclude_run=self.run["id"], creators_sha256=digest,
        )
        record = r.loads(data)
        self.assertIsInstance(signed, bytes)
        self.assertEqual(branch, record["branch"])
        self.assertEqual(signed, policy.canonical({
            "branch": record["branch"],
            "main_required_status_checks": record["main_required_status_checks"],
        }))
        self.assertEqual(record["main_required_status_checks"], [{
            "ruleset_id": 60,
            "updated_at": "2026-03-01T14:00:00Z",
            "source_type": "Repository",
            "source": r.REPO,
            "parameters": params,
        }])
        self.f.pages["rules/branches/main"][-1]["parameters"] = {
            "required_status_checks": [{"context": "other"}],
            "strict_required_status_checks_policy": True,
        }
        with self.assertRaisesRegex(ValueError, "status checks"):
            r.context()
        lost = self.f.pages["rules/branches/main"].pop()
        with self.assertRaises(ValueError):
            r.context()
        self.f.pages["rules/branches/main"].append(lost)
        self.f.api["rulesets/60"]["rules"][0]["parameters"] = lost["parameters"]
        self.f.api["rulesets/60"]["bypass_actors"] = [{"actor_id": 4}]
        with self.assertRaisesRegex(ValueError, "bypass"):
            r.context()

    def test_github_date_bounds_dispatch_without_wall_clocks(self):
        import datetime as dt

        from scripts.release import policy, test_policy

        frozen = {"t": 20.0}

        def mono():
            return frozen["t"]

        def zulu(unix):
            return dt.datetime.fromtimestamp(unix, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        base = self.issued
        with (
            patch.object(policy.time, "time", side_effect=AssertionError("wall clock")),
            patch.object(policy.time, "monotonic", side_effect=mono),
            patch.object(policy, "now", self.real_now),
        ):
            policy._BASIS = None
            self.http_date = test_policy.http_date(base)
            _, _, expires = policy.authorize(self.s, self.run)
            self.assertEqual(expires, base + policy.LIFETIME)
            self.assertEqual(policy.now(), base + 1)
            frozen["t"] = 23.2
            self.assertEqual(policy.now(), base + 1 + 4)
            frozen["t"] = 20.0
            self.http_date = test_policy.http_date(base + policy.DISPATCH_WINDOW)
            with patch.dict(self.run, created_at=zulu(base + policy.DISPATCH_WINDOW)):
                self.assertEqual(policy.authorize(self.s, self.run)[2], expires)
            with patch.dict(self.run, created_at=zulu(base + policy.DISPATCH_WINDOW + 1)):
                with self.assertRaises(ValueError):
                    policy.authorize(self.s, self.run)
            self.http_date = test_policy.http_date(base)
            with patch.dict(self.run, created_at=zulu(base - 1)):
                with self.assertRaises(ValueError):
                    policy.authorize(self.s, self.run)
            self.http_date = test_policy.http_date(base + policy.LIFETIME - 1)
            with self.assertRaises(ValueError):
                policy.authorize(self.s, self.run)
            self.http_date = test_policy.http_date(base + policy.LIFETIME - 2)
            with patch.dict(self.run, created_at=zulu(base)):
                self.assertEqual(policy.authorize(self.s, self.run)[2], expires)

    def test_prepare_does_not_add_network_latency_to_authorization(self):
        from types import SimpleNamespace
        from scripts.release import policy

        self.runs.remove(self.run)
        # Two seconds of transport cannot move issuance or extend either deadline.
        clock = SimpleNamespace(monotonic=unittest.mock.Mock(side_effect=[10.0, 12.0] + [12.5] * 8))
        with patch.object(policy, "time", clock), patch.object(policy, "now", self.real_now):
            record = r.loads(policy.prepare(41, self.controls, manual=True))
            self.assertEqual(record["issued"], self.issued)
            self.assertEqual(record["expires"], self.issued + policy.LIFETIME)
            self.assertEqual(policy.now(), self.issued + 4)

    def test_expiry_at_individual_write_boundary(self):
        from scripts.release import policy

        with patch.dict(r.os.environ, GITHUB_JOB="stage"):
            self.assertEqual(r.context(), self.s)
            create = ("api", "--method", "POST", "repos/" + r.REPO + "/releases", "--input", "-")
            payload = r.json.dumps(self._draft_data()).encode()
            with patch.object(subprocess, "run") as call:
                call.return_value.stdout = b"{}"
                with patch.object(policy, "now", return_value=self.issued + policy.LIFETIME - 8):
                    REAL_CLI(*create, stdin=payload)
                    self.assertEqual(call.call_args.kwargs["timeout"], 7)
                with patch.object(policy, "now", return_value=self.issued + policy.LIFETIME):
                    with self.assertRaisesRegex(ValueError, "expired policy"):
                        REAL_CLI(*create, stdin=payload)
                    with self.assertRaisesRegex(ValueError, "expired policy"):
                        REAL_CLI("api", "--method", "PATCH", "invalid")
                self.assertEqual(call.call_count, 1)
            with patch.dict(r.os.environ, TRUEID_POLICY=""), self.assertRaises(ValueError):
                r.context()
            self.assertIsNone(r.WRITE_LEASE.get())

    def test_operator_evidence_is_mandatory(self):
        r.os.environ.pop("TRUEID_POLICY", None)
        with self.assertRaisesRegex(ValueError, "policy"):
            r.context()

    def test_attest_lease_headroom_and_last_second_promotion(self):
        import re

        from scripts.release import policy

        workflow = (r.ROOT / r.WORKFLOW).read_text()
        jobs = workflow.split("\njobs:\n", 1)[1]
        parts = re.split(r"^  ([a-z0-9-]+):\n", jobs, flags=re.M)
        bodies = dict(zip(parts[1::2], parts[2::2], strict=True))
        minutes = {}
        for name in ("proof-msvc", "proof-mingw"):
            found = re.findall(r"^    timeout-minutes: ([1-9][0-9]*)$", bodies[name], re.M)
            self.assertEqual(found, ["20"], name)
            variant = name.removeprefix("proof-")
            self.assertLess(
                bodies[name].index("release.py attest --variant " + variant),
                bodies[name].index("uses: actions/attest@"),
            )
            self.assertEqual(bodies[name].count("uses: actions/attest@"), 2)
            self.assertNotIn("continue-on-error", bodies[name])
            self.assertIsNone(re.search(r"(?m)^[ \t]+if:", bodies[name]))
            minutes[name] = int(found[0])
        safety = 60
        limit = minutes["proof-msvc"] * 60 + safety
        self.assertEqual(limit, minutes["proof-mingw"] * 60 + safety)
        expires = self.issued + policy.LIFETIME
        real = policy.authorize

        def shorten(s, run):
            branch, envs, exp = real(s, run)
            self.assertIsInstance(exp, int)
            return branch, envs, exp - 1

        for job in ("proof-msvc", "proof-mingw"):
            with self.subTest(job=job):
                with patch.dict(r.os.environ, GITHUB_JOB=job):
                    above = expires - (limit + 1)
                    with patch.object(policy, "now", return_value=above):
                        with patch.dict(self.f.api["branches/main"], {"protected": False}):
                            with self.assertRaisesRegex(ValueError, "unprotected main"):
                                r.context()
                        self.assertEqual(r.context(), self.s)
                        self.assertIsNone(r.WRITE_LEASE.get())
                    with patch.object(policy, "now", return_value=expires - limit):
                        with patch.dict(self.f.api["branches/main"], {"protected": False}):
                            with self.assertRaisesRegex(ValueError, "unprotected main"):
                                r.context()
                        with self.assertRaisesRegex(ValueError, "attestation outside validated policy window"):
                            r.context()
                        self.assertIsNone(r.WRITE_LEASE.get())
                    with patch.object(policy, "now", return_value=above):
                        self.assertEqual(r.context(), self.s)
                    with (
                        patch.object(policy, "authorize", side_effect=shorten),
                        patch.object(policy, "now", return_value=above),
                        self.assertRaisesRegex(ValueError, "attestation outside validated policy window"),
                    ):
                        r.context()
        self.assertEqual(r.ATTEST_SAFETY_SECONDS, safety)
        self.assertEqual(r.attest_lease_limit(), limit)
        current = Path.read_text

        def drift(path, *args, **kwargs):
            data = current(path, *args, **kwargs)
            if Path(path).name == "release.yml":
                return data.replace("timeout-minutes: 20", "timeout-minutes: 19", 1)
            return data

        with (
            patch.dict(r.os.environ, GITHUB_JOB="proof-msvc"),
            patch.object(policy, "now", return_value=expires - (limit + 1)),
            patch.object(Path, "read_text", drift),
            self.assertRaisesRegex(ValueError, "proof job timeout"),
        ):
            r.context()
        for job, extra in (("stage", {}), ("publish", {"DRAFT_ID": "21"})):
            with self.subTest(job=job):
                self.f.pages["releases"] = (
                    []
                    if job == "stage"
                    else [dict(id=21, target_commitish=self.f.tip, tag_name=self.s["ref"][10:], draft=True)]
                )
                with patch.dict(r.os.environ, GITHUB_JOB=job, **extra):
                    with patch.object(policy, "now", return_value=expires - 1):
                        with self.assertRaisesRegex(ValueError, "expired policy before remote write"):
                            r.context()
                        self.assertIsNone(r.WRITE_LEASE.get())
                    seen = {"authorized": False}

                    def authorize_then_expire(s, run):
                        try:
                            return real(s, run)
                        finally:
                            seen["authorized"] = True

                    def clock():
                        return expires if seen["authorized"] else expires - 2

                    with (
                        patch.object(policy, "authorize", side_effect=authorize_then_expire),
                        patch.object(policy, "now", side_effect=clock),
                        self.assertRaisesRegex(ValueError, "expired policy after authorization"),
                    ):
                        r.context()
                    self.assertIsNone(r.WRITE_LEASE.get())
                    with patch.object(policy, "now", return_value=expires - 2):
                        self.assertEqual(r.context(), self.s)
                        lease = r.WRITE_LEASE.get()
                        self.assertEqual(lease[:3], (self.s["run"], job, r.os.environ["TRUEID_POLICY"]))
                        self.assertIs(type(lease[3]), int)
                        self.assertEqual(lease[3], expires)
                    with (
                        patch.object(policy, "authorize", side_effect=shorten),
                        patch.object(policy, "now", return_value=expires - 2),
                        self.assertRaisesRegex(ValueError, "expired policy before remote write"),
                    ):
                        r.context()
                    self.assertIsNone(r.WRITE_LEASE.get())
        self.f.pages["releases"] = []
        with (
            patch.dict(r.os.environ, GITHUB_JOB="gate"),
            patch.object(policy, "now", return_value=expires - 1),
        ):
            self.assertEqual(r.context(), self.s)
            self.assertIsNone(r.WRITE_LEASE.get())

    def test_no_write_without_validated_lease(self):
        with patch.object(subprocess, "run") as call:
            with self.assertRaisesRegex(ValueError, "policy"):
                REAL_CLI("api", "--method", "POST", "invalid", json_output=False)
            call.assert_not_called()

    def test_cli_rejects_unrecognized_forms_before_transport(self):
        repo = "repos/" + r.REPO
        target = repo + "/releases"
        for args in (
            ("api", "-X", "POST", target),
            ("api", "--method=POST", target),
            ("api", target, "--method", "POST"),
            ("api", target, "--input", "-"),
            ("api", target, "--raw-field", "draft=true"),
            ("api", "-F", "draft=true", target),
            ("api", target, "-f", "draft=true"),
            ("api", "--include", "-H", "X-HTTP-Method-Override: POST", repo),
            ("api", "--include", "-H", "Cache-Control: no-cache", target),
            ("api", target, "--include"),
            ("api", "--paginate", target),
            ("--repo", r.REPO, "api", target),
            ("api", "graphql"),
            ("api", "--include", "graphql"),
            ("api", "repos/other/project/releases"),
            ("api", repo + "/../../user"),
            ("api", "users/other"),
            ("api", "--method", "POST", target, "--input", "-"),
        ):
            with self.subTest(args=args), patch.object(subprocess, "run") as call:
                with self.assertRaises(ValueError):
                    REAL_CLI(*args, json_output=False)
                call.assert_not_called()
        with patch.object(subprocess, "run") as call:
            with self.assertRaises(ValueError):
                REAL_CLI("api", target, stdin=b"{}", json_output=False)
            call.assert_not_called()

    def test_cli_production_reads_without_lease(self):
        repo = "repos/" + r.REPO
        owner = "users/" + r.REPO.split("/")[0]
        self.assertIsNone(r.WRITE_LEASE.get())
        for args in (
            ("version",), ("api", "user"), ("api", owner),
            ("api", owner + "/ssh_signing_keys?per_page=100"),
            ("api", repo + "/git/ref/tags/v0.8.1"),
            ("api", repo + "/actions/artifacts/17/zip"),
            ("api", "--include", repo + "/code-scanning/alerts?ref=refs/heads/main&state=open&per_page=100&page=1"),
            ("api", "--include", "-H", "Cache-Control: no-cache", repo),
        ):
            with self.subTest(args=args), patch.object(subprocess, "run") as call:
                REAL_CLI(*args, json_output=False)
                self.assertEqual(call.call_args.args[0], ["gh", *args])
        with patch.object(subprocess, "run") as call, patch.object(r, "cli", REAL_CLI), patch.object(r, "statement"):
            call.return_value.stdout = b"[]"
            for bundle in (None, Path("zip.json")):
                r.fileproof(Path("subject.zip"), bundle, self.s)
            self.assertEqual(call.call_count, 2)

    def _draft_data(self):
        title, body = r.notes()
        return dict(name=title, tag_name=self.s["ref"][10:], target_commitish=self.s["commit"],
                    draft=True, prerelease=False, body=body)

    def _release_files(self):
        folder = self.tmp / "final"
        folder.mkdir()
        for name in r.inventory():
            (folder / name).write_bytes(name.encode())
        r.seal(folder)
        assets = [dict(id=i, name=p.name, state="uploaded", size=p.stat().st_size,
                       digest="sha256:" + r.digest(p)) for i, p in enumerate(sorted(folder.iterdir()), 1)]
        return folder, dict(self._draft_data(), id=17, assets=assets)

    def test_cli_only_production_writes_with_lease(self):
        releases = "repos/" + r.REPO + "/releases"
        upload = "https://uploads.github.com/" + releases + "/17/assets?name=SHA256SUMS"
        folder, draft = self._release_files()
        self.f.api["releases/17"] = draft
        prefix = ["gh", "api", "--method"]
        promote = ["PATCH", releases + "/17", "-F", "draft=false", "-F", "prerelease=false", "-f", "make_latest=true"]

        def response(data):
            return subprocess.CompletedProcess([], 0, stdout=r.json.dumps(data).encode())

        with patch.dict(r.os.environ, GITHUB_JOB="stage"):
            self.assertEqual(r.context(), self.s)
            replies = [response(dict(draft, assets=[])), *map(response, draft["assets"])]
            with patch.object(r, "cli", REAL_CLI), patch.object(subprocess, "run", side_effect=replies) as call:
                rid, ids = r.draft(self.s, folder)
                self.assertEqual((rid, ids), ("17", r.asset_ids(draft)))
                create, *uploads = call.call_args_list
                self.assertEqual(create.args[0], prefix + ["POST", releases, "--input", "-"])
                self.assertEqual(create.kwargs["input"], r.json.dumps(self._draft_data()).encode())
                for write, asset in zip(uploads, draft["assets"], strict=True):
                    name = asset["name"]
                    target = "https://uploads.github.com/" + releases + "/17/assets?name=" + name
                    self.assertEqual(write.args[0], prefix + ["POST", target, "-H",
                                     "Content-Type: application/octet-stream", "--input", str(folder / name)])
                    self.assertIsNone(write.kwargs["input"])
            for args in (
                ("api", "--method", "DELETE", releases),
                ("api", "--method", "POST", "graphql", "--input", "-"),
                ("api", "--method", "POST", releases, "--input", "-", "-X", "DELETE"),
                ("api", "--method", "POST", upload, "-H", "Other: header", "--input", "out/SHA256SUMS"),
                ("api", "--method", "PATCH", releases + "/17", "-F", "draft=false"),
            ):
                with self.subTest(args=args), patch.object(subprocess, "run") as call:
                    with self.assertRaises(ValueError):
                        REAL_CLI(*args, json_output=False)
                    call.assert_not_called()
        self.f.pages["releases"] = [draft]
        with patch.dict(r.os.environ, GITHUB_JOB="publish", DRAFT_ID=rid):
            self.assertEqual(r.context(), self.s)
            with patch.object(r, "cli", REAL_CLI), patch.object(subprocess, "run") as call:
                call.return_value = response(dict(draft, draft=False))
                r.publish(self.s, folder, rid, ids)
                self.assertEqual(call.call_count, 1)
                self.assertEqual(call.call_args.args[0], prefix + promote)
                self.assertIsNone(call.call_args.kwargs["input"])
                with self.assertRaises(ValueError):
                    REAL_CLI(*prefix[1:], *promote)
                self.assertEqual(call.call_count, 1)

    def test_stage_requires_exact_draft_bytes(self):
        create = ("api", "--method", "POST", "repos/" + r.REPO + "/releases", "--input", "-")
        data = self._draft_data()
        payload = r.json.dumps(data).encode()
        with patch.dict(r.os.environ, GITHUB_JOB="stage"):
            self.assertEqual(r.context(), self.s)
            bad = [None, b"", b"{", b"{}", b'{"draft":true}', payload + b"\n", bytearray(payload)]
            for key, value in dict(draft=False, prerelease=True, tag_name="v9", target_commitish="a" * 40,
                                   name="other", body="other", make_latest="true").items():
                bad.append(r.json.dumps({**data, key: value}).encode())
                if key in data:
                    bad.append(r.json.dumps({k: v for k, v in data.items() if k != key}).encode())
            for i, body in enumerate(bad):
                with self.subTest(i=i), patch.object(subprocess, "run") as call:
                    with self.assertRaises(ValueError):
                        REAL_CLI(*create, stdin=body, json_output=False)
                    call.assert_not_called()
            for change in (dict(GITHUB_SHA="a" * 40), dict(GITHUB_REF="refs/tags/v9")):
                with patch.dict(r.os.environ, **change), patch.object(subprocess, "run") as call:
                    with self.assertRaises(ValueError):
                        REAL_CLI(*create, stdin=payload, json_output=False)
                    call.assert_not_called()

    def test_write_lease_alone_cannot_upload_or_promote(self):
        releases = "repos/" + r.REPO + "/releases"
        payload = r.json.dumps(self._draft_data()).encode()
        for job in ("stage", "publish"):
            self.f.pages["releases"] = [] if job == "stage" else [dict(self._draft_data(), id=17)]
            with patch.dict(r.os.environ, GITHUB_JOB=job, DRAFT_ID="17"):
                self.assertEqual(r.context(), self.s)
                for rid in ("17", "18"):
                    target = releases + "/" + rid
                    for args in (
                        ("POST", "https://uploads.github.com/" + target + "/assets?name=SHA256SUMS",
                         "-H", "Content-Type: application/octet-stream", "--input", "out/SHA256SUMS"),
                        ("PATCH", target, "-F", "draft=false", "-F", "prerelease=false", "-f", "make_latest=true"),
                    ):
                        with self.subTest(job=job, args=args), patch.object(subprocess, "run") as call:
                            with self.assertRaises(ValueError):
                                REAL_CLI("api", "--method", *args, json_output=False)
                            call.assert_not_called()
                if job == "publish":
                    with patch.object(subprocess, "run") as call:
                        with self.assertRaises(ValueError):
                            REAL_CLI("api", "--method", "POST", releases, "--input", "-", stdin=payload, json_output=False)
                        call.assert_not_called()

    def test_publish_requires_canonical_draft_identity(self):
        with patch.dict(r.os.environ, GITHUB_JOB="publish"):
            for value, returned in ((None, None), ("", None), ("0", 0), ("01", 1), ("+1", 1), ("1\n", 1),
                                    ("1٢", 12), ("1" * 21, int("1" * 21)), ("1", True), ("1", 1.0)):
                self.f.pages["releases"] = [] if returned is None else [dict(self._draft_data(), id=returned)]
                if value is None:
                    r.os.environ.pop("DRAFT_ID", None)
                else:
                    r.os.environ["DRAFT_ID"] = value
                with self.subTest(value=value, returned=returned):
                    with self.assertRaises(ValueError):
                        r.context()
                    self.assertIsNone(r.WRITE_LEASE.get())
            r.os.environ["DRAFT_ID"] = "9" * 20
            self.f.pages["releases"] = [dict(self._draft_data(), id=int("9" * 20))]
            self.assertEqual(r.context(), self.s)

    def test_publish_binds_validated_id_through_reread(self):
        from scripts.release import checks

        folder, draft = self._release_files()
        ids = r.asset_ids(draft)
        self.f.pages["releases"] = [draft]
        wait = checks.wait

        def drift(*args, **kwargs):
            expires = wait(*args, **kwargs)
            r.os.environ["DRAFT_ID"] = "18"
            return expires

        with patch.dict(r.os.environ, GITHUB_JOB="publish", DRAFT_ID="17"):
            with patch.object(checks, "wait", side_effect=drift):
                self.assertEqual(r.context(), self.s)
            for env, rid in (("18", "18"), ("18", "17"), ("17", "18")):
                current = dict(draft, id=int(rid))
                self.f.api["releases/" + rid] = current
                self.f.pages["releases"] = [current]
                with (self.subTest(env=env, rid=rid), patch.dict(r.os.environ, DRAFT_ID=env),
                      patch.object(r, "cli", REAL_CLI), patch.object(subprocess, "run") as call):
                    call.return_value.stdout = r.json.dumps(dict(current, draft=False)).encode()
                    with self.assertRaises(ValueError):
                        r.publish(self.s, folder, rid, ids)
                    call.assert_not_called()
            r.os.environ["DRAFT_ID"] = "17"
            for i in range(3):
                reads = [draft, draft, draft]
                reads[i] = dict(draft, id=17.0)
                self.f.pages["releases"] = [reads[1]]
                with (self.subTest(read=i), patch.object(r, "api", side_effect=reads[::2]),
                      patch.object(r, "cli", REAL_CLI), patch.object(subprocess, "run") as call):
                    call.return_value.stdout = r.json.dumps(dict(draft, draft=False)).encode()
                    with self.assertRaises(ValueError):
                        r.publish(self.s, folder, "17", ids)
                    call.assert_not_called()

    def test_publish_rejects_malformed_assets_even_with_matching_ids(self):
        folder, draft = self._release_files()
        self.f.pages["releases"] = [draft]
        with patch.dict(r.os.environ, GITHUB_JOB="publish", DRAFT_ID="17"):
            self.assertEqual(r.context(), self.s)
            for change in (dict(id=0), dict(id=-1), dict(id=True), dict(id=1.0), dict(id="1"),
                           dict(size=float(draft["assets"][0]["size"]))):
                bad = copy.deepcopy(draft)
                bad["assets"][0].update(change)
                ids = r.asset_ids(bad)
                with (self.subTest(change=change), patch.object(r, "api", return_value=bad) as read,
                      patch.object(r, "cli", REAL_CLI), patch.object(subprocess, "run") as call):
                    call.return_value.stdout = r.json.dumps(dict(bad, draft=False)).encode()
                    with self.assertRaises(ValueError):
                        r.publish(self.s, folder, "17", ids)
                    read.assert_called_once_with("releases/17")
                    call.assert_not_called()

    def test_publish_rejects_type_only_asset_drift_before_patch(self):
        folder, draft = self._release_files()
        draft["assets"][0]["download_count"] = 1
        ids = r.asset_ids(draft)
        self.f.pages["releases"] = [draft]
        with patch.dict(r.os.environ, GITHUB_JOB="publish", DRAFT_ID="17"):
            self.assertEqual(r.context(), self.s)
            for field, convert in (("id", float), ("id", bool), ("size", float), ("download_count", bool)):
                again = copy.deepcopy(draft)
                asset = again["assets"][0]
                asset[field] = convert(asset[field])
                self.assertEqual(draft, again)  # Python equality loses the JSON type change.
                with (self.subTest(field=field, convert=convert),
                      patch.object(r, "api", side_effect=[draft, again]) as read,
                      patch.object(r, "cli", REAL_CLI), patch.object(subprocess, "run") as call):
                    call.return_value.stdout = r.json.dumps(dict(draft, draft=False)).encode()
                    with self.assertRaises(ValueError):
                        r.publish(self.s, folder, "17", ids)
                    self.assertEqual(read.call_count, 2)
                    call.assert_not_called()
                    self.assertIsNone(r._WRITE_GRANT.get())

    def test_publish_rechecks_staged_ids_and_files_on_second_read(self):
        folder, draft = self._release_files()
        ids = r.asset_ids(draft)
        self.f.pages["releases"] = [draft]
        with patch.dict(r.os.environ, GITHUB_JOB="publish", DRAFT_ID="17"):
            self.assertEqual(r.context(), self.s)
            again = copy.deepcopy(draft)
            again["assets"][0]["id"] = 999
            with (self.subTest(drift="asset IDs"), patch.object(r, "api", side_effect=[draft, again]),
                  patch.object(r, "cli", REAL_CLI), patch.object(subprocess, "run") as call):
                with self.assertRaisesRegex(ValueError, "draft asset IDs changed"):
                    r.publish(self.s, folder, "17", ids)
                call.assert_not_called()

            def reads():
                yield draft
                (folder / "SHA256SUMS").write_bytes(b"changed after first read")
                yield copy.deepcopy(draft)

            with (patch.object(r, "api", side_effect=reads()), patch.object(r, "cli", REAL_CLI),
                  patch.object(subprocess, "run") as call):
                call.return_value.stdout = r.json.dumps(dict(draft, draft=False)).encode()
                with self.assertRaisesRegex(ValueError, "SHA256SUMS mismatch"):
                    r.publish(self.s, folder, "17", ids)
                call.assert_not_called()

    def test_stage_upload_requires_valid_create_and_exact_asset(self):
        folder, draft = self._release_files()
        created = dict(draft, assets=[])
        with patch.dict(r.os.environ, GITHUB_JOB="stage"):
            self.assertEqual(r.context(), self.s)
            for change in (dict(id=True), dict(id=17.0), dict(id=10**20), dict(draft=1), dict(draft=False),
                           dict(prerelease=True), dict(tag_name="v9"), dict(target_commitish="a" * 40)):
                with (self.subTest(change=change), patch.object(r, "cli", REAL_CLI),
                      patch.object(subprocess, "run") as call):
                    call.return_value.stdout = r.json.dumps({**created, **change}).encode()
                    with self.assertRaises((ValueError, KeyError)):
                        r.draft(self.s, folder)
                    self.assertEqual(call.call_count, 1)

            def intercept(*args, **kwargs):
                if kwargs.get("stdin"):
                    return REAL_CLI(*args, **kwargs)
                for target, path in ((args[3].replace("/17/", "/18/"), args[-1]),
                                     (args[3], "other/SHA256SUMS"),
                                     (args[3].replace("SHA256SUMS", "other"), str(folder / "other"))):
                    with self.subTest(target=target, path=path), self.assertRaises(ValueError):
                        REAL_CLI(*args[:3], target, *args[4:-1], path)
                raise TimeoutError

            with patch.object(r, "cli", intercept), patch.object(subprocess, "run") as call:
                call.return_value.stdout = r.json.dumps(created).encode()
                with self.assertRaises(TimeoutError):
                    r.draft(self.s, folder)
                with self.assertRaises(ValueError):
                    REAL_CLI("api", "--method", "POST", f"https://uploads.github.com/repos/{r.REPO}/releases/17/assets?name=SHA256SUMS",
                             "-H", "Content-Type: application/octet-stream", "--input", str(folder / "SHA256SUMS"))
                self.assertEqual(call.call_count, 1)

    def test_exact_gate_and_independent_control(self):
        self.assertEqual(r.context(), self.s)
        self.f.pages["pulls/1/reviews"] = []
        with self.assertRaisesRegex(ValueError, "independent approval"):
            r.context()
        # A mutation confined to a synthetic double must invalidate the rejecting control.
        with patch.object(r, "approved", return_value=True):
            with self.assertRaises(AssertionError):
                with self.assertRaises(ValueError):
                    r.context()

    def test_single_faults(self):
        f = self.f
        for obj, key, value in [
            (f.api["branches/main"], "protected", False),
            (f.api["git/ref/heads/main"]["object"], "sha", "a" * 40),
            (f.api["git/ref/" + self.s["ref"][5:]]["object"], "type", "commit"),
            (f.api["git/commits/" + f.tip]["tree"], "sha", "a" * 40),
            (r.os.environ, "GITHUB_REF_PROTECTED", "false"),
            (r.os.environ, "RELEASE_MODE", "signed"),
            (self.run, "run_attempt", 2),
            (self.run, "id", 321),
            (self.run, "check_suite_id", -1),
            (f.pages, self.alerts, [{"id": 123}]),
            (f.api["environments/trueid-stage"], "can_admins_bypass", True),
            (f.api["environments/trueid-publish"]["protection_rules"][0], "prevent_self_review", False),
            (f.api["actions/workflows/2"], "path", "other.yml"),
            (self.runs[1], "conclusion", "failure"),
            (self.jobs[1][0], "conclusion", "skipped"),
            (self.jobs[1][0], "run_attempt", 2),
            (self.jobs[1][0], "run_id", 42),
            (self.checks[0]["app"], "id", 7),
            (self.checks[0]["check_suite"], "id", 999),
            (self.checks[-1]["app"], "slug", "forged"),
            (self.checks[-1], "head_sha", "b" * 40),
        ]:
            with (
                self.subTest(field=key, value=value),
                patch.dict(obj, {key: value}),
                self.assertRaises(ValueError),
            ):
                r.context()
        for collection in (self.jobs[1], self.runs, self.checks):
            first = collection.pop(0)
            with self.assertRaises(ValueError):
                r.context()
            collection.insert(0, first)
        # A successful comparison must never stand in for the main analysis.
        other = self.analyses.pop()
        with self.assertRaisesRegex(ValueError, "CodeQL"):
            r.context()
        self.analyses.append(other)
        self.statuses.append(dict(id=9, state="failure", context="other"))
        with self.assertRaisesRegex(ValueError, "failed commit status"):
            r.context()
        self.api.side_effect = subprocess.CalledProcessError(1, "read")
        with self.assertRaises(subprocess.CalledProcessError):
            r.context()

    def test_mid_check_drift(self):
        reply = self.api.side_effect
        seen = 0

        def drift(path):
            nonlocal seen
            if path == "actions/runs/123":
                seen += 1
                if seen == 2:
                    return {**self.run, "check_suite_id": 321}
            return reply(path)

        self.api.side_effect = drift
        with self.assertRaisesRegex(ValueError, "producer drift"):
            r.context()

    def test_real_review_pagination(self):
        from scripts.release.test_reviews import vote

        reviews = [vote(seq=1)] + [vote(state="COMMENTED", seq=i) for i in range(2, 101)]
        last = vote(21, "COMMENTED", seq=101)
        other = r.list_page.side_effect

        def read(route):
            if route.startswith("pulls/1/reviews?"):
                return (reviews, True) if route.endswith("=1") else ([last], False)
            return other(route)

        r.list_page.side_effect = read
        self.assertEqual(r.context(), self.s)
        last["state"] = "CHANGES_REQUESTED"
        with self.assertRaisesRegex(ValueError, "trusted veto"):
            r.context()

    def test_deployment_boundaries(self):
        with patch.dict(r.os.environ, GITHUB_JOB="stage"):
            self.assertEqual(r.context(), self.s)
            with patch.dict(self.history[0]["user"], id=self.run["actor"]["id"]), self.assertRaises(ValueError):
                r.context()
        with patch.dict(r.os.environ, GITHUB_JOB="publish", DRAFT_ID="21"):
            with self.assertRaises(ValueError):
                r.context()
            self.f.pages["releases"] = [
                dict(id=21, target_commitish=self.f.tip, tag_name=self.s["ref"][10:], draft=True)
            ]
            self.assertEqual(r.context(), self.s)
            self.history.pop()
            with self.assertRaisesRegex(ValueError, "approval"):
                r.context()

    def test_pending_to_green_or_timeout(self):
        c = self.checks[-1]
        c.update(status="queued", conclusion=None)
        self.clock.side_effect = lambda _: c.update(status="completed", conclusion="success")
        self.assertEqual(r.context(), self.s)
        self.clock.assert_called_once_with(2)
        c.update(status="in_progress", conclusion=None)
        with patch("scripts.release.checks.time.monotonic", side_effect=[1, 1, 122]):
            with self.assertRaisesRegex(ValueError, "deadline exceeded: CodeQL"):
                r.context()

    def test_context_deadline_starts_before_first_producer_read(self):
        from types import SimpleNamespace

        from scripts.release import checks

        clock = SimpleNamespace(monotonic=lambda: now)

        def delayed(path):
            nonlocal now
            if path == "branches/main":
                budgets.append(r.read_timeout(360))
                if len(budgets) == 1:
                    now += delay
            return self.api(path)

        with (
            patch.dict(r.os.environ, GITHUB_JOB="stage"),
            patch.object(checks, "time", clock),
            patch.object(r, "time", clock),
            patch.object(r, "api", delayed),
        ):
            for delay in (119, 120, 121):
                with self.subTest(delay=delay), patch.object(checks, "reconcile", wraps=checks.reconcile) as poll:
                    now, budgets = 10, []
                    if delay < 120:
                        self.assertEqual(r.context(), self.s)
                        self.assertIsNotNone(r.WRITE_LEASE.get())
                        self.assertEqual(budgets, [120, 1])
                    else:
                        with self.assertRaisesRegex(ValueError, "deadline exceeded"):
                            r.context()
                        poll.assert_not_called()
                        self.assertIsNone(r.WRITE_LEASE.get())
                        self.assertEqual(budgets, [120])
                    self.assertIsNone(r.READ_DEADLINE.get())

    def test_context_first_producer_read_timeout_clears_deadline_and_lease(self):
        with patch.dict(r.os.environ, GITHUB_JOB="stage"), \
                patch.object(r, "api", side_effect=subprocess.TimeoutExpired("read", 1)) as read:
            with self.assertRaisesRegex(ValueError, "check read timed out: initial evidence"):
                r.context()
        read.assert_called_once_with("branches/main")
        self.assertIsNone(r.READ_DEADLINE.get())
        self.assertIsNone(r.WRITE_LEASE.get())

    def test_context_shares_deadline_with_pr_checks_and_alerts(self):
        from types import SimpleNamespace

        from scripts.release import checks

        pages = r.pages
        clock = SimpleNamespace(monotonic=lambda: now)

        def delayed(path, *args, **kwargs):
            nonlocal now
            if path == "releases":
                now += 40  # Already spent during reconciliation.
            if (path in self.pr_checks if source == "pr" else path == self.alerts) and not budgets:
                budgets.append(r.read_timeout(360))
                now += delay
            return pages(path, *args, **kwargs)

        with (
            patch.dict(r.os.environ, GITHUB_JOB="stage"),
            patch.object(checks, "time", clock),
            patch.object(r, "time", clock),
            patch.object(r, "pages", delayed),
        ):
            for source in ("pr", "alerts"):
                for delay in (79, 80, 81):
                    with self.subTest(source=source, delay=delay):
                        now, budgets = 10, []
                        if delay < 80:
                            self.assertEqual(r.context(), self.s)
                            self.assertIsNotNone(r.WRITE_LEASE.get())
                        else:
                            with self.assertRaisesRegex(ValueError, "deadline exceeded"):
                                r.context()
                            self.assertIsNone(r.WRITE_LEASE.get())
                        self.assertIsNone(r.READ_DEADLINE.get())
                        self.assertEqual(budgets, [80])

    def test_context_final_read_timeout_clears_deadline_and_lease(self):
        pages = r.pages
        attempts = []

        def timeout(path, *args, **kwargs):
            if path == self.alerts:
                attempts.append(path)
                raise subprocess.TimeoutExpired("read", 1)
            return pages(path, *args, **kwargs)

        with patch.dict(r.os.environ, GITHUB_JOB="stage"), patch.object(r, "pages", timeout):
            with self.assertRaisesRegex(ValueError, "check read timed out"):
                r.context()
        self.assertEqual(attempts, [self.alerts])
        self.assertIsNone(r.WRITE_LEASE.get())
        self.assertIsNone(r.READ_DEADLINE.get())

    def test_deadline_bounds_the_read_and_its_result(self):
        from scripts.release import checks

        for first, last, expected_reads in [(119, 180, 1), (10, 121, 2), (121, 121, 1)]:
            now, reads = [0], []

            def poll(*args):
                reads.append(now[0])
                now[0] = first if len(reads) == 1 else last
                return ["CodeQL"] if len(reads) == 1 else []

            self.clock.side_effect = lambda t: now.__setitem__(0, now[0] + t)
            with (
                self.subTest(first=first),
                patch.object(checks.time, "monotonic", side_effect=lambda: now[0]),
                patch.object(checks, "reconcile", side_effect=poll),
            ):
                with self.assertRaisesRegex(ValueError, "deadline exceeded: CodeQL"):
                    checks.wait(self.s, self.run, None)
                self.assertEqual(len(reads), expected_reads)

    def test_deadline_scopes_subprocess_timeouts(self):
        from scripts.release import checks

        def bounded(*args):
            self.assertEqual(r.read_timeout(360), 10)
            raise subprocess.TimeoutExpired("read", 10)

        with (
            patch.object(checks.time, "monotonic", return_value=0),
            patch.object(checks, "reconcile", side_effect=bounded),
        ):
            with self.assertRaisesRegex(ValueError, "check read timed out"):
                checks.wait(self.s, self.run, None, timeout=10)
        self.assertEqual(r.read_timeout(360), 360)

    def test_deadline_bounds_signature_verification(self):
        from types import SimpleNamespace

        from scripts.release import checks, policy

        now = 0
        clock = SimpleNamespace(monotonic=lambda: now)

        def verify(run):
            nonlocal now
            now = elapsed
            return policy.authorize(self.s, run)

        with (
            patch.object(checks, "time", clock),
            patch.object(r, "time", clock),
            patch.object(subprocess, "run", wraps=subprocess.run) as launch,
        ):
            policy.authorize(self.s, self.run)
            self.assertEqual(launch.call_args.kwargs["timeout"], 15)
            for elapsed in (119, 120):
                with self.subTest(elapsed=elapsed):
                    now = 0
                    launch.reset_mock()
                    if elapsed == 119:
                        checks.wait(self.s, self.run, None, verify=verify)
                        launch.assert_called_once()
                        self.assertEqual(launch.call_args.kwargs["timeout"], 1)
                    else:
                        with self.assertRaisesRegex(ValueError, "deadline exceeded during evidence read"):
                            checks.wait(self.s, self.run, None, verify=verify)
                        launch.assert_not_called()
                    self.assertIsNone(r.READ_DEADLINE.get())

    def test_deadline_bounds_git_reads(self):
        from types import SimpleNamespace

        from scripts.release import checks

        now = 0
        clock = SimpleNamespace(monotonic=lambda: now)

        def verify(run):
            nonlocal now
            now = elapsed
            return REAL_GIT("rev-parse", "HEAD")

        with (
            patch.object(checks, "time", clock),
            patch.object(r, "time", clock),
            patch.object(subprocess, "check_output", return_value=self.f.tip + "\n") as launch,
        ):
            self.assertEqual(REAL_GIT("rev-parse", "HEAD"), self.f.tip)
            self.assertIsNone(launch.call_args.kwargs.get("timeout"))
            for elapsed in (119, 120):
                with self.subTest(elapsed=elapsed):
                    now = 0
                    launch.reset_mock()
                    if elapsed == 119:
                        self.assertEqual(checks.wait(self.s, self.run, None, verify=verify), self.f.tip)
                        launch.assert_called_once()
                        self.assertEqual(launch.call_args.kwargs.get("timeout"), 1)
                    else:
                        with self.assertRaisesRegex(ValueError, "deadline exceeded during evidence read"):
                            checks.wait(self.s, self.run, None, verify=verify)
                        launch.assert_not_called()
                    self.assertIsNone(r.READ_DEADLINE.get())

    def test_late_signature_verification_grants_no_lease(self):
        from types import SimpleNamespace

        from scripts.release import checks

        now = 0
        clock = SimpleNamespace(monotonic=lambda: now)
        run = subprocess.run

        def late(*args, **kwargs):
            nonlocal now
            result = run(*args, **kwargs)
            now = 121
            return result

        with (
            patch.dict(r.os.environ, GITHUB_JOB="stage"),
            patch.object(checks, "time", clock),
            patch.object(r, "time", clock),
            patch.object(subprocess, "run", side_effect=late),
        ):
            with self.assertRaisesRegex(ValueError, "deadline exceeded: final verification"):
                r.context()
        self.assertIsNone(r.WRITE_LEASE.get())
        self.assertIsNone(r.READ_DEADLINE.get())

    def test_public_status_identity(self):
        with patch.object(r, "anonymous", return_value=dict(sha="0" * 40, total_count=0, statuses=[])):
            with self.assertRaisesRegex(ValueError, "status identity"):
                r.context()

    def test_late_failure_and_misleading_duplicate(self):
        for i in range(120):
            self.checks.append(dict(self.checks[0], name=f"other {i}", id=9000 + i))
        self.assertEqual(r.context(), self.s)
        for conclusion in ("skipped", "failure", "cancelled", None):
            with patch.dict(self.checks[-1], conclusion=conclusion), self.assertRaises(ValueError):
                r.context()
        for name in ("CodeQL", self.checks[0]["name"]):
            with patch.dict(self.checks[-1], name=name), self.assertRaises(ValueError):
                r.context()

    def test_historical_refusal_only(self):
        past = dict(producer(self.s), id=122, check_suite_id=987, conclusion="failure")
        self.runs.append(past)
        self.jobs[122] = producer_jobs(dict(self.s, run="122"))
        for j in self.jobs[122]:
            if j["name"] == "gate":
                j.update(conclusion="failure")
            elif j["name"] != "dispatch":
                j.update(conclusion="skipped", steps=[])
            self.checks.append(
                dict(
                    id=j["id"],
                    status="completed",
                    conclusion=j["conclusion"],
                    app=dict(id=15368, slug="github-actions"),
                    name=j["name"],
                    head_sha=self.f.tip,
                    check_suite=dict(id=987),
                )
            )
        from scripts.release import test_policy

        with self.assertRaisesRegex(ValueError, "signature"):
            r.context()  # A previous dispatch invalidates the signed run history.
        test_policy.issue(self)
        self.assertEqual(r.context(), self.s)
        for row, key, value in [
            (past, "status", "in_progress"),
            (past, "run_attempt", 2),
            (past, "workflow_id", 666),
            (self.jobs[122][-1], "conclusion", "failure"),
            (self.checks[-1], "conclusion", "failure"),
            (self.f.pages, "releases", [dict(id=1, tag_name=self.s["ref"][10:])]),
        ]:
            with self.subTest(field=key), patch.dict(row, {key: value}), self.assertRaises(ValueError):
                r.context()
