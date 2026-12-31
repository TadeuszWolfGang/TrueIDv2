"""Direct release decisions with synthetic, attempt-specific GitHub responses only."""

import copy
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

from scripts.release import rehearse, release as r
from scripts.release.test_release import fixture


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
        self.assertEqual(re.findall(r"^  ([a-z_]+):$", trigger, re.M), ["workflow_dispatch"])
        parts = re.split(r"^  ([a-z0-9-]+):\n", jobs, flags=re.M)
        names = set()
        for name, body in zip(parts[1::2], parts[2::2], strict=True):
            names.add(name)
            grants = sorted(re.findall(r"^      ([\w-]+): write$", body, re.M))
            expected = []
            if name in ("proof-msvc", "proof-mingw"):
                expected = ["attestations", "id-token"]
                self.assertEqual(body.count("uses: actions/attest@"), 2)
            if name in ("stage", "publish"):
                expected = ["contents"]
                self.assertIn("environment: trueid-" + name, body)
            self.assertEqual(grants, expected)
        from scripts.release.checks import PRODUCER

        self.assertEqual(names, PRODUCER)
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
                        reviewers=[dict(type="User", reviewer=dict(id=i + 4))],
                    )
                ],
            )
            self.history.append(dict(environments=[env], state="approved", user=dict(id=i + 4, type="User")))

        def reply(route):
            path, _, page = route.rpartition("per_page=100&page=")
            if not path:
                return f.api[route]
            path = path[:-1]
            if path == "actions/runs?head_sha=" + f.tip:
                rows, key = self.runs, "workflow_runs"
            elif path == "commits/" + f.tip + "/check-runs?filter=all":
                rows, key = self.checks, "check_runs"
            elif path.endswith("/artifacts"):
                rows, key = [], "artifacts"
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
        self.clock = self.enterContext(patch.object(checks.time, "sleep", side_effect=AssertionError))
        self.enterContext(patch.dict(r.os.environ, f.env, clear=True))
        text = Path.read_text

        def dated(path, *args, **kwargs):
            if path.name == "CHANGELOG.md":
                return f"## [{r.version()}] — 2026-01-03"
            return text(path, *args, **kwargs)

        self.enterContext(patch.object(Path, "read_text", dated))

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
        other = self.checks.pop()
        with self.assertRaisesRegex(ValueError, "CodeQL"):
            r.context()
        self.checks.append(other)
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
            with patch.dict(self.history[0]["user"], id=1), self.assertRaises(ValueError):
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
