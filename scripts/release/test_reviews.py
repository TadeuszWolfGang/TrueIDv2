"""Synthetic GitHub and Git reads for release-range and reviewer tests. No network."""

import contextlib
import copy
import io
import os
import unittest
from unittest.mock import patch

from scripts.release import release as r


BASE = "a7126bb7d68a1e8c2a3561e4671e4551e98be664"


def actor(uid):
    return dict(id=uid, type="User", login=f"fixture-{uid}")


def vote(uid=20, state="APPROVED", head="2" * 40, seq=1):
    return dict(
        id=seq,
        state=state,
        user=actor(uid),
        author_association="COLLABORATOR",
        commit_id=head,
        submitted_at=f"2026-03-01T10:{seq // 60:02}:{seq % 60:02}Z",
    )


class Fixture:
    """Identity evidence for one or two consecutive two-parent integrations."""

    def __init__(self, count=1):
        self.env = {"TRUEID_V082_REVIEWER_IDS": "20,21"}
        rule = dict(
            type="pull_request",
            parameters=dict(required_approving_review_count=1, dismiss_stale_reviews_on_push=True),
        )
        self.pages = {
            "rules/branches/main": [
                dict(rule, ruleset_id=44, ruleset_source_type="Repository", ruleset_source=r.REPO)
            ],
        }
        self.api = {
            "rulesets/44": dict(
                id=44,
                source_type="Repository",
                source=r.REPO,
                target="branch",
                enforcement="active",
                rules=[copy.deepcopy(rule)],
                bypass_actors=[],
            ),
            "git/ref/tags/v0.8.1": dict(ref="refs/tags/v0.8.1", object=dict(sha=BASE, type="commit")),
        }
        self.git = {
            ("rev-parse", "--is-shallow-repository"): "false",
            ("rev-parse", "--verify", "refs/tags/v0.8.1^{commit}"): BASE,
            ("rev-parse", "--verify", "refs/tags/v0.8.1"): BASE,
        }
        prior, history = BASE, []
        for n in range(1, count + 1):
            head, self.tip, self.tree = (str(i) * 40 for i in range(3 * n - 1, 3 * n + 2))
            history.append(f"{self.tip} {prior} {head}")
            repo = dict(id=1152658244, full_name=r.REPO)
            pr = dict(
                id=900 + n,
                number=n,
                merged_at="2026-03-01T12:00:00Z",
                created_at="2026-03-01T09:00:00Z",
                merged=True,
                state="closed",
                user=actor(10),
                base=dict(ref="main", sha=prior, repo=repo),
                head=dict(ref="feature", sha=head, repo=repo.copy()),
                merge_commit_sha=self.tip,
                commits=1,
            )
            self.api[f"pulls/{n}"] = pr
            self.pages[f"commits/{self.tip}/pulls"] = [copy.deepcopy(pr)]
            self.pages[f"pulls/{n}/commits"] = [
                dict(sha=head, author=actor(10), committer=actor(11), commit={"message": "fix"})
            ]
            self.pages[f"pulls/{n}/reviews"] = [vote(head=head)]
            self.git["merge-base", prior, head] = prior
            self.git["rev-list", f"{prior}..{head}"] = head
            self.git["rev-parse", f"{head}^{{tree}}"] = self.tree
            self.git["rev-parse", f"{self.tip}^{{tree}}"] = self.tree
            prior = self.tip
        self.api["git/ref/heads/main"] = dict(ref="refs/heads/main", object=dict(sha=self.tip, type="commit"))
        self.range = ("rev-list", "--first-parent", "--reverse", "--parents", f"{BASE}..{self.tip}")
        self.git[self.range] = "\n".join(history)

    @contextlib.contextmanager
    def reads(self):
        def api(path):
            return self.api[path]

        with (
            patch.dict(os.environ, self.env),
            patch.object(r, "version", return_value="0.8.2"),
            patch.object(r, "git", side_effect=lambda *args: self.git[args]),
            patch.object(r, "api", side_effect=api),
            patch.object(r, "pages", side_effect=self.pages.__getitem__),
        ):
            yield

    def coverage(self):
        from scripts.release import reviews

        with self.reads():
            reviews.coverage(self.tip, self.tree)

    def approved(self):
        with self.reads():
            return r.approved(self.api["pulls/1"], self.tip)


class ReleaseCoverageTests(unittest.TestCase):
    def test_one_or_two_approved_integrations(self):
        Fixture().coverage()
        Fixture(2).coverage()

    def test_one_approval_covers_multiple_feature_commits(self):
        f = Fixture()
        branch = "2" * 40
        f.api["pulls/1"]["commits"] = 2
        f.git["rev-list", f"{BASE}..{branch}"] = branch + "\n" + "6" * 40
        f.pages["pulls/1/commits"].insert(
            0, dict(sha="6" * 40, author=actor(12), committer=actor(13), commit={"message": "first"})
        )
        f.coverage()
        f.pages["pulls/1/commits"][0]["author"] = actor(20)
        with self.assertRaisesRegex(ValueError, "independent approval"):
            f.coverage()

    def test_only_latest_integration_approved(self):
        f = Fixture(2)
        f.pages["pulls/1/reviews"] = []
        with self.assertRaisesRegex(ValueError, "independent approval"):
            f.coverage()

    def test_no_direct_push_squash_octopus_or_detached_range(self):
        for parents in ((BASE,), (BASE, "2" * 40, "5" * 40), ("7" * 40, "2" * 40), ()):
            f = Fixture()
            f.git[f.range] = " ".join((f.tip, *parents))
            with self.subTest(parents=parents), self.assertRaises(ValueError):
                f.coverage()

    def test_history_and_tag_binding(self):
        for key, wrong in (
            (("rev-parse", "--is-shallow-repository"), "true"),
            (("rev-parse", "--verify", "refs/tags/v0.8.1^{commit}"), "8" * 40),
            (("merge-base", BASE, "2" * 40), "8" * 40),
            (("rev-parse", "2" * 40 + "^{tree}"), "8" * 40),
            (("rev-parse", "3" * 40 + "^{tree}"), "8" * 40),
            (Fixture().range, ""),
        ):
            f = Fixture()
            f.git[key] = wrong
            with self.subTest(key=key), self.assertRaises(ValueError):
                f.coverage()
        f = Fixture()
        f.api["git/ref/tags/v0.8.1"]["object"]["sha"] = "9" * 40
        with self.assertRaises(ValueError):
            f.coverage()

    def test_no_ambiguous_mismatched_or_missing_pr(self):
        for count in (0, 2):
            f = Fixture()
            f.pages[f"commits/{f.tip}/pulls"] *= count
            with self.subTest(count=count), self.assertRaises(ValueError):
                f.coverage()
        for field, attr, wrong in (
            ("base", "sha", "1" * 40),
            ("base", "ref", "other"),
            ("head", "sha", "1" * 40),
            ("head", "repo", dict(id=999, full_name=r.REPO)),
            ("base", "repo", dict(id=1152658244, full_name="other/repo")),
            ("", "merged", False),
            ("", "merge_commit_sha", "1" * 40),
            ("", "state", "open"),
        ):
            f = Fixture()
            for p in (f.api["pulls/1"], *f.pages[f"commits/{f.tip}/pulls"]):
                (p[field] if field else p)[attr] = wrong
            with self.subTest(field=field, attr=attr), self.assertRaises(ValueError):
                f.coverage()

    def test_incomplete_or_unattributed_feature_history(self):
        for bad in ("commits", "author", "committer", "coauthor", "sha"):
            f = Fixture()
            rows = f.pages["pulls/1/commits"]
            if bad == "commits":
                rows.clear()
            elif bad == "coauthor":
                rows[0]["commit"]["message"] += "\n\nCo-authored-by: anonymous"
            else:
                rows[0][bad] = "7" * 40 if bad == "sha" else None
            with self.subTest(case=bad), self.assertRaises(ValueError):
                f.coverage()

    def test_protected_alone_and_redacted_policy_are_not_evidence(self):
        for bad in ("absent", "dismiss", "count", "redacted", "bypass", "enforcement", "rules", "missing"):
            f = Fixture()
            rule = f.api["rulesets/44"]
            active = f.pages["rules/branches/main"]
            if bad == "absent":
                active.clear()
            elif bad == "dismiss":
                active[0]["parameters"]["dismiss_stale_reviews_on_push"] = False
            elif bad == "count":
                active[0]["parameters"]["required_approving_review_count"] = 0
            elif bad == "redacted":
                del rule["bypass_actors"]
            elif bad == "bypass":
                rule["bypass_actors"] = [dict(actor_type="RepositoryRole")]
            elif bad == "enforcement":
                rule["enforcement"] = "evaluate"
            elif bad == "rules":
                rule["rules"] = []
            elif bad == "missing":
                f.env["TRUEID_V082_REVIEWER_IDS"] = ""
            with self.subTest(case=bad), self.assertRaises(ValueError):
                f.coverage()

    def test_more_than_one_required_reviewer(self):
        f = Fixture()
        for rule in (f.pages["rules/branches/main"][0], f.api["rulesets/44"]["rules"][0]):
            rule["parameters"]["required_approving_review_count"] = 2
        f.pages["pulls/1/reviews"].append(vote(seq=3))
        with self.assertRaises(ValueError):
            f.coverage()
        f.pages["pulls/1/reviews"].append(vote(21, seq=4))
        f.coverage()

    def test_drift_inside_check(self):
        from scripts.release import reviews

        f = Fixture()
        seen = set()

        def drift(path):
            value = copy.deepcopy(f.api[path])
            if path in seen and path == "git/ref/heads/main":
                value["object"]["sha"] = "7" * 40
            seen.add(path)
            return value

        with f.reads(), patch.object(r, "api", side_effect=drift), self.assertRaises(ValueError):
            reviews.coverage(f.tip, f.tree)


class VoteTests(unittest.TestCase):
    def test_stable_id_and_untrusted_feedback(self):
        f = Fixture()
        self.assertTrue(f.approved())
        outsider = vote(89, "CHANGES_REQUESTED", seq=2)
        outsider["author_association"] = "NONE"
        f.pages["pulls/1/reviews"].append(outsider)
        with contextlib.redirect_stderr(io.StringIO()) as triage:
            self.assertTrue(f.approved())
        self.assertIn("triage", triage.getvalue())
        # An authorized user's login can change. One unresolved veto still applies.
        request = vote(20, "CHANGES_REQUESTED", seq=3)
        request["user"]["login"] = "renamed"
        f.pages["pulls/1/reviews"].extend([request, vote(21, seq=4)])
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertFalse(f.approved())

    def test_approval_is_independent_and_exact(self):
        for bad in ("author", "committer", "bot", "outsider", "stale", "dismissed", "comment"):
            f = Fixture()
            v = f.pages["pulls/1/reviews"][0]
            if bad == "author":
                f.api["pulls/1"]["user"] = actor(20)
            elif bad == "committer":
                f.pages["pulls/1/commits"][0]["committer"] = actor(20)
            elif bad == "bot":
                v["user"] = dict(actor(30), type="Bot")
            elif bad == "outsider":
                v["user"] = actor(30)
            elif bad == "stale":
                v["commit_id"] = "1" * 40
            else:
                v["state"] = "DISMISSED" if bad == "dismissed" else "COMMENTED"
            with self.subTest(bad=bad):
                self.assertFalse(f.approved())

    def test_reject_ambiguous_identity_post_merge_vote_and_duplicate(self):
        for bad in ("missing", "ambiguous", "duplicate", "post", "same", "unknown", "bad-roster"):
            f = Fixture()
            rows = f.pages["pulls/1/reviews"]
            if bad == "missing":
                rows[0]["user"] = None
            elif bad == "ambiguous":
                rows[0]["user"]["type"] = "Bot"
            elif bad == "duplicate":
                rows.append(rows[0].copy())
            elif bad in ("post", "same"):
                rows[0]["submitted_at"] = "2026-03-01T12:00:0" + ("1Z" if bad == "post" else "0Z")
            elif bad == "unknown":
                rows[0]["state"] = "UNKNOWN"
            elif bad == "bad-roster":
                f.env["TRUEID_V082_REVIEWER_IDS"] = "20,20"
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                f.approved()

    def test_dismissal_comments_and_unresolved_trusted_decisions(self):
        f = Fixture()
        history = f.pages["pulls/1/reviews"]
        history.append(vote(20, "COMMENTED", seq=2))
        self.assertTrue(f.approved())
        history.append(vote(20, "DISMISSED", seq=3))
        self.assertFalse(f.approved())
        history.append(vote(21, seq=4))
        history.append(vote(20, "CHANGES_REQUESTED", head="1" * 40, seq=5))
        history.append(vote(20, "COMMENTED", seq=6))
        history.append(vote(20, "DISMISSED", seq=7))
        self.assertFalse(f.approved())
        history.insert(0, vote(20, seq=8))
        self.assertTrue(f.approved())

    def test_ambiguous_decision_order(self):
        f = Fixture()
        votes = f.pages["pulls/1/reviews"]
        votes.append(dict(vote(20, "CHANGES_REQUESTED", seq=2), submitted_at=votes[0]["submitted_at"]))
        with self.assertRaisesRegex(ValueError, "ambiguous simultaneous"):
            f.approved()

    def test_decision_changed_on_second_read(self):
        f = Fixture()
        seen = set()

        def pages(path):
            rows = f.pages[path]
            if path in seen and path.endswith("/reviews"):
                return rows + [vote(21, "CHANGES_REQUESTED", seq=13)]
            seen.add(path)
            return rows

        with (
            f.reads(),
            patch.object(r, "pages", side_effect=pages),
            self.assertRaisesRegex(ValueError, "review history drift"),
        ):
            r.approved(f.api["pulls/1"], f.tip)

    def test_blocking_vote_on_last_page(self):
        f = Fixture()
        history = f.pages["pulls/1/reviews"]
        history.extend(vote(20, "COMMENTED", seq=k) for k in range(2, 101))
        history.append(vote(21, "CHANGES_REQUESTED", seq=101))
        self.assertFalse(f.approved())
