"""Fail-closed review evidence for the v0.8.1..v0.8.2 first-parent range."""

import datetime as dt
import os
import re
import sys

from scripts.release import release as r


CYCLE = "0.8.2"
BASE = r.BASELINE
BASE_REF = "refs/tags/v0.8.1"


def _id(value):
    r.require(type(value) is int and value > 0, "missing or ambiguous GitHub identity")
    return value


def _actor(user):
    r.require(isinstance(user, dict) and user.get("type") in ("User", "Bot"), "unattributed change")
    return _id(user.get("id"))


def _policy(signed=None):
    """Require explicit owner evidence for any permission-redacted field, on the same ruleset version."""
    from scripts.release import policy

    rules = r.pages("rules/branches/main")
    if signed is None:
        policy._main_reviews(rules, collecting=True)
    else:
        branch, status, _ = policy._main_controls(rules, collecting=False)
        r.require(policy._main_projection(branch, status) == signed, "signed main rules changed")
    active = [rule for rule in rules if rule["type"] == "pull_request"]
    minimum = max(rule["parameters"]["required_approving_review_count"] for rule in active)
    return minimum, policy.canonical(active)


def _refs(tip):
    main = r.api("git/ref/heads/main")
    tag = r.api("git/ref/tags/v0.8.1")
    r.require(
        main["ref"] == "refs/heads/main"
        and main["object"]["type"] == "commit"
        and main["object"]["sha"] == tip
        and tag["ref"] == BASE_REF
        and tag["object"]["sha"] == r.git("rev-parse", "--verify", BASE_REF)
        and r.peel(tag["object"], lambda sha: r.api("git/tags/" + sha)) == BASE,
        "release mainline or pinned baseline drift",
    )


def _integration(pr, base, head, merge):
    for side in (pr["base"], pr["head"]):
        repo = side["repo"]
        r.require(
            repo and repo["id"] == r.REPO_ID and repo["full_name"] == r.REPO,
            "wrong PR repository",
        )
    r.require(
        pr["base"]["ref"] == "main"
        and pr["base"]["sha"] == base
        and pr["head"]["sha"] == head
        and pr["state"] == "closed"
        and pr["merged_at"]
        and pr["merge_commit_sha"] == merge,
        "PR does not match integration",
    )


def coverage(tip, tree, *, signed=None):
    """Only conventional merges of an up-to-date branch with an identical reviewed tree."""
    r.require(
        r.version() == CYCLE
        and r.git("rev-parse", "--is-shallow-repository") == "false"
        and r.git("rev-parse", "--verify", BASE_REF + "^{commit}") == BASE
        and r.git("rev-parse", tip + "^{tree}") == tree,
        "missing release history, moved baseline or wrong release tree",
    )
    _refs(tip)
    minimum, rules = _policy(signed)
    previous = BASE
    reviewed = []
    history = r.git("rev-list", "--first-parent", "--reverse", "--parents", BASE + ".." + tip)
    r.require(history, "no integrations since trusted baseline")
    for line in history.splitlines():
        parents = line.split()
        r.require(len(parents) == 3 and parents[1] == previous, "unsupported mainline integration")
        merge, base, head = parents
        r.require(
            r.git("merge-base", base, head) == base
            and r.git("rev-parse", merge + "^{tree}") == r.git("rev-parse", head + "^{tree}"),
            "outdated branch or unreviewed merge changes",
        )
        route = f"commits/{merge}/pulls"
        rows = r.pages(route)
        r.require(len(rows) == 1, "missing or ambiguous associated PR")
        ref = rows[0]
        _integration(ref, base, head, merge)
        number = _id(ref.get("number"))
        pr = r.api(f"pulls/{number}")
        _integration(pr, base, head, merge)
        r.require(
            pr["merged"] is True
            and _id(pr.get("number")) == number
            and _id(pr.get("id")) == _id(ref.get("id"))
            and isinstance(pr["head"].get("ref"), str)
            and pr["head"]["ref"]
            and pr["head"]["ref"] == ref["head"].get("ref")
            and all(type(p[side]["repo"]["id"]) is int for p in (ref, pr) for side in ("head", "base"))
            and pr["merged_at"] == ref["merged_at"]
            and _actor(pr["user"]) == _actor(ref["user"]),
            "PR identity mismatch for CodeQL comparison",
        )
        r.require(r.approved(pr, merge, minimum), "missing independent approval or unresolved trusted veto")
        r.require(r.api(f"pulls/{number}") == pr and r.pages(route) == rows, "PR drift during review")
        reviewed.append(pr)
        previous = merge
    r.require(previous == tip and _policy(signed) == (minimum, rules), "release range or rule drift")
    _refs(tip)
    return reviewed


def _contributors(pr):
    # The PR API caps the commit list. Cross-check the full set against the local DAG.
    base, head = pr["base"]["sha"], pr["head"]["sha"]
    expected = r.git("rev-list", base + ".." + head).splitlines()
    commits = r.pages(f"pulls/{pr['number']}/commits")
    r.require(
        head in expected
        and len(commits) == _id(pr["commits"]) == len(expected)
        and {c["sha"] for c in commits} == set(expected),
        "incomplete PR contributor history",
    )
    contributors = {_actor(pr["user"])}
    for c in commits:
        r.require(
            not re.search(r"(?im)^\s*co-authored-by\s*:", c["commit"]["message"]),
            "unresolved co-author identity",
        )
        contributors.update((_actor(c["author"]), _actor(c["committer"])))
    r.require(r.pages(f"pulls/{pr['number']}/commits") == commits, "contributor identity drift")
    return contributors


def _timestamp(value):
    r.require(isinstance(value, str) and value.endswith("Z"), "missing UTC decision timestamp")
    return dt.datetime.fromisoformat(value)


def roster():
    raw = os.environ.get("TRUEID_V082_REVIEWER_IDS", "")
    r.require(re.fullmatch(r"[1-9][0-9]*(?:,[1-9][0-9]*)*", raw), "no verified human review roster")
    roster = set(map(int, raw.split(",")))
    r.require(len(roster) == len(raw.split(",")), "duplicate reviewer ID")
    return roster


def approved(pr, tip, minimum):
    """Use one exhaustive, owner-verified roster for approvals and change requests."""
    r.require(pr["merge_commit_sha"] == tip and pr["merged"] is True, "wrong review target")
    roster_ids = roster()
    eligible = roster_ids - _contributors(pr)
    start, end = _timestamp(pr["created_at"]), _timestamp(pr["merged_at"])
    route = f"pulls/{pr['number']}/reviews"
    rows = r.pages(route)
    ids = {_id(v["id"]) for v in rows}
    r.require(len(ids) == len(rows), "duplicate review")
    approvals, vetoes, moments = set(), set(), set()
    for v in sorted(rows, key=lambda x: (_timestamp(x["submitted_at"]), x["id"])):
        uid = _actor(v["user"])
        state = v["state"]
        r.require(uid not in roster_ids or v["user"]["type"] == "User", "invalid human review roster")
        if state == "COMMENTED":
            continue
        r.require(state in ("CHANGES_REQUESTED", "DISMISSED", "APPROVED"), "unknown review state")
        if uid not in eligible:
            if state == "CHANGES_REQUESTED":
                print(f"PR #{pr['number']} has non-voting feedback for triage", file=sys.stderr)
            continue
        submitted = _timestamp(v["submitted_at"])
        r.require(start <= submitted < end, "decision outside pre-merge window")
        # A GitHub review may have been opened as a draft before another decision.
        # Sorting by ID alone cannot disambiguate conflicting same-second submissions.
        r.require((uid, submitted) not in moments, "ambiguous simultaneous decisions")
        moments.add((uid, submitted))
        approvals.discard(uid)
        if state == "CHANGES_REQUESTED":
            vetoes.add(uid)
        elif state == "APPROVED" and v["commit_id"] == pr["head"]["sha"]:
            approvals.add(uid)
            vetoes.discard(uid)
        # A comment or unrelated dismissal cannot clear an outstanding request.
    r.require(r.pages(route) == rows, "review history drift")
    return len(approvals) >= _id(minimum) and not vetoes
