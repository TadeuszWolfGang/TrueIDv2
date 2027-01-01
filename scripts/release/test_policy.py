"""Synthetic owner evidence; only disposable local SSH test keys, never product signing."""

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts.release import release as r


def ephemeral(key):
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", str(key)],
                   stdin=subprocess.DEVNULL, check=True, timeout=15)
    return key


def http_date(unix):
    moment = dt.datetime.fromtimestamp(unix, dt.timezone.utc)
    weekday = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")[moment.weekday()]
    month = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")[moment.month - 1]
    return (
        f"{weekday}, {moment.day:02d} {month} {moment.year:04d} "
        f"{moment.hour:02d}:{moment.minute:02d}:{moment.second:02d} GMT"
    )


def environment_controls(case):
    from scripts.release import policy

    payload = {}
    for name in policy.ENVS:
        env = case.f.api["environments/" + name]
        payload[name] = {"can_admins_bypass": False, "id": env["id"], "updated_at": env["updated_at"]}
    path = case.tmp / "environment-controls.json"
    path.write_bytes((json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8"))
    case.controls = path
    return path


def github_http(case):
    body = json.dumps(
        {"full_name": r.REPO, "id": r.REPO_ID, "owner": {"id": 202495824}, "visibility": "public"},
        sort_keys=True, separators=(",", ":"),
    ).encode("ascii")
    return (
        b"HTTP/2 200\nDate: " + case.http_date.encode("ascii") + b"\n"
        b"X-GitHub-Request-Id: fixture-clock\n\n" + body
    )


def operator(case):
    from scripts.release import policy

    case.addCleanup(r.WRITE_LEASE.reset, r.WRITE_LEASE.set(None))
    case.tmp = Path(case.enterContext(tempfile.TemporaryDirectory()))
    case.key = ephemeral(case.tmp / "owner")
    stamp = "2026-03-01T14:00:00Z"
    case.issued = int(dt.datetime.fromisoformat(stamp).timestamp())
    case.real_now = policy.now
    case.http_date = http_date(case.issued)
    case.enterContext(patch.object(policy, "now", return_value=case.issued))
    case.run.update(actor=dict(type="User", id=policy.OWNER), created_at=stamp)
    case.f.api["rulesets/44"].update(updated_at=stamp, conditions={"ref_name": {"include": ["~DEFAULT_BRANCH"]}})
    checks = dict(required_status_checks=[dict(context="release-contracts", integration_id=15368)],
                  strict_required_status_checks_policy=True)
    case.f.api["rulesets/60"] = dict(
        id=60, source_type="Repository", source=r.REPO, target="branch", enforcement="active",
        updated_at=stamp, bypass_actors=[], rules=[dict(type="required_status_checks", parameters=checks)],
    )
    case.f.pages["rules/branches/main"].append(dict(
        type="required_status_checks", ruleset_id=60, ruleset_source_type="Repository",
        ruleset_source=r.REPO, parameters=checks,
    ))
    case.f.pages[policy.TAGS] = []
    for rid, kinds in ((51, ["creation"]), (52, ["update", "deletion"])):
        row = dict(id=rid, source_type="Repository", source=r.REPO, target="tag", enforcement="active")
        case.f.pages[policy.TAGS].append(row)
        case.f.api[f"rulesets/{rid}"] = dict(
            row, updated_at=stamp, rules=[{"type": kind} for kind in kinds],
            conditions={"ref_name": {"include": ["refs/tags/v*"], "exclude": []}},
            bypass_actors=[{"actor_type": "RepositoryRole", "actor_id": 5}] if rid == 51 else [],
        )
    for name, policy_id in zip(policy.ENVS, (701, 702)):
        case.f.api["environments/" + name].update(
            updated_at=stamp, deployment_branch_policy=dict(protected_branches=False, custom_branch_policies=True)
        )
        case.f.pages[f"environments/{name}/deployment-branch-policies"] = [
            dict(id=policy_id, name="v*", type="tag")
        ]
    environment_controls(case)
    case.signers = [dict(id=41, key=case.key.with_suffix(".pub").read_text().strip())]

    def commands(*args, **kwargs):
        if args == ("version",):
            return ("gh version " + r.GH).encode()
        if args in (("api", "users/TadeuszWolfGang"), ("api", "user")):
            return {"id": policy.OWNER, "type": "User"}
        if args == ("api", "users/TadeuszWolfGang/ssh_signing_keys?per_page=100"):
            return case.signers
        if args == ("api", "--include", "-H", "Cache-Control: no-cache", "repos/" + r.REPO) and kwargs.get("json_output") is False:
            return github_http(case)
        if args == ("api", "repos/" + r.REPO):
            return dict(id=r.REPO_ID, full_name=r.REPO, owner=dict(id=policy.OWNER), visibility="public")
        raise AssertionError(args)

    case.enterContext(patch.object(r.cli, "side_effect", commands))
    issue(case)


def issue(case, key=None):
    from scripts.release import policy

    data, _, _ = policy.statement(
        case.s, case.issued, 41, collecting=True, exclude_run=case.run["id"],
        controls=case.controls, manual=True,
    )
    signed = subprocess.run(
        ["ssh-keygen", "-Y", "sign", "-f", str(key or case.key), "-n", policy.NAMESPACE],
        input=data, capture_output=True, check=True, timeout=15,
    )
    os.environ["TRUEID_POLICY"] = policy.pack(data, signed.stdout)


class PolicyContract(unittest.TestCase):
    def test_prepare_cli_requires_manual_confirmation_and_controls_file(self):
        import io
        from scripts.release import policy

        for argv in (
            ["policy", "prepare", "--key-id", "41"],
            ["policy", "prepare", "--key-id", "41", "--confirm-manual-controls"],
            ["policy", "prepare", "--key-id", "41", "--environment-controls", "controls.json"],
        ):
            with self.subTest(argv=argv), patch.object(sys, "argv", argv), patch.object(sys, "stderr", io.StringIO()):
                with self.assertRaises(SystemExit) as exit_status:
                    policy.main()
                self.assertEqual(exit_status.exception.code, 2)
                self.assertIn("required", sys.stderr.getvalue())

    def test_environment_controls_ignore_windows_default_newline(self):
        from types import SimpleNamespace
        from scripts.release import policy

        write_text = Path.write_text

        def windows_write_text(path, data, encoding=None, errors=None, newline=None):
            return write_text(path, data, encoding=encoding, errors=errors,
                              newline="\r\n" if newline is None else newline)

        valid = {
            name: {"id": index, "updated_at": "2026-03-01T14:00:00Z", "can_admins_bypass": False}
            for index, name in enumerate(policy.ENVS, 1)
        }
        api = {"environments/" + name: row for name, row in valid.items()}
        with tempfile.TemporaryDirectory() as tmp:
            case = SimpleNamespace(tmp=Path(tmp), f=SimpleNamespace(api=api))
            with patch.object(Path, "write_text", windows_write_text):
                path = environment_controls(case)
            raw = path.read_bytes()
            self.assertNotIn(b"\r", raw)
            self.assertTrue(raw.endswith(b"\n"))
            self.assertEqual(policy._load_controls(path), valid)
            path.write_bytes(raw[:-1] + b"\r\n")
            with self.assertRaises(ValueError):
                policy._load_controls(path)

    def test_environment_controls_reject_implicit_or_loose_json(self):
        from scripts.release import policy

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "controls.json"
            valid = {
                "trueid-publish": {"can_admins_bypass": False, "id": 2, "updated_at": "2026-03-01T14:00:00Z"},
                "trueid-stage": {"can_admins_bypass": False, "id": 1, "updated_at": "2026-03-01T14:00:00Z"},
            }
            path.write_bytes((json.dumps(valid) + "\n").encode("utf-8"))
            loaded = policy._load_controls(path)
            self.assertIs(loaded["trueid-stage"]["can_admins_bypass"], False)
            samples = [
                valid["trueid-stage"],
                {**valid, "other": {}},
                {"trueid-stage": {**valid["trueid-stage"], "can_admins_bypass": True},
                 "trueid-publish": valid["trueid-publish"]},
                {"trueid-stage": {**valid["trueid-stage"], "can_admins_bypass": None},
                 "trueid-publish": valid["trueid-publish"]},
                {"trueid-stage": {"id": 1, "updated_at": "2026-03-01T14:00:00Z"},
                 "trueid-publish": valid["trueid-publish"]},
                "{\n" + json.dumps(valid) + "\n",
            ]
            for body in samples:
                with self.subTest(body=body if isinstance(body, str) else sorted(body)):
                    path.write_bytes((body if isinstance(body, str) else json.dumps(body) + "\n").encode("utf-8"))
                    with self.assertRaises(ValueError):
                        policy._load_controls(path)
            path.write_bytes(
                b'{"trueid-stage": {"id": 1, "id": 2, "updated_at": "2026-03-01T14:00:00Z", '
                b'"can_admins_bypass": false}, "trueid-publish": {"id": 2, "updated_at": '
                b'"2026-03-01T14:00:00Z", "can_admins_bypass": false}}\n'
            )
            with self.assertRaises(ValueError):
                policy._load_controls(path)

    def test_github_date_rejects_stale_or_unauthenticated_headers(self):
        from scripts.release import policy

        repo = json.dumps(
            {"full_name": r.REPO, "id": r.REPO_ID, "owner": {"id": policy.OWNER}, "visibility": "public"},
            separators=(",", ":"),
        ).encode("ascii")
        good_date = http_date(1_700_000_000)

        def response(date=good_date, status=b"HTTP/2 200", extra=b"", elapsed=(0.0, 0.0)):
            body = (
                status + b"\nDate: " + date.encode("ascii") + extra + b"\n"
                b"X-GitHub-Request-Id: ABC:1\n\n" + repo
            )
            ticks = iter(elapsed)

            def mono():
                return next(ticks)

            return body, mono

        policy._BASIS = None
        body, _mono = response(elapsed=(0.0, 0.0, 0.0, 0.0))
        ticks = iter((0.0, 0.0, 0.0, 0.0))
        with patch.object(r, "cli", return_value=body), patch.object(policy.time, "monotonic", side_effect=lambda: next(ticks)):
            policy._github_time_source()
            self.assertEqual(policy.now(), 1_700_000_000 + 1)
        bad = [
            response(date="Mon, 01 Mar 2026 14:00:00 GMT"),
            response(extra=b"\nDate: " + good_date.encode("ascii")),
            response(extra=b"\nAge: 0"),
            response(status=b"HTTP/2 203"),
            response(elapsed=(0.0, 30.1)),
            response(extra=b"\nX-GitHub-Request-Id: second"),
        ]
        for sample in bad:
            body, mono = sample
            with patch.object(r, "cli", return_value=body), patch.object(policy.time, "monotonic", side_effect=mono):
                with self.assertRaises(ValueError):
                    policy._github_time_source()

    def test_creation_principals_require_auditable_tag_modes(self):
        from scripts.release import policy

        principals = policy._principals_digest([{"actor_type": "RepositoryRole", "actor_id": 5}])
        again = policy._principals_digest([
            {"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"},
        ])
        self.assertEqual(principals, again)
        self.assertEqual(principals, hashlib.sha256(policy.canonical([
            {"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"},
        ])).hexdigest())
        for actors in (
            [],
            [{"actor_type": "RepositoryRole", "actor_id": 5}, {"actor_type": "RepositoryRole", "actor_id": 5}],
            [{"actor_type": "unknown", "actor_id": 5}],
            [{"actor_type": "RepositoryRole", "actor_id": True}],
            [{"actor_type": "RepositoryRole", "actor_id": 5, "bypass_mode": "pull_request"}],
            [{"actor_type": "RepositoryRole", "actor_id": 5, "bypass_mode": "exempt"}],
            [{"message": "error"}],
        ):
            with self.subTest(actors=actors), self.assertRaises(ValueError):
                policy._principals_digest(actors)
