"""Control tests use temporary artifacts and never reach GitHub or SignPath."""

from contextlib import redirect_stdout
import copy
import datetime as dt
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from scripts.release import release as r, rehearse as rehearsal, windows as w
from scripts.release.test_release import fixture
from scripts.release.test_windows_package import offline_fixture, sample


class Rehearsal(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.s = fixture()

    def test_inert_signing_input(self):
        from scripts.release.test_windows_package import fixture_image

        exe = fixture_image(w.version())
        for i, contents in enumerate(
            [{w.EXE: exe}, {w.EXE: exe, "agent.dll": b"x"}, {"sub/" + w.EXE: exe}, {w.EXE: b"tampered"}]
        ):
            f = self.folder / f"input{i}.zip"
            with zipfile.ZipFile(f, "w") as z:
                for key, data in contents.items():
                    z.writestr(key, data)
            if i == 0:
                rehearsal.future_input(f, r.digest(f), w.sha(exe), self.s["ref"])
            else:
                with self.assertRaises(ValueError):
                    rehearsal.future_input(f, r.digest(f), w.sha(exe), self.s["ref"])

    def test_inert_exact_path(self):
        xml = (r.ROOT / "scripts/release/signpath.xml").read_text()
        tag = self.s["ref"]
        self.assertEqual(rehearsal.configuration(xml, tag), r.version() + ".0")
        for bad in ["*.exe", "other.dll", "windows/net-identity-agent.exe"]:
            with self.assertRaises(ValueError):
                rehearsal.configuration(xml.replace(w.EXE, bad), tag)
        for bad in ["", "refs/heads/main", tag + ".0", tag + "-rc1"]:
            with self.assertRaises(ValueError):
                rehearsal.configuration(xml, bad)
        for key in ["product-name", "required", "file-version", "authenticode-sign", "TrueID"]:
            with self.assertRaises(ValueError):
                rehearsal.configuration(xml.replace(key, "different"), tag)

    def test_authorized_checks(self):
        commit = self.s["commit"]
        from scripts.release.test_gate import evidence

        runs, jobs, _, _ = evidence(self.s)
        r.require_checks(runs, commit, jobs.get)
        for bad in (runs[:-1], runs + [{**runs[0], "id": 999, "conclusion": "failure"}]):
            with self.assertRaises(ValueError):
                r.require_checks(bad, commit, jobs.get)
        jobs[1][1]["conclusion"] = "skipped"
        with self.assertRaises(ValueError):
            r.require_checks(runs, commit, jobs.get)

    def test_download_description(self):
        title, body = r.notes()
        self.assertIn("unsigned", title)
        for key in [
            "Active Directory",
            "DHCP",
            "operator",
            "SignPath Foundation",
            "PRIVACY.md",
            "CODE_SIGNING.md",
        ]:
            with (
                self.subTest(field=key),
                patch.object(r, "version", return_value=r.version()),
                patch.object(Path, "read_text", return_value=body.replace(key, "deleted")),
                self.assertRaisesRegex(ValueError, "release policies missing"),
            ):
                r.notes()

    def test_no_validation_secrets(self):
        for name in ("security-scan", "windows-agent-smoke"):
            text = (r.ROOT / (".github/workflows/" + name + ".yml")).read_text()
            self.assertNotRegex(text, r"\$\{\{\s*secrets\.")
            self.assertEqual(text.count("uses: actions/checkout"), text.count("persist-credentials: false"))

    def test_environment_approvals(self):
        def state(idx, name):
            return dict(
                id=idx,
                name=name,
                protection_rules=[
                    dict(
                        type="required_reviewers",
                        prevent_self_review=True,
                        reviewers=[dict(type="User", reviewer=dict(id=5))],
                    )
                ],
            )

        envs = [state(8, "trueid-stage"), state(9, "trueid-publish")]
        reviews = [
            dict(
                state="approved",
                environments=[dict(id=e["id"], name=e["name"])],
                user=dict(id=5, type="User"),
            )
            for e in envs
        ]
        r.approvals(envs, reviews, 2)
        r.approvals(envs[:1], reviews[:1], 2)
        for key, bad in dict(
            state="rejected", user=dict(id=5, type="Bot"), environments=[dict(id=11, name="trueid-publish")]
        ).items():
            with self.assertRaises(ValueError):
                r.approvals(envs, [reviews[0], {**reviews[1], key: bad}], 2)
        for bad in ([], reviews[:1], reviews + reviews):
            with self.assertRaises(ValueError):
                r.approvals(envs, bad, 2)
        with self.assertRaises(ValueError):
            r.approvals(envs, reviews, 5)
        envs[1]["protection_rules"][0]["reviewers"][0]["reviewer"]["id"] = 7
        with self.assertRaises(ValueError):
            r.approvals(envs, reviews, 2)

    def test_transport(self):
        now = dt.datetime.now(dt.timezone.utc)
        data = dict(
            id=9,
            name="msvc-123-1",
            digest="sha256:" + "e" * 64,
            expired=False,
            expires_at=(now + dt.timedelta(days=7)).isoformat(),
            created_at=now.isoformat(),
            workflow_run=dict(id=123, head_sha=self.s["commit"]),
        )
        item = dict(id="9", digest="e" * 64)
        self.assertEqual(r.wrapper_metadata(data, item, "msvc", self.s, now), item["digest"])
        for k, bad in dict(
            id=8,
            name="msvc-123-2",
            expired=True,
            expires_at=now.isoformat(),
            digest="sha256:" + "a" * 64,
            workflow_run=dict(id=124, head_sha=self.s["commit"]),
            created_at=(now - dt.timedelta(days=9)).isoformat(),
        ).items():
            with self.subTest(field=k), self.assertRaises(ValueError):
                r.wrapper_metadata({**data, k: bad}, item, "msvc", self.s, now)

    def test_one_release(self):
        # Actual packager, extraction, portable verifier, transports and 13-asset promotion.
        # Substitute measurements, registry, workflow context and network/cryptographic services.
        root = self.folder
        s = self.s
        lock = offline_fixture(root, self)
        original = w.sbom.toml
        self.enterContext(
            patch.object(w.sbom, "toml", lambda k: lock if k == "Cargo.lock" else original(k))
        )
        self.enterContext(patch.object(w.sbom, "_tool_notices", return_value=["fixture"]))
        self.enterContext(patch.object(w, "_check_build_source"))
        items = {}
        transports = {}
        now = dt.datetime.now(dt.timezone.utc)

        def wrapper(group, files):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as z:
                for name, payload in files.items():
                    z.writestr(name, payload)
            raw = buf.getvalue()
            aid = str(len(items) + 1)
            sha = hashlib.sha256(raw).hexdigest()
            items[group] = dict(id=aid, digest=sha)
            desc = dict(
                id=int(aid),
                name=group + "-123-1",
                workflow_run=dict(id=123, head_sha=s["commit"]),
                size_in_bytes=len(raw),
                digest="sha256:" + sha,
                expired=False,
                created_at=now.isoformat(),
                expires_at=(now + dt.timedelta(days=7)).isoformat(),
            )
            transports["actions/artifacts/" + aid] = desc
            transports["actions/artifacts/" + aid + "/zip"] = raw

        for v in r.VARIANTS:
            m = sample(w.version(), v)
            m.update(
                checkout_commit=s["commit"],
                checkout_tree=s["tree"],
                workflow_sha=s["sha"],
                run_id=s["run"],
                tree_sha256=r.digest(root / "tree.txt"),
            )
            if v == "mingw":
                # Vary COFF TimeDateStamp in this synthetic PE. Never promote one EXE under two names.
                binary = bytearray((root / w.EXE).read_bytes())
                binary[136] = 1
                (root / w.EXE).write_bytes(binary)
                m["binary_sha256"] = w.sha(binary)
                desc = "WinLibs GCC 16.2.0 POSIX SEH MinGW-w64 14.0.0 UCRT r2"
                m.update(c_compiler=desc, linker=desc, linker_sha256=w.WINLIBS, resource_compiler="windres")
            (root / "build.json").write_bytes(w.encoded(m))
            out = root / v
            w.package(v, root / w.EXE, root / "build.json", out)
            report = {k: m[k] for k in w.SMOKE_KEYS}
            report["lifecycle"] = "passed"
            (root / "report.json").write_bytes(w.encoded(report))
            w.seal(out, v, root / "report.json")
            wrapper(v, {f.name: f.read_bytes() for f in out.iterdir()})
            wrapper("proof-" + v, {"zip.json": b"{}", "exe.json": b"{}"})
        for group in r.PLATFORMS:
            wrapper(group, {n: n.encode() for n in r.members(group)})
        releases = []

        def api(route, output=None):
            if output is not None:
                output.write(transports[route])
            elif route.startswith("actions/"):
                return transports[route]
            elif route == "releases/17":
                return copy.deepcopy(releases[0])
            else:
                raise AssertionError(route)

        def cli(*args, stdin=None):
            self.assertEqual(args[:2], ("api", "--method"))
            if args[2] == "PATCH":
                self.assertEqual(args[3], "repos/" + r.REPO + "/releases/17")
                releases[0]["draft"] = False
                return copy.deepcopy(releases[0])
            self.assertEqual(args[2], "POST")
            if stdin:
                releases.append(dict(json.loads(stdin), id=17, assets=[]))
                return copy.deepcopy(releases[0])
            path = Path(args[-1])
            assets = releases[0]["assets"]
            self.assertTrue(args[3].endswith("/17/assets?name=" + path.name))
            assets.append(
                dict(
                    id=80 + len(assets),
                    name=path.name,
                    size=path.stat().st_size,
                    digest="sha256:" + r.digest(path),
                    state="uploaded",
                    browser_download_url=r.URL + "/releases/download/v" + r.version() + "/" + path.name,
                )
            )
            return assets[-1]

        self.enterContext(patch.object(r, "api", api))
        self.enterContext(patch.object(r, "list_page", side_effect=lambda path: (copy.deepcopy(releases), False)))
        self.enterContext(patch.object(r, "cli", cli))
        proof = self.enterContext(patch.object(r, "fileproof"))
        work = root / "work"
        work.mkdir()
        final = root / "final"
        r.assemble(work, final, s, items)
        self.assertEqual(proof.call_count, 4)
        one = r.windows_check(final, "msvc", s)
        with (
            patch.object(r, "fileproof"),
            patch.object(r, "windows_check", return_value=one),
            self.assertRaisesRegex(ValueError, "same EXE"),
        ):
            r.check_proof(final, r.loads((final / r.record_name()).read_bytes()), s)
        self.assertEqual(len(list(final.iterdir())), 13)
        rid, ids = r.draft(s, final)
        with self.assertRaises(ValueError):
            r.draft(s, final)
        with self.assertRaises(ValueError):
            r.publish(s, final, rid, "f" * 64)
        # No retry after an ambiguous response, even if a fresh read might appear safe.
        with patch.object(r, "cli", side_effect=TimeoutError) as write:
            with self.assertRaises(TimeoutError):
                r.publish(s, final, rid, ids)
            self.assertEqual(write.call_count, 1)
        # Separate independent success path on the unchanged synthetic draft.
        r.publish(s, final, rid, ids)
        with self.assertRaises(ValueError):
            r.publish(s, final, rid, ids)
        releases[0]["html_url"] = r.URL + "/releases/tag/v" + r.version()
        with (
            patch.object(r, "anonymous", side_effect=[releases[0], {"sha": s["commit"]}]),
            redirect_stdout(io.StringIO()),
        ):
            r.observe(s, final, rid, ids)
        self.assertEqual(proof.call_count, 12)
        # Re-observation is independent of the successful producer. The stage record supplies
        # the release ID, asset-ID digest and checksum anchor before any untrusted read.
        from scripts.release.test_gate import producer, producer_jobs
        tag = "v" + r.version()
        run = producer(s)
        ref = "refs/tags/" + tag
        anchor = r.digest(final / "SHA256SUMS")
        tag_id = "c" * 40
        git = {
            ("rev-parse", "HEAD"): s["commit"], ("rev-parse", ref + "^{commit}"): s["commit"],
            ("rev-parse", "--verify", ref): tag_id, ("rev-parse", "HEAD^{tree}"): s["tree"],
            ("status", "--porcelain", "--untracked-files=all"): "",
            ("ls-files", "--others", "-i", "--exclude-standard"): "",
        }
        reads = {
            "actions/runs/123": run,
            "actions/workflows/88": dict(id=88, name=run["name"], path=r.WORKFLOW, state="active"),
            "git/ref/tags/" + tag: dict(ref=ref, object=dict(type="tag", sha=tag_id)),
            "git/tags/" + tag_id: dict(sha=tag_id, tag=tag, object=dict(type="commit", sha=s["commit"])),
            "git/commits/" + s["commit"]: dict(tree=dict(sha=s["tree"])),
            "actions/runs/123/attempts/1/jobs?per_page=100&page=1":
                dict(total_count=12, jobs=producer_jobs(s)),
            "releases/tags/" + tag: releases[0], "commits/" + tag: dict(sha=s["commit"]),
        }

        def verify(data, expected=ids, digest=anchor, ref=tag, release_id=rid):
            def read(path):
                reply = data[path]
                if isinstance(reply, Exception):
                    raise reply
                return copy.deepcopy(reply)

            def version(*args, **kwargs):
                self.assertEqual(args, ("version",))
                return ("gh version " + r.GH).encode()

            with (
                patch.object(r, "cli", version),
                patch.object(r, "api", side_effect=AssertionError("privileged API")),
                patch.object(r, "versions", return_value=r.version()),
                patch.object(r, "git", side_effect=lambda *a: git[a]),
                patch.object(r, "anonymous", side_effect=read),
                redirect_stdout(io.StringIO()),
            ):
                r.verify_public(final, ref, s["commit"], s["run"], release_id, expected, digest)

        route = "releases/tags/" + tag
        with self.assertRaises(TimeoutError):
            verify({**reads, route: TimeoutError()})
        verify(reads)
        self.assertEqual(proof.call_count, 20)
        for args in (dict(ref=tag + "-rc"), dict(expected="c" * 64), dict(digest="0" * 64),
                     dict(release_id="18")):
            with self.assertRaises(ValueError):
                verify(reads, **args)
        for change in (dict(id=333), dict(run_attempt=2), dict(conclusion="failure")):
            with self.assertRaises(ValueError):
                verify({**reads, "actions/runs/123": {**run, **change}})
        for field, altered in (("id", 10000), ("size", 0), ("digest", "sha256:" + "0" * 64)):
            data = copy.deepcopy(reads)
            data[route]["assets"][0][field] = altered
            with self.assertRaises(ValueError):
                verify(data)
        with patch.object(r, "fileproof", side_effect=ValueError("unverified subject")):
            with self.assertRaisesRegex(ValueError, "unverified subject"):
                verify(reads)
        self.assertEqual(len(releases), 1)
        with self.assertRaises(ValueError):
            r.windows_check(final, "mingw", {**s, "run": "124"})
        (final / next(iter(r.members("arm64")))).write_bytes(b"other")
        with self.assertRaises(ValueError):
            r.check_proof(final, r.loads((final / r.record_name()).read_bytes()), s)
