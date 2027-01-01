"""Control-plane tests. No credentials, real GitHub calls or signing."""

import copy
import io
import json
from pathlib import Path
import tempfile
import unittest
import warnings
import zipfile

from scripts.release import release as r


def fixture():
    oid = "1" * 40
    ref = "refs/tags/v" + r.version()
    return dict(
        commit=oid,
        tree="2" * 40,
        ref=ref,
        sha=oid,
        run="123",
        workflow=f"{r.REPO}/{r.WORKFLOW}@{ref}",
        attempt="1",
    )


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.s = fixture()

    def test_exact_dispatch(self):
        s = self.s
        env = dict(
            GITHUB_REPOSITORY=r.REPO,
            GITHUB_REPOSITORY_ID=str(r.REPO_ID),
            GITHUB_EVENT_NAME="workflow_dispatch",
            GITHUB_REF_PROTECTED="true",
            GITHUB_SHA=s["commit"],
            GITHUB_REF=s["ref"],
            GITHUB_WORKFLOW_REF=s["workflow"],
            GITHUB_WORKFLOW_SHA=s["sha"],
            GITHUB_RUN_ID="123",
            GITHUB_RUN_ATTEMPT="1",
            RUNNER_ENVIRONMENT="github-hosted",
            RELEASE_MODE="unsigned",
        )
        self.assertEqual(r.identity(env, s["commit"], s["tree"]), s)
        for key, value in dict(
            GITHUB_EVENT_NAME="pull_request_target",
            GITHUB_REPOSITORY="user/copy",
            GITHUB_REPOSITORY_ID="1",
            GITHUB_REF="refs/heads/main",
            GITHUB_WORKFLOW_REF=s["workflow"] + "-fake",
            GITHUB_REF_PROTECTED="false",
            GITHUB_SHA="0" * 40,
            GITHUB_WORKFLOW_SHA="c" * 40,
            GITHUB_RUN_ATTEMPT="2",
            GITHUB_RUN_ID="-1",
            RUNNER_ENVIRONMENT="self-hosted",
            RELEASE_MODE="signing-failed",
        ).items():
            with self.subTest(key=key), self.assertRaises(ValueError):
                r.identity({**env, key: value}, s["commit"], s["tree"])

    def test_tag_is_peeled_exactly(self):
        oid = self.s["commit"]
        self.assertEqual(r.peel({"type": "commit", "sha": oid}, None), oid)
        self.assertEqual(
            r.peel({"type": "tag", "sha": "b" * 40}, lambda _: {"object": {"type": "commit", "sha": oid}}),
            oid,
        )
        for t in ("tree", "blob", ""):
            with self.assertRaises(ValueError):
                r.peel({"type": t, "sha": oid}, None)

    def test_artifact_wrapper(self):
        def make(names):
            buf = io.BytesIO()
            with warnings.catch_warnings(), zipfile.ZipFile(buf, "w") as z:
                warnings.simplefilter("ignore", UserWarning)
                for name in names:
                    z.writestr(name, b"example")
            return buf.getvalue()

        expected = {"agent.zip"}
        raw = make(expected)

        def unpack(raw, out, sha=None):
            data = self.root / (out + ".zip")
            data.write_bytes(raw)
            r.extract(data, self.root / out, expected, sha or r.digest(data))

        unpack(raw, "good")
        self.assertEqual((self.root / "good/agent.zip").read_bytes(), b"example")
        with self.assertRaises(FileExistsError):
            unpack(raw, "good")
        for i, bad in enumerate(
            [
                ["../agent.zip"],
                ["/agent.zip"],
                ["agent.zip", "evil.dll"],
                ["agent.zip", "agent.zip"],
                ["agent.zip\\.."],
                [],
            ]
        ):
            with self.assertRaises(ValueError):
                unpack(make(bad), "invalid" + str(i))
        with self.assertRaises(ValueError):
            unpack(raw, "wrong", "0" * 64)
        with self.assertRaises((ValueError, zipfile.BadZipFile)):
            unpack(raw[:-16], "corrupt")

    def test_inventory(self):
        folder = self.root / "assets"
        folder.mkdir()
        for name in r.inventory():
            (folder / name).write_bytes(name.encode())
        r.seal(folder)
        r.verify_sums(folder)
        with self.assertRaises((FileExistsError, ValueError)):
            r.seal(folder)
        for n in r.inventory():
            p = folder / n
            p.unlink()
            with self.assertRaises(ValueError):
                r.verify_sums(folder)
            p.write_bytes(n.encode())
        (folder / "old-version.zip").touch()
        with self.assertRaises(ValueError):
            r.verify_sums(folder)
        (folder / "old-version.zip").unlink()
        next(folder.glob("*.zip")).write_bytes(b"tamper")
        with self.assertRaises(ValueError):
            r.verify_sums(folder)

    def test_trusted_attestation(self):
        file = self.root / "agent.zip"
        file.write_bytes(b"sample")
        s = self.s
        workflow = {"repository": r.URL, "path": r.WORKFLOW, "ref": s["ref"]}
        data = {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": file.name, "digest": {"sha256": r.digest(file)}}],
            "predicateType": r.PREDICATE,
            "predicate": {
                "buildDefinition": {
                    "externalParameters": {"workflow": workflow},
                    "resolvedDependencies": [
                        {"uri": "git+" + r.URL + "@" + s["ref"], "digest": {"gitCommit": s["commit"]}}
                    ],
                },
                "runDetails": {"metadata": {"invocationId": r.URL + "/actions/runs/123/attempts/1"}},
            },
        }
        uri = r.URL + "/" + r.WORKFLOW + "@" + s["ref"]
        cert = dict(
            sourceRepositoryURI=r.URL,
            sourceRepositoryDigest=s["commit"],
            sourceRepositoryRef=s["ref"],
            buildSignerURI=uri,
            buildSignerDigest=s["commit"],
            buildConfigURI=uri,
            buildConfigDigest=s["commit"],
            buildTrigger="workflow_dispatch",
            runInvocationURI=r.URL + "/actions/runs/123/attempts/1",
            runnerEnvironment="github-hosted",
            sourceRepositoryVisibilityAtSigning="public",
        )

        def check(value, claims=cert):
            r.statement(
                [{"verificationResult": {"statement": value, "signature": {"certificate": claims}}}],
                s,
                file,
            )

        check(data)
        for key in cert:
            with self.subTest(key=key), self.assertRaises(ValueError):
                check(data, {**cert, key: "substituted"})
        for key in [
            "agent.zip",
            r.digest(file),
            r.PREDICATE,
            r.WORKFLOW,
            s["commit"],
            "runs/123",
            "attempts/1",
            s["ref"],
            r.URL,
        ]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                check(json.loads(json.dumps(data).replace(key, "mismatch")))

    def test_draft_drift(self):
        folder = self.root
        for n in r.inventory():
            (folder / n).write_bytes(n.encode())
        r.seal(folder)
        assets = [
            dict(
                id=i + 1,
                name=f.name,
                digest="sha256:" + r.digest(f),
                state="uploaded",
                size=f.stat().st_size,
            )
            for i, f in enumerate(folder.iterdir())
        ]
        d = dict(
            id=10,
            tag_name="v" + r.version(),
            target_commitish=self.s["commit"],
            assets=assets,
            draft=True,
            prerelease=False,
            body="notes",
            name="release",
        )

        def check(data):
            return r.verify_release(data, folder, self.s, 10, True, "release", "notes")

        check(d)
        for key, value in dict(
            id=11,
            tag_name="v1",
            target_commitish="main",
            draft=False,
            body="other",
            assets=assets + assets[:1],
            prerelease=True,
        ).items():
            with self.assertRaises(ValueError):
                check({**d, key: value})
        for key, value in dict(digest=None, name="other", state="pending", size=0, id=2).items():
            bad = copy.deepcopy(d)
            bad["assets"][0][key] = value
            with self.assertRaises(ValueError):
                check(bad)
