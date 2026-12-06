"""Guard the single source of truth for the Sycope SDK base image digest.

integrations/sycope/Dockerfile is the only place that carries the python:3.11-alpine
digest (Dependabot bumps it there). The CI scripts and the acceptance workflow must
accept any well-formed digest for that exact image and tag and keep rejecting
everything else. Run: python3 -m unittest scripts/test_sycope_base_digest_single_source.py
"""
import hashlib
import importlib.util
import inspect
from pathlib import Path
import re
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = ROOT / 'integrations/sycope/Dockerfile'
RECIPE_SHA256 = '4c151f4293e45adb1da7b3f2bcb09264d7c8f29d53971d3b4ba7dd91637fe10e'
BUMPED = '7' * 64


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class SycopeBaseDigestSingleSource(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ci = _load('scripts/ci-live-auth-acceptance.py', 'ci_live_auth_acceptance')
        cls.scan = _load('.github/scripts/scan-sdk-image.py', 'scan_sdk_image')
        workflow = (ROOT / '.github/workflows/sycope-acceptance.yml').read_text(encoding='utf-8')
        match = re.search(r'^ *def ci_fixture_recipe\(raw\):\n.*?return recipe\n', workflow, re.S | re.M)
        assert match is not None
        cls.workflow_source = textwrap.dedent(match.group(0))
        namespace = {'need': cls.ci.need, 'hashlib': hashlib, 're': re}
        exec(cls.workflow_source, namespace)
        cls.workflow_recipe = staticmethod(namespace['ci_fixture_recipe'])
        cls.raw = DOCKERFILE.read_bytes()
        cls.from_line = re.search(rb'^FROM python:3\.11-alpine@sha256:[0-9a-f]{64}$', cls.raw, re.M).group(0)

    def with_digest(self, digest):
        return self.raw.replace(self.from_line, b'FROM python:3.11-alpine@sha256:' + digest.encode())

    def recipes(self):
        return (self.ci.ci_fixture_recipe, self.workflow_recipe)

    def test_workflow_copy_matches_script(self):
        self.assertEqual(self.workflow_source.strip(), inspect.getsource(self.ci.ci_fixture_recipe).strip())

    def test_current_and_bumped_digest_derive_the_same_fixture(self):
        for recipe in self.recipes():
            current = recipe(self.raw)
            self.assertEqual(hashlib.sha256(current).hexdigest(), RECIPE_SHA256)
            self.assertEqual(recipe(self.with_digest(BUMPED)), current)

    def test_fixture_rejects_other_bases(self):
        bad = {
            'minor': self.raw.replace(b'3.11-alpine', b'3.12-alpine'),
            'patch-tag': self.raw.replace(b'3.11-alpine', b'3.11.9-alpine'),
            'no-digest': self.raw.replace(b'@sha256:' + self.from_line[-64:], b''),
            'short-digest': self.raw.replace(self.from_line, self.from_line[:-1]),
            'upper-digest': self.with_digest(BUMPED.replace('7', 'A')),
            'other-image': self.raw.replace(b'FROM python:', b'FROM pythonx:'),
            'second-from': self.raw.replace(b'COPY --from', b'FROM scratch\nCOPY --from', 1),
            'changed-body': self.with_digest(BUMPED) + b'RUN true\n',
        }
        for name, raw in bad.items():
            for recipe in self.recipes():
                with self.subTest(name=name):
                    with self.assertRaises(self.ci.Failure):
                        recipe(raw)

    def test_scan_accepts_bumped_digest_and_rejects_bad_ones(self):
        self.scan.source_base_profile(self.raw.decode())
        self.scan.source_base_profile(self.with_digest(BUMPED).decode())
        for name, raw in (('tag', self.raw.replace(b'3.11-alpine', b'3.12-alpine')),
                          ('no-digest', self.raw.replace(b'@sha256:' + self.from_line[-64:], b'')),
                          ('upper', self.with_digest(BUMPED.replace('7', 'A')))):
            with self.subTest(name=name):
                with self.assertRaises(self.scan.Failure):
                    self.scan.source_base_profile(raw.decode())

    def test_scan_builtin_controls_pass(self):
        self.assertEqual(self.scan.run_source_base_controls()['failed'], 0)

    def test_no_alpine_digest_literal_outside_dockerfile(self):
        digest = self.from_line[-64:].decode()
        for path in ('scripts/ci-live-auth-acceptance.py', '.github/scripts/scan-sdk-image.py',
                     '.github/workflows/sycope-acceptance.yml'):
            with self.subTest(path=path):
                self.assertNotIn(digest, (ROOT / path).read_text(encoding='utf-8'))


if __name__ == '__main__':
    unittest.main()
