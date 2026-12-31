"""Offline checks for the settings installed before any automatic PTR traffic."""

import subprocess
import unittest

from scripts.release import platforms as p


class ReverseDnsInstallTests(unittest.TestCase):
    def test_examples_are_off_and_engine_only(self):
        for arch in ("amd64", "arm64"):
            files = p.compose(arch)
            self.assertIn(b"TRUEID_REVERSE_DNS=false", files[".env.example"].splitlines())
            text = files["docker-compose.yml"].decode()
            engine, web = text.split("\n  web:")
            self.assertIn('TRUEID_REVERSE_DNS: "${TRUEID_REVERSE_DNS:-false}"', engine)
            self.assertNotIn("TRUEID_REVERSE_DNS", web)
        template = (p.r.ROOT / "deploy/systemd/trueid.env.example").read_text()
        self.assertIn("TRUEID_REVERSE_DNS=false", template.splitlines())
        self.assertIn(
            "EnvironmentFile=/opt/trueid/.env",
            (p.r.ROOT / "deploy/systemd/trueid-engine.service").read_text(),
        )

    def test_generated_environment_without_exposing_credentials(self):
        result = subprocess.run(
            ["bash", p.r.ROOT / "scripts/generate-secrets.sh"], capture_output=True, check=True
        )
        self.assertIn(b"TRUEID_REVERSE_DNS=false", [
            line for line in result.stdout.splitlines() if line.startswith(b"TRUEID_REVERSE_DNS=")
        ])
        self.assertIn(b"upstream", result.stderr)
        self.assertIn(b"PRIVACY.md", result.stderr)

    def test_packaged_instructions_before_start(self):
        for kind, step in (("docker", "docker compose up"), ("systemd", "./install.sh")):
            text = (p.TEMPLATES / (kind + ".md.in")).read_text().split(step)[0]
            for field in ("TRUEID_REVERSE_DNS=true", "false", "internal", "upstream", "v@VERSION@/docs/PRIVACY.md"):
                self.assertIn(field, text)
        script = (p.r.ROOT / "scripts/install.sh").read_text().split("systemctl start trueid-check")[0]
        self.assertIn("TRUEID_REVERSE_DNS", script)
        self.assertIn("PRIVACY.md", script)
