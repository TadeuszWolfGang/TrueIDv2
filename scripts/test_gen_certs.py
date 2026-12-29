"""Verify the documented agent mTLS credentials without opening a socket."""

import ipaddress
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import unittest


GENERATOR = Path(__file__).with_name("gen-certs.sh").resolve()


def generate(folder, *args):
    subprocess.run(
        [str(GENERATOR), *args], cwd=folder, env=dict(os.environ, CERT_DIR=str(folder)),
        check=True, capture_output=True, timeout=60,
    )


def handshake(folder, hostname, client="agent"):
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.verify_mode = ssl.CERT_REQUIRED
    agent = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    for ctx, name in ((server, "server"), (agent, client)):
        ctx.load_verify_locations(cafile=str(folder / "ca.pem"))
        ctx.load_cert_chain(folder / f"{name}.pem", folder / f"{name}-key.pem")

    # Each endpoint reads directly from the other endpoint's output buffer.
    to_server, to_agent = ssl.MemoryBIO(), ssl.MemoryBIO()
    peer = server.wrap_bio(to_server, to_agent, server_side=True)
    caller = agent.wrap_bio(to_agent, to_server, server_hostname=hostname)
    for _ in range(10):
        complete = True
        for endpoint in (caller, peer):
            try:
                endpoint.do_handshake()
            except ssl.SSLWantReadError:
                complete = False
        if complete:
            return caller.getpeercert()["subjectAltName"]
    raise AssertionError("mTLS handshake did not finish")


class GeneratedCertificates(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)

    def test_documented_target_and_per_host_certificate(self):
        host = "trueid.example.com"
        generate(self.folder, host)
        generate(self.folder, "agent", "AD01")
        self.assertIn(("DNS", host), handshake(self.folder, host, "ad01"))
        with self.assertRaises(ssl.SSLCertVerificationError):
            handshake(self.folder, "other.example.com", "ad01")

    def test_ip_uses_an_ip_san(self):
        generate(self.folder, "192.0.2.10")
        self.assertIn(("IP Address", "192.0.2.10"), handshake(self.folder, "192.0.2.10"))
        with self.assertRaises(ssl.SSLCertVerificationError):
            handshake(self.folder, "192.0.2.11")

    def test_ipv6_target(self):
        host = "2001:db8::10"
        generate(self.folder, host)
        ((kind, name),) = handshake(self.folder, host)
        self.assertEqual(kind, "IP Address")
        self.assertEqual(ipaddress.ip_address(name), ipaddress.ip_address(host))

    def test_default_name_and_existing_ca(self):
        generate(self.folder)
        with self.assertRaises(subprocess.CalledProcessError):
            generate(self.folder, "other.example.com")
        self.assertIn(("DNS", "trueid-server"), handshake(self.folder, "trueid-server"))

    def test_invalid_target_stops_before_generating_credentials(self):
        for target in ("", "https://trueid.example.com", "example.com:5615", "192.0.2.300"):
            with self.subTest(target=target), self.assertRaises(subprocess.CalledProcessError):
                generate(self.folder, target)
        self.assertEqual(list(self.folder.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
