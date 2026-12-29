"""A stopped-stack rotation drill with isolated SMTP and OIDC peers."""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time
from urllib.parse import parse_qs, urlparse

from docker_db import DB, IMAGE, key_id
from test_docker_db import api_session, command, compose, make, ROOT, SETTING
from test_integration_key import deliver

ISSUER = "https://127.0.0.1:9443"
OIDC = "/api/v2/admin/oidc/config"

# HTTPS peer inside web's network namespace. The token exchange must present
# the recovered client secret. Only a digest is passed to the test server.
PROVIDER = r"""
import hashlib, http.server, json, ssl, sys, urllib.parse
issuer, digest, modulus = json.loads(input())
class Provider(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def reply(self, body):
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def do_GET(self):
        if self.path == "/.well-known/openid-configuration":
            self.reply(dict(issuer=issuer, authorization_endpoint=issuer+"/authorize",
                            token_endpoint=issuer+"/token", jwks_uri=issuer+"/keys"))
        elif self.path == "/keys":
            self.reply({"keys":[dict(kid="test",alg="RS256",kty="RSA",e="AQAB",n=modulus)]})
            self.server.done = True
        else:
            self.send_error(404)
    def do_POST(self):
        params = urllib.parse.parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        assert self.path == "/token" and params["code"] == ["fixture"]
        assert hashlib.sha256(params["client_secret"][0].encode()).hexdigest() == digest
        self.reply(dict(access_token="fixture",id_token=input()))
class Server(http.server.HTTPServer):
    def get_request(self):
        try:
            return super().get_request()
        except ssl.SSLError as error:
            print("OIDC fixture TLS handshake failed:", error.reason, file=sys.stderr)
            raise
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/peer/server.crt","/peer/server.key")
with Server(("127.0.0.1",9443), Provider) as server:
    server.socket = ctx.wrap_socket(server.socket,server_side=True)
    server.timeout = 10
    server.done = False
    print("ready",flush=True)
    for _ in range(3):
        server.handle_request()
        if server.done: break
    assert server.done
"""


def encode(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def prepare_provider(work):
    peer = work / "peer"
    peer.mkdir()
    (peer / "cert.conf").write_text("""[req]
distinguished_name=dn
prompt=no
[dn]
CN=localhost
[server]
basicConstraints=CA:FALSE
subjectAltName=IP:127.0.0.1
extendedKeyUsage=serverAuth
[ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
""")
    (peer / "ca.conf").write_text((peer / "cert.conf").read_text().replace("CN=localhost", "CN=Rotation Test CA"))

    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=peer, check=True, capture_output=True)
    openssl("req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048", "-keyout", "ca.key",
            "-days", "1", "-out", "ca.crt", "-config", "ca.conf", "-extensions", "ca")
    openssl("req", "-nodes", "-new", "-newkey", "rsa:2048", "-keyout", "server.key",
            "-out", "server.csr", "-config", "cert.conf")
    openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.crt", "-CAkey", "ca.key",
            "-CAcreateserial", "-out", "server.crt", "-days", "1",
            "-extfile", "cert.conf", "-extensions", "server")
    openssl("verify", "-CAfile", "ca.crt", "server.crt")
    (peer / "ca.crt").chmod(0o644)
    override = work / "peer.yml"
    override.write_text(f"""services:
  web:
    environment:
      SSL_CERT_FILE: /etc/ssl/certs/ca-certificates.crt
    volumes:
      - "{peer}/ca.crt:/etc/ssl/certs/ca-certificates.crt:ro"
""")
    return str(override)


def oidc_login(work, secret):
    peer = work / "peer"
    signing = peer / "server.key"
    modulus = command("openssl", "rsa", "-noout", "-modulus", "-in", str(signing)).split("=")[1]
    cmd = ["docker", "run", "--rm", "-i", "--read-only", "--cap-drop=ALL",
           "--user", f"{os.getuid()}:{os.getgid()}", "--security-opt", "no-new-privileges",
           "--network", "container:" + compose("ps", "-q", "web"),
           "--label", "com.docker.compose.project=" + os.environ["COMPOSE_PROJECT_NAME"],
           "--label", "io.trueid.validation-run=" + os.environ["TRUEID_RUN_ID"],
           "--mount", f"type=bind,src={signing},dst=/peer/server.key,readonly",
           "--mount", f"type=bind,src={peer}/server.crt,dst=/peer/server.crt,readonly",
           IMAGE, "python", "-IB", "-c", PROVIDER]
    addr = compose("port", "web", "3000")
    assert re.fullmatch(r"127\.0\.0\.1:[1-9][0-9]+", addr)
    jar = str(work / "oidc.jar")
    curl = ["curl", "-qfsS", "--noproxy", "*", "--max-time", "12", "-b", jar, "-c", jar]
    url = "http://" + addr + "/api/auth/"
    with subprocess.Popen(cmd, text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        print(json.dumps([ISSUER, hashlib.sha256(secret.encode()).hexdigest(),
                          encode(bytes.fromhex(modulus))]), file=proc.stdin, flush=True)
        assert proc.stdout.readline().strip() == "ready"
        redirect = command(*curl, "-w", "%{redirect_url}", "-o", os.devnull, url + "oidc/login")
        assert redirect.startswith(ISSUER + "/authorize?")
        params = parse_qs(urlparse(redirect).query)
        claims = dict(iss=ISSUER, sub="test-sub", aud="fixture", preferred_username="fixture",
                      nonce=params["nonce"][0], exp=int(time.time()) + 300)
        message = ".".join(encode(json.dumps(data).encode())
                           for data in (dict(alg="RS256", kid="test"), claims))
        signature = subprocess.check_output(["openssl", "dgst", "-sha256", "-sign", str(signing)],
                                            input=message.encode())
        print(message + "." + encode(signature), file=proc.stdin, flush=True)
        command(*curl, url + "oidc/callback?code=fixture&state=" + params["state"][0])
        assert proc.wait(timeout=10) == 0
        assert json.loads(command(*curl, url + "me"))["user"]["username"] == "fixture"
        # A working login must still enforce the original session binding.
        status = command("curl", "-qsS", "--noproxy", "*", "--max-time", "10",
                         "-b", jar, "-A", "other-client", "-o", os.devnull,
                         "-w", "%{http_code}", url + "me")
        assert status == "401"


def totp(secret, step):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    data = hmac.digest(key, step.to_bytes(8, "big"), "sha1")
    offset = data[-1] & 15
    value = int.from_bytes(data[offset:offset+4], "big") & 0x7fffffff
    return f"{value % 1000000:06d}"


def drill(work):
    project = os.environ["COMPOSE_PROJECT_NAME"]
    assert __debug__ and re.fullmatch(r"trueid-rotation-[a-f0-9]{24}", project)
    assert os.environ["TRUEID_RUN_ID"] and os.environ["TRUEID_DEV_MODE"] == "false"
    base = os.environ["COMPOSE_FILE"]
    peer = prepare_provider(work)
    old = os.environ["CONFIG_ENCRYPTION_KEY"]
    new, smtp, client, login = [secrets.token_hex(32) for _ in range(4)]
    for name, value in (("old", old), ("new", new)):
        (work / name).write_text(value + "\n")
    api = api_session()
    api(SETTING, "PUT", {"enabled": False, "sycope_login": login})
    channel = api("/api/v2/notifications/channels", "POST", {
        "name": "local email", "channel_type": "email", "enabled": True,
        "config": {"smtp_host": "127.0.0.1", "smtp_port": 2525, "smtp_tls": False,
                   "smtp_user": "fixture", "smtp_pass": smtp, "from_address": "from@example.test",
                   "to_addresses": ["test@example.test"]}})
    api(OIDC, "PUT", dict(enabled=True, provider_name="Local", issuer_url=ISSUER,
                          client_id="fixture", client_secret=client, scopes="openid",
                          redirect_uri=ISSUER + "/callback", allow_local_login=True,
                          auto_create_users=True, default_role="Viewer", role_mapping="{}"))
    secret = api("/api/auth/totp/setup", "POST")["secret"]
    setup_step = int(time.time()) // 30
    codes = api("/api/auth/totp/verify", "POST", {"code": totp(secret, setup_step)})["backup_codes"]
    api_session(codes[0])
    print("Created encrypted integrations, OIDC, TOTP and consumed one recovery code")
    args = ["docker-rotate-key", "OLD_KEY_FILE=old", "NEW_KEY_FILE=new"]
    make(work, *args, failure="Stop web and engine")
    compose("stop", "web", "engine")
    make(work, *args, failure="Source key differs", CONFIG_ENCRYPTION_KEY=new)
    make(work, "docker-rotate-key", "OLD_KEY_FILE=old", "NEW_KEY_FILE=old",
         failure="Expected two different keys")
    output = make(work, *args)
    assert "Verified rotated backup:" in output
    snapshots = {}
    for folder in (work / "backups").iterdir():
        assert {file.name for file in folder.iterdir()} == {DB, "manifest.json"}
        manifest = (folder / "manifest.json").read_text()
        assert all(value not in manifest + output for value in (old, new, smtp, client, secret))
        snapshots[json.loads(manifest)["key_id"]] = folder
    assert snapshots.keys() == {key_id(old), key_id(new)}
    print("Both snapshots published with distinct key IDs and no key files")
    for value, wrong in ((new, old), (old, new)):
        snapshot = snapshots[key_id(value)]
        restore = ["docker-restore", "BACKUP=" + str(snapshot)]
        make(work, *restore, failure="configuration key mismatch", CONFIG_ENCRYPTION_KEY=wrong)
        os.environ["CONFIG_ENCRYPTION_KEY"] = value
        result = make(work, *restore)
        volume = re.search(r"^TRUEID_RESTORE_VOLUME=(.*)$", result, re.M)[1]
        assert re.fullmatch(project + "-restore-[a-f0-9]{24}", volume)
        os.environ["TRUEID_RESTORE_VOLUME"] = volume
        os.environ["COMPOSE_FILE"] = ":".join([base, peer, str(ROOT / "docker-compose.restore.yml")])
        try:
            compose("up", "-d", "--force-recreate", "--wait", "--wait-timeout", "120")
            # Both snapshots remember the step used at enrollment. A quick
            # restore must not reuse it, even when the code is still current.
            if int(time.time()) // 30 <= setup_step:
                time.sleep(max(0, (setup_step + 1) * 30 - time.time() + 0.1))
            session = api_session(totp(secret, int(time.time()) // 30))
            assert session(SETTING)["sycope_login"] == login
            assert session(OIDC)["has_client_secret"]
            assert api_session(codes[1])("/api/auth/totp/status")["enabled"]
            for used in codes[:2]:
                try:
                    api_session(used)
                except PermissionError as error:
                    assert "login" in str(error)
                else:
                    raise AssertionError("Recovery code was reused")
            deliver(session, channel["id"], smtp)
            oidc_login(work, client)
            logs = compose("logs", "--no-color")
            assert all(item not in logs for item in (old, new, smtp, client, secret, *codes))
            print("Rotated" if value == new else "Original",
                  "restore: TOTP, recovery, replay rejection, Sycope, SMTP and signed OIDC login OK")
        finally:
            compose("rm", "--stop", "--force", "web", "engine")
            os.environ["COMPOSE_FILE"] = base
            labels = json.loads(command("docker", "volume", "inspect", volume))[0]["Labels"]
            assert labels["io.trueid.restore-project"] == project
            assert volume == project + "-restore-" + labels["io.trueid.restore-id"]
            command("docker", "volume", "rm", volume)


if __name__ == "__main__":
    if not __debug__:
        sys.exit("Run the rotation drill without Python optimization")
    drill(Path(sys.argv[1]))
