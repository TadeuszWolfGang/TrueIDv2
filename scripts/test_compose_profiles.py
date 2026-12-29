"""Network acceptance for scripts/test-compose-profiles.sh. No public ACME or live keys."""
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
HOST = "trueid.example.test"
LOCAL = "127.0.0.1"
BASE = "docker-compose.yml"
VALIDATION = "docker-compose.validation.yml"
AGENTS = "docker-compose.agents.yml"
PROFILES = {"local": [], "native": ["docker-compose.https.yml"], "proxy": ["docker-compose.tls.yml"]}


def certificates(folder, names):
    # The temporary parent is private. Only the individual runtime files get mounted.
    folder.mkdir()

    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=folder, check=True, capture_output=True, timeout=30)

    (folder / "ca.cnf").write_text("""[req]
distinguished_name=dn
x509_extensions=ca
[dn]
[ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
""")
    openssl("req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
            "-config", "ca.cnf", "-subj", "/CN=Fixture-" + folder.name,
            "-keyout", "ca-key.pem", "-out", "ca.pem")
    for serial, name in enumerate(names, 1):
        usage = "clientAuth" if name == "client" else "serverAuth"
        (folder / "leaf.cnf").write_text("basicConstraints=CA:FALSE\nextendedKeyUsage=" + usage +
                                         "\nsubjectAltName=DNS:" + HOST + ",IP:" + LOCAL + "\n")
        openssl("req", "-new", "-nodes", "-newkey", "rsa:2048", "-subj", "/CN=" + HOST,
                "-keyout", name + "-key.pem", "-out", "leaf.csr")
        openssl("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca-key.pem",
                "-set_serial", str(serial), "-days", "1", "-extfile", "leaf.cnf", "-out", name + ".pem")
        (folder / (name + "-key.pem")).chmod(0o444)


def ports(spec):
    return {(p["target"], int(p["published"]), p["protocol"], p.get("host_ip"))
            for p in spec.get("ports", [])}


def defaults(services, profile, agents):
    local = {(3000, 3000, "tcp", LOCAL)}
    native = {(3000, 443, "tcp", "0.0.0.0")}
    assert ports(services["web"]) == {"local": local, "native": native, "proxy": set()}[profile]
    assert ("traefik" in services) == (profile == "proxy")
    if profile == "proxy":
        assert ports(services["traefik"]) == {(p, p, "tcp", "0.0.0.0") for p in (80, 443)}
        assert all(m["target"] != "/var/run/docker.sock" for m in services["traefik"]["volumes"])
    expected = {(p, p, "udp", None) for p in (1813, 5514, 5516, 5518)}
    if agents:
        expected.update((p, p, "tcp", "0.0.0.0") for p in (5615, 5617))
    assert ports(services["engine"]) == expected
    for key, port in (("AD_TLS_BIND", 5615), ("DHCP_TLS_BIND", 5617)):
        assert services["engine"]["environment"].get(key) == (f"0.0.0.0:{port}" if agents else None)


def fixture(work, proxy_args):
    fast = {"interval": "1s", "start_period": "2s", "retries": 3}
    services = {name: {"healthcheck": fast, "stop_grace_period": "1s"} for name in ("engine", "web")}
    extra = {"services": services}
    if proxy_args:
        # Keep the actual router, backend and entrypoints. Replace only public
        # certificate issuance with an offline test certificate.
        owner = {"io.trueid.validation-run": os.environ["TRUEID_RUN_ID"]}
        args = [v for v in proxy_args if "certresolver" not in v and "certificatesresolvers" not in v]
        assert len(proxy_args) - len(args) == 4
        services["traefik"] = {
            "command": args, "labels": owner, "restart": "no", "healthcheck": fast,
            "configs": [{"source": "fixture_tls", "target": "/etc/traefik/dynamic/tls.yml"}],
            "volumes": [f"{work}/web/{f}:/fixture/{f}:ro" for f in ("web.pem", "web-key.pem")],
        }
        extra["volumes"] = {"letsencrypt": {"labels": owner}}
        content = {"tls": {"certificates": [{"certFile": "/fixture/web.pem", "keyFile": "/fixture/web-key.pem"}]}}
        extra["configs"] = {"fixture_tls": {"content": json.dumps(content)}}
    path = work / "fixture.yml"
    path.write_text(json.dumps(extra))
    return str(path)


def inspect_service(compose, name, spec, expected_files):
    cid = compose("ps", "-q", name)
    info = json.loads(subprocess.check_output(["docker", "inspect", cid], timeout=10))[0]
    assert info["State"]["Health"]["Status"] == "healthy"
    assert info["Config"]["Healthcheck"]["Test"] == spec["healthcheck"]["test"]
    actual = {k: v for k, v in info["NetworkSettings"]["Ports"].items() if v}
    assert set(actual) == {f"{p}/{proto}" for p, _, proto, _ in ports(spec)}
    for p, _, proto, _ in ports(spec):
        bound = actual[f"{p}/{proto}"]
        assert len(bound) == 1 and bound[0]["HostIp"] == LOCAL
    if name in ("web", "engine"):
        mounts = {v["target"]: v for v in spec["volumes"] if v["type"] == "bind"}
        assert set(mounts) == expected_files
        assert all(m["read_only"] and not m["bind"]["create_host_path"] for m in mounts.values())
        files = {m["Destination"] for m in info["Mounts"] if m["Destination"].startswith("/app/") and
                 m["Destination"] != "/app/data"}
        assert files == expected_files
        for m in info["Mounts"]:
            if m["Destination"] in files:
                assert not m["RW"] and m["Type"] == "bind"
    return {int(k.split("/")[0]): int(v[0]["HostPort"]) for k, v in actual.items()}


def check_web(profile, bound, work):
    secure = profile != "local"
    name = HOST if secure else LOCAL
    port = bound["traefik"][443] if profile == "proxy" else bound["web"][3000]
    url = ("https" if secure else "http") + f"://{name}:{port}/ready"
    cmd = ["curl", "-qsS", "--noproxy", "*", "--max-time", "4", "--resolve", f"{name}:{port}:{LOCAL}"]
    if secure:
        bad = subprocess.run([*cmd, "--cacert", str(work / "agents/ca.pem"), url], capture_output=True)
        assert bad.returncode == 60, "untrusted certificate was not rejected"
        cmd.extend(["--cacert", str(work / "web/ca.pem")])
    result = subprocess.check_output([*cmd, "--fail", url], timeout=6)
    assert json.loads(result) == {"status": "ready"}
    if profile == "proxy":
        http = bound["traefik"][80]
        location = subprocess.check_output(["curl", "-qsS", "--noproxy", "*", "--max-time", "4",
            "--resolve", f"{name}:{http}:{LOCAL}", "-o", os.devnull, "-w", "%{redirect_url}",
            f"http://{name}:{http}/ready"], text=True)
        assert location == f"https://{name}/ready" or location == f"https://{name}:443/ready"
    if profile == "native":
        for ca, trusted in (("web", True), ("agents", False)):
            env = dict(os.environ, TRUEID_URL=f"https://{LOCAL}:{port}", TRUEID_CA_CERT=str(work / ca / "ca.pem"),
                       NO_PROXY=LOCAL, no_proxy=LOCAL)
            result = subprocess.run(["make", "check"], env=env, capture_output=True, timeout=10)
            assert (result.returncode == 0) == trusted


def check_agents(bound, work):
    for target in (5615, 5617):
        ctx = ssl.create_default_context(cafile=str(work / "agents/ca.pem"))
        # TLS 1.2 reports a missing client certificate during the handshake.
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        for client in (False, True):
            if client:
                ctx.load_cert_chain(str(work / "agents/client.pem"), str(work / "agents/client-key.pem"))
            with socket.create_connection((LOCAL, bound[target]), timeout=4) as raw:
                try:
                    with ctx.wrap_socket(raw, server_hostname=HOST) as tls:
                        assert client and tls.getpeercert()
                except ssl.SSLError:
                    if client:
                        raise


def run(project, work):
    assert re.fullmatch(r"trueid-profiles-[a-f0-9]{24}", project)
    assert os.environ["TRUEID_RUN_ID"] and work.name.startswith(project + ".")
    certificates(work / "web", ["web"])
    certificates(work / "agents", ["server", "client"])
    (work / "bad").mkdir()
    for filename in ("web.pem", "web-key.pem", "ca.pem"):
        origin = "agents" if filename == "ca.pem" else "web"
        shutil.copy(work / origin / filename, work / "bad" / filename)
    base = ["docker", "compose", "--env-file", os.devnull, "--project-directory", str(ROOT), "-p", project]
    settings = dict(os.environ, TRUEID_HOST=HOST, ACME_EMAIL="test@example.test",
                    WEB_TLS_HOST=HOST, WEB_TLS_DIR=str(work / "web"), TLS_CERT_DIR=str(work / "agents"))
    isolated = dict(settings, WEB_BIND_IP=LOCAL, AGENT_BIND_IP=LOCAL, AD_TLS_PORT="0", DHCP_TLS_PORT="0",
                    WEB_HTTPS_PORT="0", PROXY_HTTP_PORT="0")
    for profile in ("local", "native", "proxy"):
        for agents in (False, True):
            overlays = PROFILES[profile] + ([AGENTS] if agents else [])

            def compose(*args, original=False, env=None, reject=False):
                files = [BASE] + ([] if original else [VALIDATION]) + overlays
                if not original:
                    files.append(override)
                cmd = base + [arg for path in files for arg in ("-f", path)] + list(args)
                result = subprocess.run(cmd, env=env or (settings if original else isolated),
                                        capture_output=True, text=True, timeout=100)
                if reject:
                    assert result.returncode != 0 and "unhealthy" in result.stderr.lower()
                elif result.returncode:
                    raise RuntimeError(f"Compose {args[0]} failed: " + result.stderr[-700:])
                return result.stdout.strip()

            actual = json.loads(compose("config", "--format", "json", original=True))["services"]
            defaults(actual, profile, agents)
            override = fixture(work, actual.get("traefik", {}).get("command"))
            services = json.loads(compose("config", "--format", "json"))["services"]
            assert set(services) == set(actual)
            for service, spec in services.items():
                # Only ephemeral loopback ports, no Docker socket or public ACME.
                assert all(ip == LOCAL and port == 0 for _, port, _, ip in ports(spec))
                assert spec["healthcheck"]["test"] == actual[service]["healthcheck"]["test"]
                if service in ("web", "engine"):
                    assert spec["volumes"] == actual[service]["volumes"]
                    assert spec["environment"] == actual[service]["environment"]
                assert all(m["target"] != "/var/run/docker.sock" for m in spec.get("volumes", []))
                if service == "traefik":
                    assert not any("acme" in arg for arg in spec["command"])
            up = ("up", "-d", "--no-build", "--wait", "--wait-timeout", "65")
            print("Starting", profile, "with agents" if agents else "without agents", flush=True)
            compose(*up)
            files = {"engine": set(), "web": set(), "traefik": set()}
            if agents:
                files["engine"] = {"/app/tls/" + file for file in ("server.pem", "server-key.pem", "ca.pem")}
            if profile == "native":
                files["web"] = {"/app/web-tls/" + file for file in ("web.pem", "web-key.pem", "ca.pem")}
            bound = {n: inspect_service(compose, n, s, files[n]) for n, s in services.items()}
            check_web(profile, bound, work)
            if agents:
                check_agents(bound["engine"], work)
            if profile == "native" and not agents:
                cli = json.loads(compose("exec", "-T", "web", "/usr/local/bin/trueid", "--url",
                                         "https://127.0.0.1:3000", "--format", "json", "health"))
                assert cli["status"] == "ready"
                for change in ({"WEB_TLS_DIR": str(work / "bad")}, {"WEB_TLS_HOST": "wrong.example.test"}):
                    compose(*up, "--no-deps", "--force-recreate", "web", env={**isolated, **change}, reject=True)
                    assert compose("ps", "--format", "{{.Health}}", "web") == "unhealthy"
                    assert "web HTTPS probe failed" in subprocess.check_output(
                        ["docker", "inspect", "-f", "{{json .State.Health.Log}}", compose("ps", "-q", "web")],
                        text=True, timeout=10)
                compose(*up, "--no-deps", "--force-recreate", "web")
                print("PASS wrong CA and name blocked readiness, correct identity restored", flush=True)
            print("PASS", profile, "mTLS" if agents else "web only", flush=True)


if __name__ == "__main__":
    if not __debug__:
        sys.exit("Run the profile drill without Python optimization")
    run(sys.argv[1], Path(sys.argv[2]))
