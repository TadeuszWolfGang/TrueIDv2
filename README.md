# TrueID

[![CI](https://github.com/TadeuszWolfGang/TrueIDv2/actions/workflows/glibc-compat.yml/badge.svg)](https://github.com/TadeuszWolfGang/TrueIDv2/actions/workflows/glibc-compat.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.95.0-orange.svg)](https://rustup.rs)

TrueID is an open-source IP-to-user mapping and identity correlation engine for SOC and NOC teams.
It correlates telemetry from RADIUS (802.1X accounting), Active Directory syslog, DHCP syslog, VPN syslog (AnyConnect, GlobalProtect, Fortinet), and a Windows agent into IP-user-device mappings, then exposes RBAC-protected APIs and a dashboard and can push User-ID to firewalls (PAN-OS, FortiGate) or forward events to a SIEM (CEF, LEEF, JSON).

TrueID is not an eKYC or identity-verification product and is unrelated to trueid.me or the Vietnamese TrueID company.

A sourced comparison of TrueID with RadiUID and with Cisco ISE, limited to IP-to-user mapping, is in [Comparison: TrueID, RadiUID, and Cisco ISE](docs/COMPARISON.md).

## Downloads

[GitHub Releases](https://github.com/TadeuszWolfGang/TrueIDv2/releases) carries
the Linux packages, Sycope example connector and two alternative x64 Windows
agent ZIPs (MSVC and MinGW). Select **one** agent per host. The agent reads
selected AD or DHCP records and sends them to your engine over mutual TLS.
Review the [Privacy policy](docs/PRIVACY.md) and
[Windows setup and removal guide](docs/WINDOWS_AGENT.md#installation-and-rollback)
before deployment.

**Windows builds are unsigned.** See the [Code signing policy](docs/CODE_SIGNING.md)
for verification steps and the planned SignPath Foundation scope. Report
suspected tampering through the [security policy](SECURITY.md).

## Requirements

- Rust 1.95.0 (pinned by `rust-toolchain.toml`) — or skip local installs entirely and use the Dev Container below
- Docker + Docker Compose (recommended for deployment)
- macOS / Linux (Windows via WSL2 for the development environment)
- Native Windows x64 for the Windows agent and its service tests

## Dev Container (recommended)

The full development environment — Rust toolchain, uv-managed Python, Docker CLI —
runs in a container, so the only host prerequisite is Docker:

- **VS Code**: install the *Dev Containers* extension, then **Dev Containers: Reopen in Container**.
- **CLI**: `npx @devcontainers/cli up --workspace-folder .`

Every layer is pinned for reproducibility:

| Layer | Pin |
|---|---|
| Rust | `rust-toolchain.toml` → 1.95.0 (shared with CI and the production builder) |
| Python (Sycope connector) | `.python-version` → 3.11; dependencies locked in `uv.lock` |
| Images | connector base pinned by digest; Dev Container features locked in `devcontainer-lock.json` |

CI builds and validates the same container ([`devcontainer.yml`](.github/workflows/devcontainer.yml)),
so the environment you develop on uses the same pinned toolchain as CI and the production
build — no version drift, no "works on my machine" failures.

## Quick Start

[Automatic reverse DNS](docs/PRIVACY.md#automatic-reverse-dns) is off by default
on new installations and upgrades without a recorded choice. PTR requests
can disclose internal addresses to DNS resolvers and upstream forwarders.
Review the [installation settings](docs/DEPLOYMENT.md#reverse-dns-before-first-start-or-upgrade)
before startup. For direct Cargo execution, only an explicit process setting
such as `TRUEID_REVERSE_DNS=true make engine` enables it.

For a Linux server, build a standalone package with `make package-systemd` and
follow the [systemd installation guide](docs/DEPLOYMENT.md#systemd-installation).
Only the archive is needed on the server. For [Docker](#quick-start-docker)
use the Compose instructions below. To run from a source checkout with Cargo,
start in a private terminal and use the following steps.

```bash
git clone https://github.com/TadeuszWolfGang/TrueIDv2.git && cd TrueIDv2

# 1. Setup (first time only)
make setup
make secrets
# Replace the matching blank values in .env with the generated assignments.
# Match RADIUS_SECRET with the shared secret on the accounting device.

# 2. Run engine (Terminal 1)
make engine

# 3. Run web dashboard (Terminal 2)
make web
# Dashboard: http://127.0.0.1:3000
```

## Documentation

- [Integration Guide](docs/INTEGRATION_GUIDE.md)
- [Comparison: TrueID, RadiUID, and Cisco ISE (IP-to-user mapping)](docs/COMPARISON.md)
- [Deployment Guide](docs/DEPLOYMENT.md)
- [HA Notes](docs/HA.md)
- [Lab Validation Report (2026-04-03)](docs/LAB_TEST_REPORT_2026-04-03.md)
- [Sycope Example Integration](integrations/sycope/README.md)

The Sycope connector should be treated as a reference/example integration. CSV Lookup
enrichment was validated end-to-end; the optional Custom Index path depends on
Sycope appliance version and API compatibility.

## Commands

| Command | Description |
|---|---|
| `make setup` | Create a private `.env` if missing and build from source |
| `make secrets` | Print initial credentials for a new installation |
| `make package-systemd` | Build a standalone Linux archive in `dist/` using Docker |
| `make engine` | Run engine (ingestion + admin API) |
| `make web` | Start web dashboard (port 3000) |
| `make run` | Run engine + web together |
| `make check` | Verify service readiness at `TRUEID_URL` (defaults to `http://127.0.0.1:3000`) |
| `make smoke-test` | Run basic API smoke checks |
| `make test` | Run locked Rust workspace tests, excluding opt-in live cases |
| `make test-integration` | Run 13 auth and 3 RBAC cases on disposable Docker fixtures |
| `make lint` | Check workspace formatting and run Clippy on all targets with warnings denied |
| `make docker-build` | Build Docker images |
| `make docker-up` | Start Docker stack and wait for both services to be ready |
| `make docker-down` | Stop Docker stack |
| `make docker-status` | Show container status + health |
| `make docker-logs` | Follow container logs |
| `make docker-backup` | Create a verified snapshot of the Compose database |
| `make docker-restore BACKUP=backups/trueid-…` | Restore into a new volume with services stopped |
| `make help` | Show all available targets |

## Validation

Run `make test`, `make test-integration` and `make lint` for the same Rust checks
as the security workflow. The 16 ignored cases in `make test` run separately
under `make test-integration`. Each gets a new web server, SQLite database,
TLS certificate and credentials. Only Docker with BuildKit and Make are
needed for this integration command. It ignores host credentials and URLs,
publishes no ports and mounts no host volumes. See [Contributing](CONTRIBUTING.md#tests)
for the expected results and how to update the case list.

Repo-level API validation against a running `trueid-web`:

```bash
TRUEID_VALIDATE_ADMIN_PASS='your-admin-password' ./scripts/repo-e2e-validate.sh
```

Full Docker Compose validation (Compose 2.24.4+ with `!override` support):

```bash
./scripts/compose-e2e-validate.sh
```

Both this command and `make security-pipeline` start a disposable Compose
project with its own images, network, SQLite volume and report directory.
They use the checked-in base and validation Compose files, ignoring local
Compose overrides and the project's `.env`. Only the web service publishes a
port, assigned by Docker on `127.0.0.1`. The console prints the project name
and report path. See `web-url.txt` there for the assigned URL.

On exit, including a failed start or interruption, the scripts check the
run label before removing resources. On a mismatch, inspect `cleanup.log`
in the run directory before taking any action. For E2E debugging, set
`TRUEID_E2E_KEEP_STACK=true` to leave the project running or
`TRUEID_E2E_WEB_PORT` to reserve a specific free loopback port.

To exercise both scripts on a disposable Docker host with a neighboring
SQLite volume, run the opt-in isolation suite. It uses real Docker resources,
lightweight fixture services and stand-ins for HTTP and external scanners.

```bash
TRUEID_TEST_DOCKER=1 python3 scripts/test_compose_isolation.py
```

Lab validation for the Windows Agent → TrueID → Sycope path:

```bash
TRUEID_LAB_EXPECTED_IP=10.50.0.100 \
TRUEID_LAB_EXPECTED_USER=jan.test \
TRUEID_LAB_TRUEID_API_KEY=tid_xxx \
TRUEID_LAB_DC_HOST=dc01 \
TRUEID_LAB_SYCOPE_CONFIG=integrations/sycope/config.json \
./scripts/lab-validate-trueid-sycope.sh
```

To verify that Sycope search results, not just the lookup table, contain the enriched user:

```bash
TRUEID_LAB_SYCOPE_VALIDATE_QUERY=true \
TRUEID_LAB_SYCOPE_QUERY_LOGIN=admin \
TRUEID_LAB_SYCOPE_QUERY_PASS='your-sycope-password' \
./scripts/lab-validate-trueid-sycope.sh
```

## Architecture

```
 ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐
 │  RADIUS  │  │ AD Syslog│  │DHCP Syslog│  │VPN Syslog│
 └────┬─────┘  └────┬─────┘  └────┬──────┘  └────┬─────┘
      │ :1813       │ :5514       │ :5516        │ :5518
      └─────────────┼─────────────┼──────────────┘
                    ▼             ▼
           ┌─────────────────────────────┐
           │       TrueID Engine         │
           │  Adapters │ Event Loop      │
           │  Conflict │ Alert Engine    │──► Firewall Push (PAN-OS/FortiGate)
           │  SNMP     │ DNS Resolver    │──► SIEM Forward (CEF/LEEF/JSON)
           │  LDAP     │ Prometheus      │──► Webhook Alerts
           └────────────┬────────────────┘
                        │ SQLite
                        ▼
           ┌─────────────────────────────┐
           │       TrueID Web            │
           │  REST API │ Auth (JWT)      │
           │  Dashboard│ Audit Log       │
           │  CSV/JSON │ Role-based ACL  │
           └─────────────────────────────┘
                     :3000
```

## Components

| Crate | Path | Role |
|---|---|---|
| `trueid-common` | `crates/common` | Shared models, DB, migrations, crypto/config helpers |
| `trueid-engine` | `apps/engine` | UDP/TLS ingestion, correlation, push/forward pipelines |
| `trueid-web` | `apps/web` | REST API + dashboard + auth/RBAC + reporting/export |

## Features

| Category | Feature | Status |
|---|---|---|
| **Ingestion** | RADIUS (802.1x) | ✅ |
|  | Active Directory Syslog | ✅ |
|  | DHCP Syslog | ✅ |
|  | VPN Syslog (AnyConnect, GlobalProtect, Fortinet) | ✅ |
|  | TLS/mTLS agent support | ✅ |
| **Correlation** | IP<->User<->MAC mapping | ✅ |
|  | Source priority scoring | ✅ |
|  | Multi-user session tracking | ✅ |
|  | IPv4 + IPv6 dual-stack | ✅ |
| **Network** | Subnet management + auto-tagging | ✅ |
|  | SNMP switch polling (MAC->port) | ✅ |
|  | DHCP fingerprinting (device type) | ✅ |
|  | DNS reverse lookup cache | ✅ |
|  | OUI vendor resolution | ✅ |
| **Security** | Conflict detection (3 types) | ✅ |
|  | Alert rules + webhook | ✅ |
|  | Firewall User-ID push (PAN-OS, FortiGate) | ✅ |
|  | SIEM event forwarding (CEF, LEEF, JSON) | ✅ |
| **Identity** | LDAP/AD group sync | ✅ |
|  | User group enrichment in API | ✅ |
| **API** | REST API v1 + v2 | ✅ |
|  | API key authentication | ✅ |
|  | JWT session auth + CSRF | ✅ |
|  | Role-based access (Admin/Operator/Viewer) | ✅ |
|  | CSV + JSON export | ✅ |
|  | Timeline (IP/User/MAC) | ✅ |
|  | Audit log | ✅ |
| **Monitoring** | Prometheus metrics (`/metrics`) | ✅ |
|  | Adapter health status | ✅ |
| **Dashboard** | Live mappings + search | ✅ |
|  | Conflict management | ✅ |
|  | Alert rules + history | ✅ |
|  | Integration management (Firewall/SIEM/LDAP) | ✅ |
|  | Network management (Subnets/Switches/Fingerprints) | ✅ |

## Configuration

For a new installation, create a private `.env` file.

```bash
umask 077
cp .env.example .env
make secrets
```

Replace each matching assignment in `.env` once. The generator prints an
initial admin password too. Use the existing shared secret from the RADIUS
accounting device, or configure the generated `RADIUS_SECRET` on both sides.
Do not regenerate credentials when updating an existing installation.

### Required Secrets

| Variable | Description |
|---|---|
| `JWT_SECRET` | JWT signing key for web sessions/API auth |
| `ENGINE_SERVICE_TOKEN` | Shared secret for web-to-engine internal calls |
| `RADIUS_SECRET` | Required shared secret for RADIUS accounting. Empty values and the default `secret` are rejected. |
| `TRUEID_ADMIN_PASS` | First login only, minimum 12 bytes. Change it in the dashboard and remove the bootstrap value. |
| `CONFIG_ENCRYPTION_KEY` | [Shared configuration key](docs/DEPLOYMENT.md#shared-configuration-key) for web and engine, 64 hex digits. Keep the original key on upgrade. Follow [offline rotation](docs/KEY_ROTATION.md) to change it. |

### Security Notes

- Do not expose engine port `8080` outside internal network.
- Keep `TRUEID_DEV_MODE=false` in production.
- Use TLS termination (reverse proxy or native certs) for secure cookies/session flow.

## Docker Deployment

### Quick Start (Docker)

```bash
# Clone and configure
git clone <repo> && cd TrueID
umask 077
cp .env.example .env

# Generate secrets privately on a new installation
make secrets
# Replace the matching blank assignments in .env, including TRUEID_ADMIN_PASS.
# Set the same RADIUS_SECRET on the accounting device and in .env.

# Build and start
make docker-build
make docker-up
make check

# Check status
make docker-status

# View logs
make docker-logs
```

The default dashboard is local to the Docker host at http://127.0.0.1:3000.
For remote access, choose [Traefik or native HTTPS](docs/DEPLOYMENT.md#compose-network-profiles).
Add [agent mTLS](docs/DEPLOYMENT.md#agent-mtls-engine-listeners) independently to any of the three profiles.
Use Docker Compose 2.24.4 or newer for these overlays.

### Ports

| Port | Protocol | Service |
|---|---|---|
| 3000 | TCP | Local HTTP only, bound to 127.0.0.1 |
| 80, 443 | TCP | Traefik redirect and HTTPS, no host port 3000 |
| 443 | TCP | Native HTTPS, no host port 3000 |
| 5615, 5617 | TCP | Optional agent mTLS for AD and DHCP |
| 1813 | UDP | RADIUS accounting |
| 5514 | UDP | AD syslog |
| 5516 | UDP | DHCP syslog |
| 5518 | UDP | VPN syslog |

### Backup & Restore

The engine enables [SQLite WAL with FULL synchronization](docs/DEPLOYMENT.md#sqlite-journal-and-durability)
on local database files by default. Keep the whole directory on one host.
Use the backup tools to include committed data still in the WAL.

Run `make docker-backup` while the stack is live. Keep the **entire**
printed directory, including `net-identity.db` and `manifest.json`.
Keep the matching configuration key and pepper separately.

For recovery, first read the [switch and rollback procedure](docs/DEPLOYMENT.md#backup-and-restore).
Stop both writers with `docker compose stop web engine`, then run
`make docker-restore BACKUP=backups/trueid-…` with the actual directory.
The command prepares a new named volume and leaves the old one intact.
Activate the new volume with the restore override before restarting either service.

## API Reference (summary)

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| POST | `/api/auth/login` | Public | Login |
| POST | `/api/auth/logout` | Session | Logout |
| GET | `/api/auth/me` | Session | Current user |
| GET | `/api/v1/mappings` | Session/Key | List mappings |
| GET | `/api/v1/stats` | Session/Key | Global stats |
| GET | `/api/v2/search` | Session/Key | Universal search |
| GET | `/api/v2/conflicts` | Session/Key | List conflicts |
| GET | `/api/v2/alerts/rules` | Admin | Alert rules |
| GET | `/api/v2/subnets` | Session/Key | Subnets |
| GET | `/api/v2/switches` | Session/Key | SNMP switches |
| GET | `/api/v2/firewall/targets` | Admin | Firewall targets |
| GET | `/api/v2/siem/targets` | Admin | SIEM targets |
| GET | `/api/v2/ldap/config` | Admin | LDAP config |
| GET | `/api/v2/timeline/ip/{ip}` | Session/Key | IP timeline |
| GET | `/api/v1/audit-logs` | Admin | Audit log |
| GET | `/metrics` | Viewer+/Token | Prometheus metrics |
| GET | `/health` | Public | Web liveness, HTTP 200 with an empty body |
| GET | `/ready` | Public | [Readiness](docs/DEPLOYMENT.md#health-checks) including SQLite, engine, required listeners, shared key and enabled integration settings, HTTP 200 or 503 |

Full API details: inline route documentation (OpenAPI planned).

## Prometheus Monitoring

TrueID exposes Prometheus metrics at `/metrics`.
Access requires either:
- a Viewer+ session or API key
- a static `METRICS_TOKEN` sent in the `Authorization` header using the Bearer scheme

### `prometheus.yml`

```yaml
scrape_configs:
  - job_name: trueid
    scrape_interval: 15s
    metrics_path: /metrics
    authorization:
      type: Bearer
      credentials_file: /run/secrets/trueid_metrics_token
    static_configs:
      - targets: ['trueid-web:3000']
```

### Available Metrics

| Metric | Type | Description |
|---|---|---|
| `trueid_events_total` | counter | Events by source |
| `trueid_active_mappings` | gauge | Current active mappings |
| `trueid_conflicts_total` | counter | Total conflicts |
| `trueid_alerts_fired_total` | counter | Alerts fired |
| `trueid_firewall_push_total` | counter | Firewall pushes by target |
| `trueid_siem_events_forwarded_total` | counter | SIEM events forwarded |
| `trueid_ldap_sync_users` | gauge | Users synced from LDAP |
| `trueid_uptime_seconds` | gauge | Engine uptime |

## Roles

| Role | Permissions |
|---|---|
| **Admin** | Full access: users, API keys, integrations, audit, settings |
| **Operator** | Operational write paths, mapping/session management |
| **Viewer** | Read-only data exploration and reporting |

## Troubleshooting

| Problem | Solution |
|---|---|
| Web not responding | Check `make docker-status`, then `make docker-logs` |
| DB open/migration errors | Verify `DATABASE_URL` and mounted volume permissions |
| Healthcheck fails | Confirm engine on `:8080`, web on `:3000`, and required secrets |
| Auth/session issues | Ensure HTTPS/TLS config and correct `JWT_SECRET` |

## Integration Guide

See [docs/INTEGRATION_GUIDE.md](docs/INTEGRATION_GUIDE.md) for source-specific integration steps
(TrueID Agent, NXLog, FreeRADIUS, NPS, DHCP variants, VPN syslog inputs, and more).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and guidelines.

For security vulnerabilities, see [SECURITY.md](SECURITY.md).

## License

TrueID is licensed under the [MIT License](LICENSE).
