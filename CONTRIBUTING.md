# Contributing to TrueID

Thanks for your interest in contributing! This document covers the basics.

## Getting Started

```bash
git clone https://github.com/TadeuszWolfGang/TrueIDv2.git && cd TrueIDv2
make setup
make test
make test-integration
make lint
```

### Requirements

- Rust 1.95.0 (pinned by `rust-toolchain.toml`; rustup installs it automatically)
- SQLite 3
- Docker with BuildKit for integration tests, plus Compose for stack validation
- Python 3.11 only for the Sycope connector (`integrations/sycope/`)

## Dev Container (recommended)

The whole dev environment (Rust toolchain, uv/Python, Docker CLI) runs in a
container — nothing but Docker is required on your machine:

- **VS Code**: install the "Dev Containers" extension, then
  `Dev Containers: Reopen in Container`.
- **CLI**: `npx @devcontainers/cli up --workspace-folder .`

Everything is pinned for determinism: Rust 1.95.0 via `rust-toolchain.toml`
(shared with CI and the production builder), Python 3.11 via
`.python-version` with dependencies locked in `uv.lock`, and container
features locked in `devcontainer-lock.json`. CI builds and verifies the same
container in `devcontainer.yml`, keeping local and CI environments consistent.

The container reuses the host Docker daemon, so `docker compose up` and
`make docker-*` work inside it. Ports 3000 (web) and 8080 (engine admin API)
are forwarded automatically. UDP listeners (RADIUS/syslog) are NOT forwarded
by dev containers — test them via `docker compose up` with published ports.

## Development Workflow

1. **Fork & branch** — create a feature branch from `main`.
2. **Code** — make your changes.
3. **Test** — run `make test` and `make test-integration`.
4. **Lint** — run `make lint`. CI uses the same Make target.
5. **Commit** — use clear, descriptive commit messages.
6. **PR** — open a pull request against `main`.

## Release contributions

Use the [Code signing policy](docs/CODE_SIGNING.md) for Authors, Reviewers
and Approvers. A trusted team member must review non-committer changes.
Call out changes to build scripts, toolchains, dependency locks, CI permissions,
packaging and artifact checks in your PR. Review the scripts and the exact
source revision that will run. Never send secrets to a PR job. For signing,
all team members must use MFA on GitHub and SignPath. Every request needs a
trusted human's manual approval. The Windows builds remain **unsigned**.

Keep the Rust workspace and its release version coordinated. Keep Linux,
Windows x64 (MSVC and MinGW) and Sycope in one release. Run
`make release-rehearsal` in addition to the applicable tests below, record
which checks actually ran and report any unavailable platforms. A local
rehearsal cannot establish hosted build origin. Run Windows lifecycle
tests on a disposable native host with no existing TrueIDAgent service.
Never use a production queue, key or identity in a test.

For changes to collection, storage or outbound connections, update the
[Privacy policy](docs/PRIVACY.md), warnings and removal instructions. Identify
any new recipient, installation-time disclosures and controls before release.
Check licenses and notices for all included code and data. Report security
issues privately as described in [SECURITY.md](SECURITY.md).

## Code Style

- Follow standard Rust conventions (`rustfmt` defaults).
- All warnings are errors in CI (`clippy -D warnings`).
- Keep modules focused — one responsibility per file.
- Add doc comments (`///`) to public items.

## Project Structure

| Path | Description |
|------|-------------|
| `crates/common` | Shared models, DB layer, migrations, config |
| `crates/ingest` | Ingestion pipeline and event normalization |
| `crates/adapter-*` | Protocol-specific parsers (RADIUS, AD, DHCP) |
| `crates/agent` | Windows agent for AD/DHCP event collection |
| `apps/engine` | Main engine binary (listeners, correlation, push) |
| `apps/web` | REST API, dashboard, auth/RBAC |
| `apps/cli` | CLI client (`trueid`) |
| `integrations/` | Third-party integration connectors |

## Database Migrations

Migrations live in `crates/common/migrations/` and run automatically on startup.

To add a new migration:
1. Create `NNNN_description.sql` (next sequential number).
2. Write idempotent SQL (`CREATE TABLE IF NOT EXISTS`, etc.).
3. Test with a fresh database (`make clean && make engine`).

## Tests

- `make test` runs `cargo test --workspace --locked`. If Cargo is unavailable,
  Docker BuildKit runs the same command with the pinned Rust toolchain.
  The build reuses compiled dependencies and reruns the tests on each invocation.
  The two live test binaries intentionally report their cases as ignored here.
- `make test-integration` builds the web server and both test binaries in Docker.
  The build needs network access for dependencies. The tests run with only
  loopback networking. Each case uses the live acceptance fixture to provision
  and clean up its own SQLite database, TLS server and temporary admin account.
  The fixture supplies `TRUEID_TEST_URL`, `TRUEID_TEST_ADMIN_PASS` and TLS trust
  settings. No running stack or local `.env` is needed.
- Expect `auth_integration: 13/13 passed` and `rbac_matrix: 3/3 passed`.
  The runner compares both the full and ignored inventories by name and checks
  that each selected test actually passed. Update `REQUIRED` in
  [check_integration.py](scripts/check_integration.py) with any intentional
  case change. The separate `live-auth-acceptance` workflow also verifies
  release build provenance and produces its own report.
- `make lint` runs `cargo fmt --all -- --check` and
  `cargo clippy --locked --workspace --all-targets -- -D warnings`. It uses
  the pinned toolchain through rustup, with a Docker fallback when Cargo
  is unavailable.
- `make smoke-test` uses curl against an already running instance.

## Reporting Issues

- Use GitHub Issues for bugs and feature requests.
- For security vulnerabilities, see [SECURITY.md](SECURITY.md).

## License

By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE).
