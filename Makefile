.PHONY: setup run engine web check clean help secrets docker-build docker-up docker-down docker-logs docker-status docker-shell-engine docker-shell-web docker-backup docker-rotate-key docker-restore test test-web test-engine lint test-integration smoke-test security-pipeline check-supervisors test-supervisors

help: ## Show available commands
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  make %-12s %s\n", $$1, $$2}'

setup: ## First-time setup: copy .env, build, init DB
	@echo "=== TrueID Setup ==="
	@test -f .env || (umask 077 && cp .env.example .env && echo "Created .env from .env.example") || \
		echo ".env.example not found — create .env manually (see README.md)"
	@echo "Building project..."
	cargo build
	@echo ""
	@echo "Setup complete! Run: make run"

engine: ## Run trueid-engine (ingestion + admin API)
	cargo run -p trueid-engine

web: ## Run trueid-web (dashboard on port 3000)
	cargo run -p trueid-web

run: ## Run engine + web together (engine in background)
	@echo "Starting engine in background..."
	@cargo run -p trueid-engine &
	@sleep 2
	@echo "Starting web dashboard..."
	cargo run -p trueid-web

check: ## Check web, engine, schema and required listeners
	@python3 -I scripts/check_readiness.py "$${TRUEID_URL:-http://127.0.0.1:3000}"

RUST_VERSION = $(shell sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)
CHECK_BUILD = docker build -f Dockerfile.checks --build-arg RUST_VERSION=$(RUST_VERSION)

test-integration: ## Run all auth and RBAC tests on isolated Docker fixtures
	@set -eu; image=$$(mktemp); trap 'rm -f "$$image"' EXIT; \
		$(CHECK_BUILD) --iidfile "$$image" --target integration .; \
		docker run --init --rm --network none "$$(cat "$$image")"

smoke-test: ## Run smoke test with curl (requires running instance)
	@./scripts/smoke-test.sh $${TRUEID_TEST_URL:-http://127.0.0.1:3000}

security-pipeline: ## Run 3-layer security pipeline locally (SAST + container + DAST)
	@./scripts/security-pipeline.sh

secrets: ## Print new secrets privately. Match RADIUS_SECRET on the accounting device
	@./scripts/generate-secrets.sh

.PHONY: package-systemd
package-systemd: ## Export a Linux systemd installer in dist/ using the Docker builder
	docker build --target systemd-package --output type=local,dest=dist .

docker-build: ## Build Docker image
	docker compose build

docker-up: ## Start all services (detached)
	docker compose up -d --wait --wait-timeout 120
	docker compose ps --all --format json engine web | python3 -I scripts/check_readiness.py

docker-down: ## Stop all services
	docker compose down

docker-logs: ## Follow logs from all services
	docker compose logs -f

docker-status: ## Show service status and health
	docker compose ps

docker-shell-engine: ## Open shell in engine container
	docker compose exec engine sh

docker-shell-web: ## Open shell in web container
	docker compose exec web sh

docker-backup: ## Publish a verified SQLite snapshot from the Compose volume
	@python3 -I scripts/docker_db.py backup

docker-rotate-key: ## Create old and rotated snapshots offline using OLD_KEY_FILE and NEW_KEY_FILE
	@python3 -I scripts/docker_db.py rotate

docker-restore: ## Prepare a new volume from BACKUP=backups/trueid-... (services stopped)
	@python3 -I scripts/docker_db.py restore

test: ## Run workspace tests excluding opt-in live cases
ifeq ($(shell command -v cargo),)
	$(CHECK_BUILD) --target workspace-tests --no-cache-filter workspace-tests --progress=plain .
else
	cargo test --workspace --locked
endif

test-web: ## Run web E2E tests only
	cargo test -p trueid-web

test-engine: ## Run engine unit tests only
	cargo test -p trueid-engine

check-supervisors: ## Compare the four self-contained CI capture functions
	python3 -IB scripts/supervision/generate.py

test-supervisors: ## Test CI capture drift and process cleanup (full coverage requires Linux)
	python3 -IB scripts/supervision/test_capture.py -v

lint: check-supervisors ## Check formatting and all workspace targets with warnings denied
ifeq ($(shell command -v cargo),)
	$(CHECK_BUILD) --target lint .
else
	cargo fmt --all -- --check
	cargo clippy --locked --workspace --all-targets -- -D warnings
endif

clean: ## Remove database and temp files
	rm -f net-identity.db net-identity.db-shm net-identity.db-wal
	@echo "Database removed. Run 'make setup' to recreate."

RELEASE_PYTHON ?= python3
.PHONY: release-rehearsal
release-rehearsal: ## Run offline release tests and display the coordinated inventory (Python 3.11+)
	$(RELEASE_PYTHON) -IB scripts/release/rehearse.py
