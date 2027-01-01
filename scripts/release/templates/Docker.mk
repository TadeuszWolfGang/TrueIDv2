.PHONY: docker-up docker-down docker-logs docker-status docker-backup docker-restore docker-rotate-key secrets

docker-up: ## Start all services (detached)
	docker compose up -d --wait --wait-timeout 120
	docker compose ps --all --format json engine web | python3 -I scripts/check_readiness.py

docker-down: ## Stop all services
	docker compose down

docker-logs: ## Follow logs from all services
	docker compose logs -f

docker-status: ## Show service status and health
	docker compose ps

docker-backup: ## Publish a verified SQLite snapshot from the Compose volume
	@python3 -I scripts/docker_db.py backup

docker-rotate-key: ## Create old and rotated snapshots offline using OLD_KEY_FILE and NEW_KEY_FILE
	@python3 -I scripts/docker_db.py rotate

docker-restore: ## Prepare a new volume from BACKUP=backups/trueid-... (services stopped)
	@python3 -I scripts/docker_db.py restore


secrets:
	@bash scripts/generate-secrets.sh
