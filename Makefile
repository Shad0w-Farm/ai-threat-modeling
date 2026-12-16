# Shortcuts for common tasks. Everything runs locally and costs nothing. Run `make help`.
.PHONY: help up up-all down logs dev test lint scan build keygen backup check airgap helm

PY ?= python3
COMPOSE ?= docker compose
NAME ?= admin
ROLE ?= admin
STAMP := $(shell date +%Y%m%d-%H%M%S)

help: ## Show this help
	@grep -E '^[a-z-]+:.*## ' Makefile | sed 's/:.*## /\t/'

up: ## Start the app on http://localhost:8000 with saved analyses
	$(COMPOSE) up -d --build

up-all: ## Start with HTTPS on 8443, Prometheus on 9090 and Grafana on 3000
	$(COMPOSE) --profile tls --profile monitoring up -d --build

down: ## Stop everything; data volumes are kept
	$(COMPOSE) --profile tls --profile monitoring --profile llm down

logs: ## Follow the app's logs
	$(COMPOSE) logs -f aitm

dev: ## Install into .venv and run with auto-reload on port 8000
	$(PY) -m venv .venv
	.venv/bin/pip install -e '.[dev]'
	.venv/bin/uvicorn aitm.api:create_app --factory --reload

test: ## Run the tests with coverage
	.venv/bin/pytest

lint: ## Ruff lint and format check
	.venv/bin/ruff check .
	.venv/bin/ruff format --check .

scan: ## Bandit, pip-audit and the tool's own threat model
	.venv/bin/bandit -q -r src
	.venv/bin/pip-audit .
	.venv/bin/aitm analyze threatmodels/aitm.yaml --fail-on high

build: ## Build the container image as aitm:local
	docker build -t aitm:local .

keygen: ## Make an API key, e.g. make keygen NAME=alice ROLE=analyst
	$(COMPOSE) run --rm --no-deps --entrypoint python3 aitm -m aitm keygen --name $(NAME) --role $(ROLE)

backup: ## Online backup of saved analyses into ./backups
	mkdir -p backups
	$(COMPOSE) exec aitm python3 -m aitm db backup /data/backup.db
	$(COMPOSE) cp aitm:/data/backup.db backups/aitm-$(STAMP).db
	$(COMPOSE) exec aitm python3 -c "import os; os.remove('/data/backup.db')"

check: ## Print the effective settings without starting the server
	$(COMPOSE) run --rm --no-deps --entrypoint python3 aitm -m aitm check-config

airgap: ## Build an offline bundle (image, chart, wheels) in ./airgap
	./scripts/airgap-bundle.sh

helm: ## Lint and render the Helm chart
	helm lint --strict deploy/helm/aitm --set secrets.existingSecret=aitm-secrets
	helm template aitm deploy/helm/aitm --set secrets.existingSecret=aitm-secrets > /dev/null
