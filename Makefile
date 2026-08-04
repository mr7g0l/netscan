.PHONY: help install install-dev test lint fmt cov clean compose-up compose-down

PYTHON ?= python3

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2}'

install: ## Install the package (editable)
	$(PYTHON) -m pip install -e .

install-dev: ## Install with dev + rich extras
	$(PYTHON) -m pip install -e ".[dev]"

test: ## Run the test suite
	$(PYTHON) -m pytest

cov: ## Run tests with coverage report
	$(PYTHON) -m pytest --cov=netscan --cov-report=term-missing

lint: ## Lint with ruff
	$(PYTHON) -m ruff check netscan tests

fmt: ## Auto-fix lint issues and format
	$(PYTHON) -m ruff check --fix netscan tests
	$(PYTHON) -m ruff format netscan tests

compose-up: ## Start the local test services (nginx, ssh, juice-shop)
	docker compose up -d

compose-down: ## Stop the local test services
	docker compose down

clean: ## Remove build/test artefacts
	rm -rf build dist *.egg-info .pytest_cache .ruff_cache .coverage htmlcov
	find . -type d -name __pycache__ -exec rm -rf {} +
