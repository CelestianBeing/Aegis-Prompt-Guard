.DEFAULT_GOAL := help
.PHONY: help install test test-all lint format typecheck benchmark check clean build

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

install: ## Install the package in editable mode with dev extras
	pip install -e ".[dev]"
	pre-commit install || true

test: ## Run the test suite (excluding GUI tests)
	pytest -q -m "not gui"

test-all: ## Run every test, including GUI smoke tests
	pytest -q

lint: ## Lint with ruff
	ruff check .
	ruff format --check .

format: ## Auto-format and auto-fix with ruff
	ruff check --fix .
	ruff format .

typecheck: ## Type-check with mypy
	mypy

benchmark: ## Measure the defence layer (precision/recall/F1)
	aegis benchmark --show-errors

check: lint typecheck test benchmark ## Everything CI runs

build: ## Build a wheel and sdist
	python -m build

clean: ## Remove caches and build artefacts
	rm -rf build dist *.egg-info src/*.egg-info .pytest_cache .mypy_cache .ruff_cache htmlcov .coverage
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
