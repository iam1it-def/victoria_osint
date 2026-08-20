.PHONY: help setup dev api web test lint format check clean

help:
	@grep -E '^[a-z-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS=":.*?## "}; {printf "  \033[36m%-10s\033[0m %s\n", $$1, $$2}'

setup: ## Install backend and frontend dependencies
	cd apps/api && uv venv && uv pip install -e ".[dev]"
	npm install

dev: ## Run API and web dev server together (local profile, no external services)
	@echo "API  → http://127.0.0.1:8000/docs"
	@echo "Web  → http://127.0.0.1:5173"
	@$(MAKE) -j2 api web

api: ## Run the FastAPI server with reload
	cd apps/api && .venv/bin/python -m uvicorn app.main:app --reload --port 8000

web: ## Run the Vite dev server
	npm run dev:web

test: ## Run the backend test suite
	cd apps/api && .venv/bin/python -m pytest -q

lint: ## Lint backend and typecheck frontend
	cd apps/api && .venv/bin/ruff check . && .venv/bin/ruff format --check .
	npm run typecheck

format: ## Autoformat the backend
	cd apps/api && .venv/bin/ruff check --fix . && .venv/bin/ruff format .

check: lint test ## Everything CI runs

clean:
	rm -rf apps/web/dist apps/api/.pytest_cache apps/api/.ruff_cache
