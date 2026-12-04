.PHONY: help setup lint format typecheck test test-unit test-integration test-pg migrate build run stop logs clean

PYTHON ?= python
VENV_BIN ?= .venv/Scripts

help:
	@echo "SentinelVoice Targets:"
	@echo "  make setup             Create Python 3.12 venv and install locked dependencies"
	@echo "  make lint              Run ruff linter"
	@echo "  make format            Run ruff formatter check"
	@echo "  make typecheck         Run mypy strict type checks"
	@echo "  make test              Run pytest suite"
	@echo "  make test-pg           Run PostgreSQL integration and concurrency tests in Docker"
	@echo "  make migrate           Apply Alembic database migrations (upgrade head)"
	@echo "  make build             Build Docker image via docker compose"
	@echo "  make run               Launch PostgreSQL 16 + migrations + SentinelVoice API"
	@echo "  make stop              Stop docker compose services"
	@echo "  make logs              Tail docker compose logs"

setup:
	$(PYTHON) -m venv .venv
	$(VENV_BIN)/python -m pip install --upgrade pip
	$(VENV_BIN)/pip install -r requirements-dev.txt
	$(VENV_BIN)/pip install --no-deps -e .

lint:
	ruff check src tests

format:
	ruff format --check src tests

typecheck:
	mypy src

test:
	pytest

test-unit:
	pytest -m unit

test-integration:
	pytest -m integration

test-pg:
	docker compose -f docker-compose.test.yml up --build --abort-on-container-exit --exit-code-from test-runner
	docker compose -f docker-compose.test.yml down -v

migrate:
	alembic upgrade head

build:
	docker compose build

run:
	docker compose up --build

stop:
	docker compose down

logs:
	docker compose logs -f

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache
