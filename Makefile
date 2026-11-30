.PHONY: install run test lint format check

install:
	pip install -r requirements-dev.txt

run:
	uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload

test:
	pytest -v --cov=app --cov-report=term-missing --cov-fail-under=85 tests/

lint:
	ruff check .

format:
	ruff format .

check: lint test
