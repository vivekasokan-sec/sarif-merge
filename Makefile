.PHONY: verify lint types test lab metrics

PYTHON ?= python3

verify: lint types test metrics lab

lint:
	$(PYTHON) -m ruff check .
	$(PYTHON) -m ruff format --check .

types:
	$(PYTHON) -m mypy

test:
	$(PYTHON) -m pytest

metrics:
	$(PYTHON) scripts/check_readme_metrics.py

lab:
	$(PYTHON) scripts/run_lab.py --check
